use std::collections::HashMap;
use std::io::{Error, ErrorKind, Result};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const BENCH_MAGIC: &[u8; 8] = b"OSFBENCH";
const STUN_MAGIC_COOKIE: u32 = 0x2112A442;
const MAX_ECHO_PACKET_LEN: usize = 256;
const MAX_ECHO_PACKETS_PER_SEC: u32 = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct BenchmarkReport {
    pub target: String,
    pub sent: usize,
    pub received: usize,
    pub lost: usize,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
}

pub fn compute_report(target: &str, sent: usize, rtts_ms: &[f64]) -> BenchmarkReport {
    let received = rtts_ms.len().min(sent);
    let lost = sent.saturating_sub(received);
    let loss_pct = if sent == 0 {
        0.0
    } else {
        (lost as f64 / sent as f64) * 100.0
    };

    if rtts_ms.is_empty() {
        return BenchmarkReport {
            target: target.to_string(),
            sent,
            received: 0,
            lost,
            loss_pct,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            p95_ms: None,
            jitter_ms: None,
        };
    }

    let mut sorted = rtts_ms.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let min_ms = sorted[0];
    let max_ms = sorted[sorted.len() - 1];
    let avg_ms = sorted.iter().sum::<f64>() / sorted.len() as f64;
    let p95_idx = ((sorted.len() as f64 * 0.95).ceil() as usize).saturating_sub(1);
    let p95_ms = sorted[p95_idx.min(sorted.len() - 1)];

    let jitter_ms = if rtts_ms.len() >= 2 {
        let sum_deltas: f64 = rtts_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some(sum_deltas / (rtts_ms.len() - 1) as f64)
    } else {
        Some(0.0)
    };

    BenchmarkReport {
        target: target.to_string(),
        sent,
        received,
        lost,
        loss_pct,
        min_ms: Some(min_ms),
        avg_ms: Some(avg_ms),
        max_ms: Some(max_ms),
        p95_ms: Some(p95_ms),
        jitter_ms,
    }
}

fn build_stun_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&0x0000u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

/// Sends `count` STUN Binding Requests over UDP to `server` and measures RTT, jitter, and packet loss.
pub fn benchmark_stun(
    server: &str,
    count: usize,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<BenchmarkReport> {
    let addr: SocketAddr = server
        .to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .or_else(|| server.to_socket_addrs().ok()?.next())
        .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, format!("no address resolved for {server}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;

    let mut rtts = Vec::with_capacity(count);
    let mut buf = [0u8; 512];

    for seq in 0..count {
        let mut tx_id = [0u8; 12];
        {
            use rand::RngCore;
            rand::rngs::OsRng.fill_bytes(&mut tx_id);
        }
        let req = build_stun_request(&tx_id);

        let start = Instant::now();
        sock.send_to(&req, addr)?;

        let deadline = start + Duration::from_millis(timeout_ms);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let _ = sock.set_read_timeout(Some(remaining));
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from == addr && n >= 20 && buf[8..20] == tx_id => {
                    rtts.push(start.elapsed().as_secs_f64() * 1000.0);
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        if seq + 1 < count && interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }
    }

    Ok(compute_report(server, count, &rtts))
}

/// Runs a simple UDP echo server for `OSFBENCH` packets on `bind_addr`.
pub fn run_echo_server(bind_addr: &str, max_packets: Option<usize>) -> Result<()> {
    let sock = UdpSocket::bind(bind_addr)?;
    let local = sock.local_addr()?;
    println!("OpenSpaceFix UDP echo server listening on {local}");

    let mut buf = [0u8; 1500];
    let mut count = 0usize;
    let mut window_start = Instant::now();
    let mut window_count: u32 = 0;
    loop {
        let (n, peer) = sock.recv_from(&mut buf)?;
        if n >= BENCH_MAGIC.len()
            && n <= MAX_ECHO_PACKET_LEN
            && &buf[..BENCH_MAGIC.len()] == BENCH_MAGIC
        {
            if window_start.elapsed() >= Duration::from_secs(1) {
                window_start = Instant::now();
                window_count = 0;
            }
            if window_count >= MAX_ECHO_PACKETS_PER_SEC {
                continue;
            }
            window_count += 1;
            sock.send_to(&buf[..n], peer)?;
            count += 1;
            if let Some(max) = max_packets {
                if count >= max {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Sends `count` `OSFBENCH` UDP packets to `target` (e.g. a friend running `--listen`) and measures RTT, jitter, and loss.
pub fn benchmark_udp_target(
    target: &str,
    count: usize,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<BenchmarkReport> {
    let addr: SocketAddr = target
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, format!("no address resolved for {target}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

    let mut sent_times: HashMap<u32, Instant> = HashMap::with_capacity(count);
    let mut rtts = Vec::with_capacity(count);
    let mut buf = [0u8; 1500];

    for seq in 0..count {
        let mut pkt = [0u8; 16];
        pkt[..8].copy_from_slice(BENCH_MAGIC);
        pkt[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
        sent_times.insert(seq as u32, Instant::now());
        sock.send_to(&pkt, addr)?;

        if interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }

        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 12 && &buf[..8] == BENCH_MAGIC {
                let rseq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }

    let drain_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while !sent_times.is_empty() && Instant::now() < drain_deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 12 && &buf[..8] == BENCH_MAGIC => {
                let rseq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    if count == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "count must be > 0"));
    }

    Ok(compute_report(target, count, &rtts))
}

fn build_relay_packet(room_code: &str, peer_id: &str, payload: &[u8]) -> Result<Vec<u8>> {
    let mut pid = peer_id.trim().to_string();
    pid.truncate(8);
    while pid.len() < 8 {
        pid.push('0');
    }
    crate::rendezvous::encode_udp_relay_envelope(room_code, &pid, payload)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))
}

/// Listens on an `osf-relay` UDP room and echoes `OSFBENCH` packets back to peers.
pub fn run_relay_echo_server(
    relay_addr: &str,
    room_code: &str,
    peer_id: &str,
    max_packets: Option<usize>,
) -> Result<()> {
    let addr: SocketAddr = relay_addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, format!("no address resolved for {relay_addr}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;

    let keepalive = build_relay_packet(room_code, peer_id, &[])?;
    sock.send_to(&keepalive, addr)?;
    println!(
        "OpenSpaceFix relay echo listener active on {relay_addr} (room {}, peer {})",
        room_code.trim().to_ascii_uppercase(),
        peer_id
    );

    let mut buf = [0u8; 1500];
    let mut count = 0usize;
    let mut last_ka = Instant::now();
    loop {
        if last_ka.elapsed() >= Duration::from_secs(5) {
            let _ = sock.send_to(&keepalive, addr);
            last_ka = Instant::now();
        }
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 8 + BENCH_MAGIC.len() && &buf[8..8 + BENCH_MAGIC.len()] == BENCH_MAGIC => {
                let reply = build_relay_packet(room_code, peer_id, &buf[8..n])?;
                sock.send_to(&reply, addr)?;
                count += 1;
                if let Some(max) = max_packets {
                    if count >= max {
                        break;
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Benchmarks RTT, jitter, and packet loss through `osf-relay` for `room_code`.
pub fn benchmark_relay_room(
    relay_addr: &str,
    room_code: &str,
    peer_id: &str,
    count: usize,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<BenchmarkReport> {
    if count == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "count must be > 0"));
    }
    let addr: SocketAddr = relay_addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, format!("no address resolved for {relay_addr}")))?;

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

    let keepalive = build_relay_packet(room_code, peer_id, &[])?;
    sock.send_to(&keepalive, addr)?;

    let mut sent_times: HashMap<u32, Instant> = HashMap::with_capacity(count);
    let mut rtts = Vec::with_capacity(count);
    let mut buf = [0u8; 1500];

    for seq in 0..count {
        let mut payload = [0u8; 16];
        payload[..8].copy_from_slice(BENCH_MAGIC);
        payload[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
        let pkt = build_relay_packet(room_code, peer_id, &payload)?;
        sent_times.insert(seq as u32, Instant::now());
        sock.send_to(&pkt, addr)?;

        if interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }

        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 8 + 12 && &buf[8..16] == BENCH_MAGIC {
                let rseq = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }

    let drain_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while !sent_times.is_empty() && Instant::now() < drain_deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 8 + 12 && &buf[8..16] == BENCH_MAGIC => {
                let rseq = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    Ok(compute_report(
        &format!("relay:{relay_addr} room:{}", room_code.trim().to_ascii_uppercase()),
        count,
        &rtts,
    ))
}

fn discover_public_addr(sock: &UdpSocket, stun_server: &str) -> Result<SocketAddr> {
    crate::diagnostics::query_stun_on_socket(sock, stun_server)
        .map_err(|e| Error::new(ErrorKind::Other, format!("STUN failed: {e}")))
}

fn mqtt_exchange_peer(
    signal_server: &str,
    room_code: &str,
    my_role: &str,
    peer_role: &str,
    my_addr: SocketAddr,
    timeout: Duration,
) -> Result<SocketAddr> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let code = crate::rendezvous::normalize_room_code(room_code)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    crate::rendezvous::check_public_mqtt_room_code_policy(signal_server, &code, false, false)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let topic = crate::mqtt_crypto::mqtt_room_all_topic(&code, None);
    let my_msg = format!("{my_role}={my_addr}");
    let peer_prefix = format!("{peer_role}=");

    let brokers = crate::rendezvous::resolve_mqtt_brokers_with_policy(signal_server, false)
        .map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;
    let broker = brokers
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "no MQTT broker resolved"))?;

    let mut addrs = std::net::ToSocketAddrs::to_socket_addrs(&(broker.host.as_str(), broker.port))?;
    let addr = addrs
        .next()
        .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, "MQTT broker resolution failed"))?;
    crate::mqtt_crypto::verify_resolved_addr_security(broker, addr)
        .map_err(|e| Error::new(ErrorKind::PermissionDenied, e))?;

    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    tcp.set_read_timeout(Some(Duration::from_millis(500)))?;
    let mut tls_opt = if broker.use_tls {
        let tls_cfg = crate::mqtt_crypto::build_rustls_client_config(broker.pin_sha256)
            .map_err(|e| Error::new(ErrorKind::Other, e))?;
        let sname = rustls::pki_types::ServerName::try_from(broker.host.clone())
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "invalid TLS server name"))?;
        let conn = rustls::ClientConnection::new(tls_cfg, sname)
            .map_err(|e| Error::new(ErrorKind::Other, e.to_string()))?;
        let mut owned = rustls::StreamOwned::new(conn, tcp.try_clone()?);
        owned.flush()?;
        Some(owned)
    } else {
        None
    };
    let mut plain = tcp;
    let stream: &mut dyn Write = if let Some(ref mut t) = tls_opt {
        t
    } else {
        &mut plain
    };

    let cid = {
        use rand::RngCore;
        format!("c{:016x}", rand::rngs::OsRng.next_u64())
    };
    stream.write_all(&crate::rendezvous::build_connect_packet(&cid, 30))?;
    let _ = stream.flush();
    let mut ack = [0u8; 4];
    if let Some(ref mut t) = tls_opt {
        t.read_exact(&mut ack)?;
    } else {
        plain.read_exact(&mut ack)?;
    }

    let env_key = zeroize::Zeroizing::new(crate::mqtt_crypto::derive_mqtt_envelope_key(room_code, None));
    let stream: &mut dyn Write = if let Some(ref mut t) = tls_opt {
        t
    } else {
        &mut plain
    };
    stream.write_all(&crate::rendezvous::build_subscribe_packet(1, &topic))?;
    let sealed = crate::mqtt_crypto::seal_mqtt_envelope(&env_key, &topic, my_msg.as_bytes())
        .map_err(|e| Error::new(ErrorKind::Other, e))?;
    stream.write_all(&crate::rendezvous::build_publish_packet(&topic, &sealed))?;
    let _ = stream.flush();

    let deadline = Instant::now() + timeout;
    let mut last_pub = Instant::now();
    let mut nonce_cache = crate::mqtt_crypto::MqttNonceReplayCache::new(4096);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        if last_pub.elapsed() >= Duration::from_secs(1) {
            let sealed_re =
                crate::mqtt_crypto::seal_mqtt_envelope(&env_key, &topic, my_msg.as_bytes())
                    .map_err(|e| Error::new(ErrorKind::Other, e))?;
            let w: &mut dyn Write = if let Some(ref mut t) = tls_opt {
                t
            } else {
                &mut plain
            };
            let _ = w.write_all(&crate::rendezvous::build_publish_packet(&topic, &sealed_re));
            let _ = w.flush();
            last_pub = Instant::now();
        }
        let read_res = if let Some(ref mut t) = tls_opt {
            t.read(&mut buf)
        } else {
            plain.read(&mut buf)
        };
        match read_res {
            Ok(0) => break,
            Ok(n) => {
                // Scan for PUBLISH packet (type 0x30..0x3F)
                let mut idx = 0;
                while idx + 2 < n {
                    if (buf[idx] & 0xF0) == 0x30 {
                        if let Some((rem_len, hdr_len)) = crate::rendezvous::decode_remaining_len(&buf[idx + 1..n]) {
                            let end = (idx + 1 + hdr_len + rem_len).min(n);
                            if let Some((t, raw_payload)) = crate::rendezvous::parse_publish_payload(buf[idx], &buf[idx + 1 + hdr_len..end]) {
                                if t != topic {
                                    idx = end;
                                    continue;
                                }
                                if let Ok((payload, env_nonce)) =
                                    crate::mqtt_crypto::open_mqtt_envelope_with_nonce(
                                        &env_key,
                                        t,
                                        raw_payload,
                                    )
                                {
                                    if !nonce_cache.check_and_insert(env_nonce) {
                                        idx = end;
                                        continue;
                                    }
                                    if let Ok(s) = std::str::from_utf8(&payload) {
                                        if let Some(rest) = s.strip_prefix(&peer_prefix) {
                                            if let Ok(addr) = rest.trim().parse::<SocketAddr>() {
                                                if addr.port() == 0
                                                    || !crate::diagnostics::is_valid_p2p_ip(addr.ip())
                                                {
                                                    idx = end;
                                                    continue;
                                                }
                                                if let Ok(sealed_final) = crate::mqtt_crypto::seal_mqtt_envelope(&env_key, &topic, my_msg.as_bytes()) {
                                                    let w: &mut dyn Write = if let Some(ref mut t) = tls_opt {
                                                        t
                                                    } else {
                                                        &mut plain
                                                    };
                                                    let _ = w.write_all(&crate::rendezvous::build_publish_packet(&topic, &sealed_final));
                                                    let _ = w.flush();
                                                }
                                                return Ok(addr);
                                            }
                                        }
                                    }
                                }
                            }
                            idx = end;
                            continue;
                        }
                    }
                    idx += 1;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => continue,
            Err(e) => return Err(e),
        }
    }

    Err(Error::new(
        ErrorKind::TimedOut,
        format!("timed out waiting for {peer_role} in room {room_code}"),
    ))
}

fn punch_hole(sock: &UdpSocket, peer: SocketAddr) {
    for _ in 0..8 {
        let _ = sock.send_to(b"OSFPUNCH", peer);
        std::thread::sleep(Duration::from_millis(40));
    }
}

/// Listens for a P2P peer via STUN + MQTT hole-punching and echoes `OSFBENCH` packets.
pub fn run_p2p_echo_server(
    signal_server: &str,
    stun_server: &str,
    room_code: &str,
) -> Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let pub_addr = discover_public_addr(&sock, stun_server)?;
    println!("Public endpoint: {pub_addr}. Waiting for peer in room {}...", room_code.trim().to_ascii_uppercase());

    let peer_addr = mqtt_exchange_peer(
        signal_server,
        room_code,
        "host",
        "client",
        pub_addr,
        Duration::from_secs(30),
    )?;
    println!("Found peer {peer_addr}, punching NAT...");
    punch_hole(&sock, peer_addr);
    println!("NAT punched! Echoing OSFBENCH packets from {peer_addr}...");

    let mut buf = [0u8; 1500];
    let mut window_start = Instant::now();
    let mut window_count: u32 = 0;
    loop {
        let (n, from) = sock.recv_from(&mut buf)?;
        if from == peer_addr
            && n >= BENCH_MAGIC.len()
            && n <= MAX_ECHO_PACKET_LEN
            && &buf[..BENCH_MAGIC.len()] == BENCH_MAGIC
        {
            if window_start.elapsed() >= Duration::from_secs(1) {
                window_start = Instant::now();
                window_count = 0;
            }
            if window_count >= MAX_ECHO_PACKETS_PER_SEC {
                continue;
            }
            window_count += 1;
            sock.send_to(&buf[..n], from)?;
        }
    }
}

/// Benchmarks direct P2P RTT, jitter, and packet loss via STUN + MQTT hole-punching.
pub fn benchmark_p2p_room(
    signal_server: &str,
    stun_server: &str,
    room_code: &str,
    count: usize,
    interval_ms: u64,
    timeout_ms: u64,
) -> Result<BenchmarkReport> {
    if count == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "count must be > 0"));
    }
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    let pub_addr = discover_public_addr(&sock, stun_server)?;
    println!("Public endpoint: {pub_addr}. Connecting to host in room {}...", room_code.trim().to_ascii_uppercase());

    let peer_addr = mqtt_exchange_peer(
        signal_server,
        room_code,
        "client",
        "host",
        pub_addr,
        Duration::from_secs(30),
    )?;
    println!("Found host {peer_addr}, punching NAT...");
    punch_hole(&sock, peer_addr);

    sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    let mut sent_times: HashMap<u32, Instant> = HashMap::with_capacity(count);
    let mut rtts = Vec::with_capacity(count);
    let mut buf = [0u8; 1500];

    for seq in 0..count {
        let mut pkt = [0u8; 16];
        pkt[..8].copy_from_slice(BENCH_MAGIC);
        pkt[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
        sent_times.insert(seq as u32, Instant::now());
        sock.send_to(&pkt, peer_addr)?;

        if interval_ms > 0 {
            std::thread::sleep(Duration::from_millis(interval_ms));
        }

        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            if n >= 12 && &buf[..8] == BENCH_MAGIC {
                let rseq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }

    let drain_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while !sent_times.is_empty() && Instant::now() < drain_deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 12 && &buf[..8] == BENCH_MAGIC => {
                let rseq = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                if let Some(t0) = sent_times.remove(&rseq) {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }

    Ok(compute_report(
        &format!("p2p:{peer_addr} room:{}", room_code.trim().to_ascii_uppercase()),
        count,
        &rtts,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_stats_handles_loss_and_jitter() {
        let report = compute_report("1.2.3.4:3478", 5, &[10.0, 20.0, 15.0]);
        assert_eq!(report.sent, 5);
        assert_eq!(report.received, 3);
        assert_eq!(report.lost, 2);
        assert!((report.loss_pct - 40.0).abs() < 0.01);
        assert_eq!(report.min_ms, Some(10.0));
        assert_eq!(report.max_ms, Some(20.0));
        assert_eq!(report.avg_ms, Some(15.0));
        assert_eq!(report.jitter_ms, Some(7.5));
    }

    #[test]
    fn benchmark_udp_echo_loopback() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            for _ in 0..5 {
                let (n, peer) = sock.recv_from(&mut buf).unwrap();
                sock.send_to(&buf[..n], peer).unwrap();
            }
        });

        let report = benchmark_udp_target(&addr.to_string(), 5, 5, 500).unwrap();
        handle.join().unwrap();
        assert_eq!(report.sent, 5);
        assert_eq!(report.received, 5);
        assert_eq!(report.lost, 0);
        assert_eq!(report.loss_pct, 0.0);
    }

    #[test]
    fn mqtt_exchange_peer_rejects_loopback_endpoint() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let room = "BENCHROOM1234567";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let broker_addr = listener.local_addr().unwrap();

        let broker_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            // Read CONNECT and reply CONNACK.
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(&[0x20, 0x02, 0x00, 0x00]);
            let _ = stream.flush();
            // Read SUBSCRIBE/PUBLISH from client.
            let _ = stream.read(&mut buf);
            // Send spoofed loopback endpoint in a valid v2 envelope.
            let topic = crate::mqtt_crypto::mqtt_room_all_topic(room, None);
            let env_key = crate::mqtt_crypto::derive_mqtt_envelope_key(room, None);
            let sealed =
                crate::mqtt_crypto::seal_mqtt_envelope(&env_key, &topic, b"host=127.0.0.1:12345")
                    .unwrap();
            let pub_pkt = crate::rendezvous::build_publish_packet(&topic, &sealed);
            let _ = stream.write_all(&pub_pkt);
            let _ = stream.flush();
            std::thread::sleep(Duration::from_millis(150));
        });

        let res = mqtt_exchange_peer(
            &format!("mqtt://{broker_addr}"),
            room,
            "client",
            "host",
            "203.0.113.1:5000".parse().unwrap(),
            Duration::from_millis(400),
        );
        let _ = broker_thread.join();
        assert!(
            res.is_err(),
            "mqtt_exchange_peer must reject loopback endpoint, got: {res:?}"
        );
    }

    #[test]
    fn benchmark_stun_uses_random_tx_id_and_ignores_spoofed_source() {
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let spoofer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();

        let h = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, client_addr) = srv.recv_from(&mut buf).unwrap();
            assert!(n >= 20);
            let mut tx_id = [0u8; 12];
            tx_id.copy_from_slice(&buf[8..20]);
            // Send spoofed STUN response from a different socket (spoofer != srv).
            let mut resp = [0u8; 20];
            resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
            resp[2..4].copy_from_slice(&0u16.to_be_bytes());
            resp[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            resp[8..20].copy_from_slice(&tx_id);
            let _ = spoofer.send_to(&resp, client_addr);
            tx_id
        });

        let report = benchmark_stun(&srv_addr.to_string(), 1, 0, 250).unwrap();
        let tx_id = h.join().unwrap();
        assert_ne!(
            &tx_id[4..12],
            b"OSFB\0\0\0\0",
            "STUN tx_id must be random, not predictable OSFB pattern"
        );
        assert_eq!(
            report.received, 0,
            "STUN response from spoofed source IP/port must be ignored"
        );
    }
}
