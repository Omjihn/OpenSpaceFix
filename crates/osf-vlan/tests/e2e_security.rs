use osf_relay::{room, signaling, udp_relay};
use osf_vlan::{
    crypto::parse_osfe_header,
    transport::{encode_relay_keepalive, encode_relay_payload, unwrap_incoming_vlan_datagram},
    EncryptionMode, NodeIdentity, OutboundSignal, RoomAccessCoordinator, RoomSecurityConfig,
    VlanControlCommand, OSFE_MAGIC,
};
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

async fn write_json_line(writer: &mut OwnedWriteHalf, value: &Value) {
    let mut raw = serde_json::to_string(value).unwrap();
    raw.push('\n');
    writer.write_all(raw.as_bytes()).await.unwrap();
}

async fn read_raw_and_json(reader: &mut BufReader<OwnedReadHalf>) -> (String, Value) {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("timed out reading signaling frame")
        .unwrap();
    assert!(n > 0);
    let val: Value = serde_json::from_str(line.trim()).unwrap();
    (line, val)
}

async fn send_signals(writer: &mut OwnedWriteHalf, signals: &[OutboundSignal]) {
    for sig in signals {
        write_json_line(
            writer,
            &serde_json::json!({
                "type": "signal",
                "target_peer": sig.target_peer,
                "payload": sig.payload,
            }),
        )
        .await;
    }
}

#[tokio::test]
async fn live_relay_v2_long_room_e2ee_and_mandatory_host_approval_prevent_ip_leak() {
    let registry = room::new_registry();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_code = "OPENROOM24CHARSECURETEST";
    let sec = RoomSecurityConfig::default(); // Open room -> Mandatory manual host approval + E2EE

    // Host joins 24-char room
    let stream_h = TcpStream::connect(signal_addr).await.unwrap();
    let (rh, mut wh) = stream_h.into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "HostNode"
        }),
    )
    .await;
    let (_, joined_h) = read_raw_and_json(&mut reader_h).await;
    let host_pid = joined_h["peer_id"].as_str().unwrap().to_string();
    let host_tok: [u8; 16] = hex::decode(joined_h["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_h["is_host"], true);

    let udp_h = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let host_secret_stun: SocketAddr = "203.0.113.77:51820".parse().unwrap();
    let host_lan = udp_h.local_addr().unwrap();

    let mut coord_h = RoomAccessCoordinator::new(
        room_code,
        host_pid.clone(),
        "HostNode".to_string(),
        NodeIdentity::generate(),
        &sec,
        true,
        Some(host_pid.clone()),
        Some(host_secret_stun),
        Some(host_lan),
    )
    .unwrap();
    send_signals(&mut wh, &coord_h.initial_actions().signals).await;

    // Client joins the same 24-char room
    let stream_c = TcpStream::connect(signal_addr).await.unwrap();
    let (rc, mut wc) = stream_c.into_split();
    let mut reader_c = BufReader::new(rc);
    write_json_line(
        &mut wc,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "ClientNode"
        }),
    )
    .await;
    let (_, joined_c) = read_raw_and_json(&mut reader_c).await;
    let client_pid = joined_c["peer_id"].as_str().unwrap().to_string();
    let client_tok: [u8; 16] = hex::decode(joined_c["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_c["is_host"], false);
    assert_eq!(joined_c["host_peer_id"], host_pid);

    let udp_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client_secret_stun: SocketAddr = "198.51.100.88:51821".parse().unwrap();
    let client_lan = udp_c.local_addr().unwrap();

    let id_client = NodeIdentity::generate();
    let client_pk = id_client.public_key_bytes();

    let mut coord_c = RoomAccessCoordinator::new(
        room_code,
        client_pid.clone(),
        "ClientNode".to_string(),
        id_client,
        &sec,
        false,
        Some(host_pid.clone()),
        Some(client_secret_stun),
        Some(client_lan),
    )
    .unwrap();
    send_signals(&mut wc, &coord_c.initial_actions().signals).await;

    // Pump initial peer_joined + vlan_hello signals; assert raw wire frames contain ZERO secret IPs!
    for _ in 0..10 {
        let mut progressed = false;
        if let Ok(Ok(n)) = timeout(Duration::from_millis(40), async {
            let mut line = String::new();
            let n = reader_h.read_line(&mut line).await?;
            if n > 0 {
                assert!(!line.contains("198.51.100.88"), "client STUN IP leaked on wire!");
                let v: Value = serde_json::from_str(line.trim()).unwrap();
                match v["type"].as_str() {
                    Some("peer_joined") => {
                        let a = coord_h.on_peer_joined(v["peer_id"].as_str().unwrap());
                        send_signals(&mut wh, &a.signals).await;
                    }
                    Some("signal") => {
                        let a = coord_h.on_signal(v["from_peer"].as_str().unwrap(), &v["payload"]);
                        send_signals(&mut wh, &a.signals).await;
                    }
                    _ => {}
                }
            }
            Ok::<usize, std::io::Error>(n)
        })
        .await
        {
            progressed |= n > 0;
        }
        if let Ok(Ok(n)) = timeout(Duration::from_millis(40), async {
            let mut line = String::new();
            let n = reader_c.read_line(&mut line).await?;
            if n > 0 {
                assert!(!line.contains("203.0.113.77"), "host STUN IP leaked on wire!");
                let v: Value = serde_json::from_str(line.trim()).unwrap();
                if v["type"].as_str() == Some("signal") {
                    let a = coord_c.on_signal(v["from_peer"].as_str().unwrap(), &v["payload"]);
                    send_signals(&mut wc, &a.signals).await;
                }
            }
            Ok::<usize, std::io::Error>(n)
        })
        .await
        {
            progressed |= n > 0;
        }
        if !progressed {
            break;
        }
    }

    // Client MUST be pending on Host, and NEITHER side has an active session yet!
    assert_eq!(coord_h.pending_peers_snapshot().len(), 1);
    assert_eq!(coord_h.pending_peers_snapshot()[0].peer_id, client_pid);
    assert!(!coord_h.has_active_session(&client_pid));
    assert!(!coord_c.has_active_session(&host_pid));

    // Host manually approves Client
    let approve_act = coord_h.handle_command(VlanControlCommand::ApprovePeer {
        pubkey: client_pk,
        add_to_allowlist: false,
    });
    send_signals(&mut wh, &approve_act.signals).await;

    // Pump handshake signals until both sides establish their E2EE session, STILL verifying
    // that the relay's raw TCP stream NEVER sees plaintext STUN IP addresses!
    for _ in 0..15 {
        if coord_h.has_active_session(&client_pid) && coord_c.has_active_session(&host_pid) {
            break;
        }
        if let Ok(Ok(n)) = timeout(Duration::from_millis(50), async {
            let mut line = String::new();
            let n = reader_h.read_line(&mut line).await?;
            if n > 0 {
                assert!(!line.contains("198.51.100.88"), "plaintext IP leaked during handshake!");
                let v: Value = serde_json::from_str(line.trim()).unwrap();
                if v["type"].as_str() == Some("signal") {
                    let a = coord_h.on_signal(v["from_peer"].as_str().unwrap(), &v["payload"]);
                    send_signals(&mut wh, &a.signals).await;
                }
            }
            Ok::<usize, std::io::Error>(n)
        })
        .await
        {
            let _ = n;
        }
        if let Ok(Ok(n)) = timeout(Duration::from_millis(50), async {
            let mut line = String::new();
            let n = reader_c.read_line(&mut line).await?;
            if n > 0 {
                assert!(!line.contains("203.0.113.77"), "plaintext IP leaked during handshake!");
                let v: Value = serde_json::from_str(line.trim()).unwrap();
                if v["type"].as_str() == Some("signal") {
                    let a = coord_c.on_signal(v["from_peer"].as_str().unwrap(), &v["payload"]);
                    send_signals(&mut wc, &a.signals).await;
                }
            }
            Ok::<usize, std::io::Error>(n)
        })
        .await
        {
            let _ = n;
        }
    }

    assert!(coord_h.has_active_session(&client_pid));
    assert!(coord_c.has_active_session(&host_pid));

    // Register both UDP sockets with osf-relay using v3 authenticated keepalives
    let ka_h = encode_relay_keepalive(room_code, &host_pid, &host_tok, 1).unwrap();
    let ka_c = encode_relay_keepalive(room_code, &client_pid, &client_tok, 1).unwrap();
    udp_h.send_to(&ka_h, relay_addr).await.unwrap();
    udp_c.send_to(&ka_c, relay_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Client sends ChaCha20-Poly1305 encrypted OSFE packet through osf-relay v3 UDP forwarder
    let secret_payload = b"\x45\x00\x00\x24TOP_SECRET_HOME_SERVER_SSH_FRAME";
    let osfe = coord_c.seal_unicast(&host_pid, secret_payload).unwrap();
    assert!(!osfe
        .windows(10)
        .any(|w| w == b"TOP_SECRET"));
    let relay_pkt = encode_relay_payload(room_code, &client_pid, &client_tok, 2, &osfe).unwrap();
    udp_c.send_to(&relay_pkt, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(2), udp_h.recv_from(&mut recv_buf))
        .await
        .expect("Host timed out waiting for relayed OSFE frame")
        .unwrap();
    let (relay_sender, inner_osfe) =
        unwrap_incoming_vlan_datagram(&recv_buf[..n], &OSFE_MAGIC).unwrap();
    assert_eq!(relay_sender, Some(client_pid.as_str()));
    let (auth_sender, decrypted) = coord_h.open_osfe(inner_osfe).unwrap();
    assert_eq!(auth_sender, client_pid);
    assert_eq!(decrypted, secret_payload);

    // Authenticated OSFPv2 direct P2P hole-punching between Host and Client local UDP sockets
    let punch_ping = coord_c.encode_punch_for_peer(&host_pid, false).unwrap();
    udp_c.send_to(&punch_ping, host_lan).await.unwrap();
    let (pn, psrc) = timeout(Duration::from_secs(2), udp_h.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(psrc, client_lan);
    let verified = coord_h.verify_incoming_punch(&recv_buf[..pn]).unwrap();
    assert_eq!(verified.sender_peer_id, client_pid);
    assert!(!verified.is_ack);

    sig_handle.abort();
    udp_handle.abort();
}

struct WireNode<'a> {
    pid: &'a str,
    reader: &'a mut BufReader<OwnedReadHalf>,
    writer: &'a mut OwnedWriteHalf,
    coord: &'a mut RoomAccessCoordinator,
}

async fn pump_wire_nodes(nodes: &mut [WireNode<'_>], forbidden_ips: &[&str], rounds: usize) {
    for _ in 0..rounds {
        let mut progressed = false;
        for node in nodes.iter_mut() {
            while let Ok(Ok(n)) = timeout(Duration::from_millis(30), async {
                let mut line = String::new();
                let n = node.reader.read_line(&mut line).await?;
                if n > 0 {
                    for ip in forbidden_ips {
                        assert!(
                            !line.contains(ip),
                            "plaintext IP {ip} leaked on signaling wire to {}: {line}",
                            node.pid
                        );
                    }
                    let v: Value = serde_json::from_str(line.trim()).unwrap();
                    match v["type"].as_str() {
                        Some("peer_joined") => {
                            let a = node.coord.on_peer_joined(v["peer_id"].as_str().unwrap());
                            send_signals(node.writer, &a.signals).await;
                        }
                        Some("peer_left") => {
                            let a = node.coord.on_peer_left(
                                v["peer_id"].as_str().unwrap(),
                                v["host_peer_id"].as_str(),
                            );
                            send_signals(node.writer, &a.signals).await;
                        }
                        Some("signal") => {
                            let a = node
                                .coord
                                .on_signal(v["from_peer"].as_str().unwrap(), &v["payload"]);
                            send_signals(node.writer, &a.signals).await;
                        }
                        _ => {}
                    }
                }
                Ok::<usize, std::io::Error>(n)
            })
            .await
            {
                if n == 0 {
                    break;
                }
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
}

#[tokio::test]
async fn live_three_node_co_host_failover_approval_and_e2ee_traffic() {
    let registry = room::new_registry();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_code = "COHOSTFAILOVER24CHAR2026";
    let id_host = NodeIdentity::generate();
    let id_co = NodeIdentity::generate();
    let id_bob = NodeIdentity::generate();
    let bob_pk = id_bob.public_key_bytes();
    let id_dave = NodeIdentity::generate();
    let dave_pk = id_dave.public_key_bytes();

    let sec = RoomSecurityConfig {
        passphrase: None,
        allowed_pubkeys: Vec::new(),
        approved_pubkeys: Vec::new(),
        co_host_pubkeys: vec![id_co.public_key_bytes()],
        expected_owner_pubkey: None,
        require_manual_approval: true,
        explicit_auto_approve_requested: false,
        encryption: EncryptionMode::Required,
        identity_path: None,
        identity_override: None,
    };

    // Host joins first and registers CoHost pubkey
    let (rh, mut wh) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "HostNode",
            "pubkey_hex": id_host.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_h) = read_raw_and_json(&mut reader_h).await;
    let host_pid = joined_h["peer_id"].as_str().unwrap().to_string();
    let _host_tok: [u8; 16] = hex::decode(joined_h["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_h["is_host"], true);
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "set_co_hosts",
            "co_hosts": [id_co.public_key_hex()],
        }),
    )
    .await;

    // CoHost joins second
    let (rco, mut wco) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_co = BufReader::new(rco);
    write_json_line(
        &mut wco,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "CoHostNode",
            "pubkey_hex": id_co.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_co) = read_raw_and_json(&mut reader_co).await;
    let co_pid = joined_co["peer_id"].as_str().unwrap().to_string();
    let co_tok: [u8; 16] = hex::decode(joined_co["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // Bob joins third
    let (rb, mut wb) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_b = BufReader::new(rb);
    write_json_line(
        &mut wb,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "BobNode",
            "pubkey_hex": id_bob.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_b) = read_raw_and_json(&mut reader_b).await;
    let bob_pid = joined_b["peer_id"].as_str().unwrap().to_string();
    let bob_tok: [u8; 16] = hex::decode(joined_b["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let udp_h = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_co = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let co_lan = udp_co.local_addr().unwrap();
    let bob_lan = udp_b.local_addr().unwrap();

    let forbidden_ips = ["203.0.113.11", "203.0.113.22", "198.51.100.33", "198.51.100.44"];

    let mut coord_h = RoomAccessCoordinator::new(
        room_code,
        host_pid.clone(),
        "HostNode".to_string(),
        id_host,
        &sec,
        true,
        Some(host_pid.clone()),
        Some("203.0.113.11:51001".parse().unwrap()),
        Some(udp_h.local_addr().unwrap()),
    )
    .unwrap();
    let mut coord_co = RoomAccessCoordinator::new(
        room_code,
        co_pid.clone(),
        "CoHostNode".to_string(),
        id_co,
        &sec,
        false,
        Some(host_pid.clone()),
        Some("203.0.113.22:51002".parse().unwrap()),
        Some(co_lan),
    )
    .unwrap();
    let mut coord_b = RoomAccessCoordinator::new(
        room_code,
        bob_pid.clone(),
        "BobNode".to_string(),
        id_bob,
        &sec,
        false,
        Some(host_pid.clone()),
        Some("198.51.100.33:51003".parse().unwrap()),
        Some(bob_lan),
    )
    .unwrap();

    send_signals(&mut wh, &coord_h.initial_actions().signals).await;
    send_signals(&mut wco, &coord_co.initial_actions().signals).await;
    send_signals(&mut wb, &coord_b.initial_actions().signals).await;

    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &host_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &co_pid,
                reader: &mut reader_co,
                writer: &mut wco,
                coord: &mut coord_co,
            },
            WireNode {
                pid: &bob_pid,
                reader: &mut reader_b,
                writer: &mut wb,
                coord: &mut coord_b,
            },
        ],
        &forbidden_ips,
        15,
    )
    .await;

    // Host <-> CoHost auto-established; Bob stays pending on both Host and CoHost
    assert!(coord_h.has_active_session(&co_pid));
    assert!(coord_co.has_active_session(&host_pid));
    assert!(!coord_h.has_active_session(&bob_pid));
    assert!(!coord_co.has_active_session(&bob_pid));
    assert!(!coord_b.has_active_session(&host_pid));
    assert!(!coord_b.has_active_session(&co_pid));
    assert_eq!(coord_h.pending_peers_snapshot().len(), 1);
    assert_eq!(coord_co.pending_peers_snapshot().len(), 1);

    // Host disconnects -> CoHost promoted via live signaling peer_left
    drop(wh);
    drop(reader_h);
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &co_pid,
                reader: &mut reader_co,
                writer: &mut wco,
                coord: &mut coord_co,
            },
            WireNode {
                pid: &bob_pid,
                reader: &mut reader_b,
                writer: &mut wb,
                coord: &mut coord_b,
            },
        ],
        &forbidden_ips,
        8,
    )
    .await;
    assert!(coord_co.is_host());
    assert_eq!(coord_b.host_peer_id(), Some(co_pid.as_str()));

    // Promoted CoHost approves Bob
    let approve_bob = coord_co.handle_command(VlanControlCommand::ApprovePeer {
        pubkey: bob_pk,
        add_to_allowlist: false,
    });
    send_signals(&mut wco, &approve_bob.signals).await;
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &co_pid,
                reader: &mut reader_co,
                writer: &mut wco,
                coord: &mut coord_co,
            },
            WireNode {
                pid: &bob_pid,
                reader: &mut reader_b,
                writer: &mut wb,
                coord: &mut coord_b,
            },
        ],
        &forbidden_ips,
        15,
    )
    .await;

    assert!(coord_co.has_active_session(&bob_pid));
    assert!(coord_b.has_active_session(&co_pid));

    // Bob -> CoHost E2EE unicast and broadcast through live v3 UDP relay + OSFPv2 direct punch
    udp_co
        .send_to(
            &encode_relay_keepalive(room_code, &co_pid, &co_tok, 1).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    udp_b
        .send_to(
            &encode_relay_keepalive(room_code, &bob_pid, &bob_tok, 1).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let osfe_uni = coord_b.seal_unicast(&co_pid, b"COHOST_UNICAST_OK").unwrap();
    let relay_uni = encode_relay_payload(room_code, &bob_pid, &bob_tok, 2, &osfe_uni).unwrap();
    udp_b.send_to(&relay_uni, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(2), udp_co.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    let (rs, inner) = unwrap_incoming_vlan_datagram(&recv_buf[..n], &OSFE_MAGIC).unwrap();
    assert_eq!(rs, Some(bob_pid.as_str()));
    let (sender, pt) = coord_co.open_osfe(inner).unwrap();
    assert_eq!(sender, bob_pid);
    assert_eq!(pt, b"COHOST_UNICAST_OK");

    let bcast_osfe = coord_b.seal_broadcast(b"COHOST_BCAST_OK").unwrap();
    assert!(parse_osfe_header(&bcast_osfe).is_some());
    let relay_bcast = encode_relay_payload(room_code, &bob_pid, &bob_tok, 3, &bcast_osfe).unwrap();
    udp_b.send_to(&relay_bcast, relay_addr).await.unwrap();
    let (nb, _) = timeout(Duration::from_secs(2), udp_co.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    let (_, inner_b) = unwrap_incoming_vlan_datagram(&recv_buf[..nb], &OSFE_MAGIC).unwrap();
    let (sender_b, pt_b) = coord_co.open_osfe(inner_b).unwrap();
    assert_eq!(sender_b, bob_pid);
    assert_eq!(pt_b, b"COHOST_BCAST_OK");

    let punch = coord_b.encode_punch_for_peer(&co_pid, false).unwrap();
    udp_b.send_to(&punch, co_lan).await.unwrap();
    let (np, src) = timeout(Duration::from_secs(2), udp_co.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src, bob_lan);
    let verified = coord_co.verify_incoming_punch(&recv_buf[..np]).unwrap();
    assert_eq!(verified.sender_peer_id, bob_pid);

    // 4th peer Dave joins AFTER Host departed -> stays pending until promoted CoHost approves
    let (rd, mut wd) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_d = BufReader::new(rd);
    write_json_line(
        &mut wd,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "DaveNode",
            "pubkey_hex": id_dave.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_d) = read_raw_and_json(&mut reader_d).await;
    let dave_pid = joined_d["peer_id"].as_str().unwrap().to_string();
    assert_eq!(joined_d["host_peer_id"], co_pid);

    let udp_d = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut coord_d = RoomAccessCoordinator::new(
        room_code,
        dave_pid.clone(),
        "DaveNode".to_string(),
        id_dave,
        &sec,
        false,
        Some(co_pid.clone()),
        Some("198.51.100.44:51004".parse().unwrap()),
        Some(udp_d.local_addr().unwrap()),
    )
    .unwrap();
    send_signals(&mut wd, &coord_d.initial_actions().signals).await;

    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &co_pid,
                reader: &mut reader_co,
                writer: &mut wco,
                coord: &mut coord_co,
            },
            WireNode {
                pid: &bob_pid,
                reader: &mut reader_b,
                writer: &mut wb,
                coord: &mut coord_b,
            },
            WireNode {
                pid: &dave_pid,
                reader: &mut reader_d,
                writer: &mut wd,
                coord: &mut coord_d,
            },
        ],
        &forbidden_ips,
        15,
    )
    .await;

    assert!(!coord_co.has_active_session(&dave_pid));
    assert!(!coord_b.has_active_session(&dave_pid));
    assert_eq!(coord_co.pending_peers_snapshot().len(), 1);
    assert_eq!(coord_co.pending_peers_snapshot()[0].peer_id, dave_pid);

    let approve_dave = coord_co.handle_command(VlanControlCommand::ApprovePeer {
        pubkey: dave_pk,
        add_to_allowlist: false,
    });
    send_signals(&mut wco, &approve_dave.signals).await;
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &co_pid,
                reader: &mut reader_co,
                writer: &mut wco,
                coord: &mut coord_co,
            },
            WireNode {
                pid: &bob_pid,
                reader: &mut reader_b,
                writer: &mut wb,
                coord: &mut coord_b,
            },
            WireNode {
                pid: &dave_pid,
                reader: &mut reader_d,
                writer: &mut wd,
                coord: &mut coord_d,
            },
        ],
        &forbidden_ips,
        15,
    )
    .await;

    for (name, has_a, has_b) in [
        ("CoHost<->Dave", coord_co.has_active_session(&dave_pid), coord_d.has_active_session(&co_pid)),
        ("Bob<->Dave", coord_b.has_active_session(&dave_pid), coord_d.has_active_session(&bob_pid)),
    ] {
        assert!(has_a && has_b, "expected active E2EE mesh for {name}");
    }

    let bob_to_dave = coord_b.seal_unicast(&dave_pid, b"MESH_BOB_TO_DAVE").unwrap();
    let (s_dave, pt_dave) = coord_d.open_osfe(&bob_to_dave).unwrap();
    assert_eq!(s_dave, bob_pid);
    assert_eq!(pt_dave, b"MESH_BOB_TO_DAVE");

    sig_handle.abort();
    udp_handle.abort();
}

#[tokio::test]
async fn live_relay_permanent_room_ownership_blocks_hijack_and_verifies_reconnect() {
    let registry = room::new_registry();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let store_path = std::env::temp_dir().join(format!("osf_vlan_e2e_owner_{nanos}.json"));
    let _ = std::fs::remove_file(&store_path);
    let store = room::OwnershipStore::load_into_registry(store_path.clone(), &registry)
        .await
        .unwrap();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener_with_store(tcp_listener, reg_sig, Some(store))
            .await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_code = "PERMOWNERSHIP2026ABCDEF";
    let id_owner = NodeIdentity::generate();
    let id_friend = NodeIdentity::generate();
    let id_hijack = NodeIdentity::generate();

    let sec_perm = RoomSecurityConfig {
        passphrase: Some("perm-vault-pass".to_string()),
        allowed_pubkeys: vec![id_owner.public_key_bytes(), id_friend.public_key_bytes()],
        approved_pubkeys: Vec::new(),
        co_host_pubkeys: Vec::new(),
        expected_owner_pubkey: Some(id_owner.public_key_bytes()),
        require_manual_approval: false,
        explicit_auto_approve_requested: true,
        encryption: EncryptionMode::Required,
        identity_path: None,
        identity_override: None,
    };

    // 1. Owner binds the Permanent Room using challenge auth
    let (ro, mut wo) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_o = BufReader::new(ro);
    write_json_line(&mut wo, &serde_json::json!({"type": "request_challenge"})).await;
    let (_, chal_o) = read_raw_and_json(&mut reader_o).await;
    let owner_pid = chal_o["peer_id"].as_str().unwrap().to_string();
    let sig_o = osf_vlan::crypto::sign_relay_owner_auth(
        "join_or_create_room",
        room_code,
        &owner_pid,
        chal_o["nonce"].as_str().unwrap(),
        None,
        &id_owner,
    )
    .unwrap();
    write_json_line(
        &mut wo,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Owner",
            "pubkey_hex": id_owner.public_key_hex(),
            "owner_pubkey": id_owner.public_key_hex(),
            "expected_owner_pubkey": id_owner.public_key_hex(),
            "auth_sig": sig_o,
        }),
    )
    .await;
    let (_, joined_o) = read_raw_and_json(&mut reader_o).await;
    assert_eq!(joined_o["is_host"], true);
    assert_eq!(joined_o["owner_pubkey"], id_owner.public_key_hex());

    // Owner disconnects; bound room remains persisted on relay
    drop(wo);
    drop(reader_o);
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 2. Hijacker tries to claim ownership -> rejected; joins as ordinary unprivileged peer
    let (rh, mut wh) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(&mut wh, &serde_json::json!({"type": "request_challenge"})).await;
    let (_, chal_h) = read_raw_and_json(&mut reader_h).await;
    let hijack_pid = chal_h["peer_id"].as_str().unwrap().to_string();
    let sig_h = osf_vlan::crypto::sign_relay_owner_auth(
        "claim_room_ownership",
        room_code,
        &hijack_pid,
        chal_h["nonce"].as_str().unwrap(),
        None,
        &id_hijack,
    )
    .unwrap();
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "claim_room_ownership",
            "code": room_code,
            "owner_pubkey": id_hijack.public_key_hex(),
            "auth_sig": sig_h,
        }),
    )
    .await;
    let (_, err_claim) = read_raw_and_json(&mut reader_h).await;
    assert_eq!(err_claim["type"], "error");
    assert_eq!(err_claim["code"], "ownership_mismatch");

    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Hijacker",
            "pubkey_hex": id_hijack.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_h) = read_raw_and_json(&mut reader_h).await;
    assert_eq!(joined_h["is_host"], false);

    let mut coord_h = RoomAccessCoordinator::new(
        room_code,
        hijack_pid.clone(),
        "Hijacker".to_string(),
        id_hijack,
        &RoomSecurityConfig::default(),
        false,
        None,
        Some("198.51.100.99:40099".parse().unwrap()),
        None,
    )
    .unwrap();

    // 3. Friend connects while Hijacker is sitting in the room -> Friend stays quarantined with ZERO IP leak
    let (rf, mut wf) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_f = BufReader::new(rf);
    write_json_line(
        &mut wf,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Friend",
            "pubkey_hex": id_friend.public_key_hex(),
            "expected_owner_pubkey": id_owner.public_key_hex(),
        }),
    )
    .await;
    let (_, joined_f) = read_raw_and_json(&mut reader_f).await;
    let friend_pid = joined_f["peer_id"].as_str().unwrap().to_string();
    let friend_tok: [u8; 16] = hex::decode(joined_f["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_f["is_host"], false);

    let mut coord_f = RoomAccessCoordinator::new(
        room_code,
        friend_pid.clone(),
        "Friend".to_string(),
        id_friend.clone(),
        &sec_perm,
        false,
        None,
        Some("203.0.113.55:41055".parse().unwrap()),
        None,
    )
    .unwrap();

    send_signals(&mut wh, &coord_h.initial_actions().signals).await;
    send_signals(&mut wf, &coord_f.initial_actions().signals).await;
    let forbidden_friend = ["203.0.113.55"];
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &hijack_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &friend_pid,
                reader: &mut reader_f,
                writer: &mut wf,
                coord: &mut coord_f,
            },
        ],
        &forbidden_friend,
        8,
    )
    .await;
    assert!(!coord_f.is_ownership_satisfied());
    assert!(!coord_f.has_active_session(&hijack_pid));
    assert!(!coord_h.has_active_session(&friend_pid));

    // 4. Legitimate Owner reconnects and reclaims host -> Friend verifies owner and exchanges OSFE over relay
    let (ro2, mut wo2) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_o2 = BufReader::new(ro2);
    write_json_line(&mut wo2, &serde_json::json!({"type": "request_challenge"})).await;
    let (_, chal_o2) = read_raw_and_json(&mut reader_o2).await;
    let owner_pid2 = chal_o2["peer_id"].as_str().unwrap().to_string();
    let sig_o2 = osf_vlan::crypto::sign_relay_owner_auth(
        "join_or_create_room",
        room_code,
        &owner_pid2,
        chal_o2["nonce"].as_str().unwrap(),
        None,
        &id_owner,
    )
    .unwrap();
    write_json_line(
        &mut wo2,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Owner",
            "pubkey_hex": id_owner.public_key_hex(),
            "owner_pubkey": id_owner.public_key_hex(),
            "expected_owner_pubkey": id_owner.public_key_hex(),
            "auth_sig": sig_o2,
        }),
    )
    .await;
    let (_, joined_o2) = read_raw_and_json(&mut reader_o2).await;
    let owner_tok2: [u8; 16] = hex::decode(joined_o2["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_o2["is_host"], true);

    let mut coord_o2 = RoomAccessCoordinator::new(
        room_code,
        owner_pid2.clone(),
        "Owner".to_string(),
        id_owner,
        &sec_perm,
        true,
        Some(owner_pid2.clone()),
        Some("198.51.100.10:40010".parse().unwrap()),
        None,
    )
    .unwrap();
    send_signals(&mut wo2, &coord_o2.initial_actions().signals).await;

    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &owner_pid2,
                reader: &mut reader_o2,
                writer: &mut wo2,
                coord: &mut coord_o2,
            },
            WireNode {
                pid: &friend_pid,
                reader: &mut reader_f,
                writer: &mut wf,
                coord: &mut coord_f,
            },
        ],
        &["203.0.113.55", "198.51.100.10"],
        15,
    )
    .await;

    assert!(coord_f.is_ownership_satisfied());
    assert!(coord_f.has_active_session(&owner_pid2));
    assert!(coord_o2.has_active_session(&friend_pid));

    // Verify encrypted OSFE traffic over relay between Friend and reconnected Owner
    let udp_o = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_f = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp_o
        .send_to(
            &encode_relay_keepalive(room_code, &owner_pid2, &owner_tok2, 1).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    udp_f
        .send_to(
            &encode_relay_keepalive(room_code, &friend_pid, &friend_tok, 1).unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let osfe = coord_f.seal_unicast(&owner_pid2, b"OWNER_RECONNECT_VERIFIED").unwrap();
    let pkt = encode_relay_payload(room_code, &friend_pid, &friend_tok, 2, &osfe).unwrap();
    udp_f.send_to(&pkt, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 512];
    let (n, _) = timeout(Duration::from_secs(2), udp_o.recv_from(&mut recv_buf))
        .await
        .unwrap()
        .unwrap();
    let (rs, inner) = unwrap_incoming_vlan_datagram(&recv_buf[..n], &OSFE_MAGIC).unwrap();
    assert_eq!(rs, Some(friend_pid.as_str()));
    let (sender, pt) = coord_o2.open_osfe(inner).unwrap();
    assert_eq!(sender, friend_pid);
    assert_eq!(pt, b"OWNER_RECONNECT_VERIFIED");

    sig_handle.abort();
    udp_handle.abort();
    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn live_relay_approval_keyed_by_ed25519_persists_across_reconnect_and_revokes_per_key() {
    let registry = room::new_registry();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });

    let room_code = "KEYAPPROVALE2E2026";
    let sec = RoomSecurityConfig::default();
    let id_host = NodeIdentity::generate();
    let id_client = NodeIdentity::generate();
    let client_pk = id_client.public_key_bytes();

    // Host joins room
    let (rh, mut wh) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "HostNode"
        }),
    )
    .await;
    let (_, joined_h) = read_raw_and_json(&mut reader_h).await;
    let host_pid = joined_h["peer_id"].as_str().unwrap().to_string();
    let _host_tok: [u8; 16] = hex::decode(joined_h["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined_h["is_host"], true);

    let mut coord_h = RoomAccessCoordinator::new(
        room_code,
        host_pid.clone(),
        "HostNode".to_string(),
        id_host,
        &sec,
        true,
        Some(host_pid.clone()),
        Some("203.0.113.10:51820".parse().unwrap()),
        None,
    )
    .unwrap();
    send_signals(&mut wh, &coord_h.initial_actions().signals).await;

    // 1. Client joins with first ephemeral peer_id
    let (rc1, mut wc1) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_c1 = BufReader::new(rc1);
    write_json_line(
        &mut wc1,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "ClientNode"
        }),
    )
    .await;
    let (_, joined_c1) = read_raw_and_json(&mut reader_c1).await;
    let client_pid1 = joined_c1["peer_id"].as_str().unwrap().to_string();
    let mut coord_c1 = RoomAccessCoordinator::new(
        room_code,
        client_pid1.clone(),
        "ClientNode".to_string(),
        id_client.clone(),
        &sec,
        false,
        Some(host_pid.clone()),
        Some("198.51.100.21:51821".parse().unwrap()),
        None,
    )
    .unwrap();
    send_signals(&mut wc1, &coord_c1.initial_actions().signals).await;

    let forbidden = ["203.0.113.10", "198.51.100.21", "198.51.100.22", "198.51.100.23"];
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &host_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &client_pid1,
                reader: &mut reader_c1,
                writer: &mut wc1,
                coord: &mut coord_c1,
            },
        ],
        &forbidden,
        10,
    )
    .await;
    assert_eq!(coord_h.pending_peers_snapshot().len(), 1);
    assert!(!coord_h.has_active_session(&client_pid1));

    // Host approves Client by Ed25519 key
    let approve_act = coord_h.handle_command(VlanControlCommand::ApprovePeer {
        pubkey: client_pk,
        add_to_allowlist: false,
    });
    send_signals(&mut wh, &approve_act.signals).await;
    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &host_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &client_pid1,
                reader: &mut reader_c1,
                writer: &mut wc1,
                coord: &mut coord_c1,
            },
        ],
        &forbidden,
        15,
    )
    .await;
    assert!(coord_h.has_active_session(&client_pid1));
    assert!(coord_c1.has_active_session(&host_pid));

    // 2. Client disconnects and reconnects with a brand-new ephemeral peer_id
    drop(wc1);
    drop(reader_c1);

    let (rc2, mut wc2) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_c2 = BufReader::new(rc2);
    write_json_line(
        &mut wc2,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "ClientNode"
        }),
    )
    .await;
    let (_, joined_c2) = read_raw_and_json(&mut reader_c2).await;
    let client_pid2 = joined_c2["peer_id"].as_str().unwrap().to_string();
    assert_ne!(client_pid2, client_pid1);

    let mut coord_c2 = RoomAccessCoordinator::new(
        room_code,
        client_pid2.clone(),
        "ClientNode".to_string(),
        id_client.clone(),
        &sec,
        false,
        Some(host_pid.clone()),
        Some("198.51.100.22:51822".parse().unwrap()),
        None,
    )
    .unwrap();
    send_signals(&mut wc2, &coord_c2.initial_actions().signals).await;

    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &host_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &client_pid2,
                reader: &mut reader_c2,
                writer: &mut wc2,
                coord: &mut coord_c2,
            },
        ],
        &forbidden,
        15,
    )
    .await;
    assert!(coord_h.pending_peers_snapshot().is_empty());
    assert!(coord_h.has_active_session(&client_pid2));
    assert!(coord_c2.has_active_session(&host_pid));

    // 3. Host revokes Client's Ed25519 key -> tears down session and blocks reconnect under a 3rd peer_id
    let revoke_act = coord_h.handle_command(VlanControlCommand::RejectPeer { pubkey: client_pk });
    send_signals(&mut wh, &revoke_act.signals).await;
    assert!(!coord_h.has_active_session(&client_pid2));
    assert!(coord_h.approved_pubkeys_snapshot().is_empty());

    drop(wc2);
    drop(reader_c2);

    let (rc3, mut wc3) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_c3 = BufReader::new(rc3);
    write_json_line(
        &mut wc3,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "ClientNode"
        }),
    )
    .await;
    let (_, joined_c3) = read_raw_and_json(&mut reader_c3).await;
    let client_pid3 = joined_c3["peer_id"].as_str().unwrap().to_string();
    assert_ne!(client_pid3, client_pid2);

    let mut coord_c3 = RoomAccessCoordinator::new(
        room_code,
        client_pid3.clone(),
        "ClientNode".to_string(),
        id_client,
        &sec,
        false,
        Some(host_pid.clone()),
        Some("198.51.100.23:51823".parse().unwrap()),
        None,
    )
    .unwrap();
    send_signals(&mut wc3, &coord_c3.initial_actions().signals).await;

    pump_wire_nodes(
        &mut [
            WireNode {
                pid: &host_pid,
                reader: &mut reader_h,
                writer: &mut wh,
                coord: &mut coord_h,
            },
            WireNode {
                pid: &client_pid3,
                reader: &mut reader_c3,
                writer: &mut wc3,
                coord: &mut coord_c3,
            },
        ],
        &forbidden,
        15,
    )
    .await;
    assert!(!coord_h.has_active_session(&client_pid3));
    assert!(!coord_c3.has_active_session(&host_pid));
    assert!(coord_h.pending_peers_snapshot().is_empty());

    sig_handle.abort();
}
