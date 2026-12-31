use crate::room::{RoomRegistry, MAX_ROOM_CODE_LEN, MIN_ROOM_CODE_LEN};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::HashMap;
use std::hash::Hash;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tracing::{info, warn};

type HmacSha256 = Hmac<Sha256>;

/// Authenticated, replay-protected v3 UDP relay packet format:
/// `[0x03][room_len: u8 (6..=32)][room_code][8B peer_id][8B counter LE][16B HMAC-SHA256 tag][payload]`
/// Legacy unauthenticated v1/v2 packets and counterless v3 packets are strictly rejected.
pub const RELAY_V3_VERSION: u8 = 0x03;
pub const RELAY_V3_TAG_LEN: usize = 16;
pub const PEER_ID_LEN: usize = 8;
pub const COUNTER_LEN: usize = 8;
pub const MAX_UDP_RELAY_PAYLOAD: usize = 2048;

const UDP_IP_REFILL_PER_SEC: f64 = 2_000.0;
const UDP_IP_BURST: f64 = 400.0;
const UDP_ROOM_REFILL_PER_SEC: f64 = 8_000.0;
const UDP_ROOM_BURST: f64 = 1_600.0;
const MAX_RATE_TRACKED_KEYS: usize = 16_384;
const RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const RATE_ENTRY_IDLE_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, Default)]
pub struct UdpRelayOptions {
    /// When false (default), a peer's UDP source IP must match its TCP signaling IP
    /// before binding/migrating `udp_addr` (prevents arbitrary-target UDP reflection).
    pub allow_cross_ip_udp: bool,
}

#[cfg(windows)]
fn disable_udp_connreset(socket: &UdpSocket) {
    use std::os::windows::io::AsRawSocket;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            dw_io_control_code: u32,
            lpv_in_buffer: *mut std::ffi::c_void,
            cb_in_buffer: u32,
            lpv_out_buffer: *mut std::ffi::c_void,
            cb_out_buffer: u32,
            lpcb_bytes_returned: *mut u32,
            lp_overlapped: *mut std::ffi::c_void,
            lp_completion_routine: *mut std::ffi::c_void,
        ) -> i32;
    }
    let mut enable: u32 = 0;
    let mut bytes_returned: u32 = 0;
    let raw = socket.as_raw_socket() as usize;
    // SAFETY: valid socket handle, stack-local input/output pointers with exact sizes, no overlapped I/O.
    unsafe {
        let _ = WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&mut enable as *mut u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
    }
}

#[cfg(not(windows))]
fn disable_udp_connreset(_socket: &UdpSocket) {}

struct UdpBucket {
    tokens: f64,
    last: Instant,
}

impl UdpBucket {
    fn new(burst: f64) -> Self {
        Self {
            tokens: burst,
            last: Instant::now(),
        }
    }

    fn allow_cost(&mut self, now: Instant, cost: f64, refill: f64, burst: f64) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * refill).min(burst);
        let required = cost.max(1.0);
        if self.tokens >= required {
            self.tokens -= required;
            true
        } else {
            false
        }
    }
}

struct BoundedRateTable<K> {
    map: HashMap<K, UdpBucket>,
    overflow: UdpBucket,
    max_keys: usize,
    last_sweep: Instant,
}

impl<K: Eq + Hash> BoundedRateTable<K> {
    fn new(max_keys: usize, burst: f64) -> Self {
        Self {
            map: HashMap::new(),
            overflow: UdpBucket::new(burst),
            max_keys,
            last_sweep: Instant::now(),
        }
    }

    fn allow_cost(&mut self, key: K, cost: f64, now: Instant, refill: f64, burst: f64) -> bool {
        if let Some(bucket) = self.map.get_mut(&key) {
            return bucket.allow_cost(now, cost, refill, burst);
        }
        if self.map.len() >= self.max_keys {
            if now.saturating_duration_since(self.last_sweep) >= RATE_SWEEP_INTERVAL {
                self.last_sweep = now;
                self.map
                    .retain(|_, b| now.saturating_duration_since(b.last).as_secs() < RATE_ENTRY_IDLE_SECS);
            }
            if self.map.len() >= self.max_keys {
                return self.overflow.allow_cost(now, cost, refill, burst);
            }
        }
        let mut bucket = UdpBucket::new(burst);
        let ok = bucket.allow_cost(now, cost, refill, burst);
        self.map.insert(key, bucket);
        ok
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayPacket<'a> {
    pub room_code: String,
    pub peer_id: String,
    pub counter: u64,
    pub header_prefix: &'a [u8],
    pub tag: [u8; RELAY_V3_TAG_LEN],
    pub payload: &'a [u8],
}

pub fn parse_relay_packet(buf: &[u8]) -> Option<RelayPacket<'_>> {
    if buf.len() < 2 || buf[0] != RELAY_V3_VERSION {
        return None;
    }
    let room_len = buf[1] as usize;
    if !(MIN_ROOM_CODE_LEN..=MAX_ROOM_CODE_LEN).contains(&room_len) {
        return None;
    }
    let peer_end = 2 + room_len + PEER_ID_LEN;
    let prefix_end = peer_end + COUNTER_LEN;
    let tag_end = prefix_end + RELAY_V3_TAG_LEN;
    if buf.len() < tag_end {
        return None;
    }
    let room_raw = &buf[2..2 + room_len];
    if !room_raw.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    let room_code = std::str::from_utf8(room_raw).ok()?.to_ascii_uppercase();
    let peer_raw = &buf[2 + room_len..peer_end];
    if !peer_raw.iter().all(u8::is_ascii_alphanumeric) {
        return None;
    }
    let peer_id = std::str::from_utf8(peer_raw).ok()?.to_string();
    let mut ctr_bytes = [0u8; COUNTER_LEN];
    ctr_bytes.copy_from_slice(&buf[peer_end..prefix_end]);
    let counter = u64::from_le_bytes(ctr_bytes);
    if counter == 0 {
        return None;
    }
    let mut tag = [0u8; RELAY_V3_TAG_LEN];
    tag.copy_from_slice(&buf[prefix_end..tag_end]);
    Some(RelayPacket {
        room_code,
        peer_id,
        counter,
        header_prefix: &buf[..prefix_end],
        tag,
        payload: &buf[tag_end..],
    })
}

pub fn verify_relay_tag(
    udp_token: &[u8; 16],
    header_prefix: &[u8],
    payload: &[u8],
    tag: &[u8; RELAY_V3_TAG_LEN],
) -> bool {
    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(udp_token) else {
        return false;
    };
    mac.update(b"osf-relay-udp-v3:");
    mac.update(header_prefix);
    mac.update(payload);
    let full = mac.finalize().into_bytes();
    use subtle::ConstantTimeEq;
    full[..RELAY_V3_TAG_LEN].ct_eq(tag).into()
}

pub fn encode_relay_packet(
    room_code: &str,
    peer_id: &str,
    udp_token: &[u8; 16],
    counter: u64,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if counter == 0 {
        return None;
    }
    let code = crate::room::normalize_room_code(room_code).ok()?;
    if peer_id.len() != PEER_ID_LEN || !peer_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let prefix_end = 2 + code.len() + PEER_ID_LEN + COUNTER_LEN;
    let mut out = Vec::with_capacity(prefix_end + RELAY_V3_TAG_LEN + payload.len());
    out.push(RELAY_V3_VERSION);
    out.push(code.len() as u8);
    out.extend_from_slice(code.as_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(udp_token).ok()?;
    mac.update(b"osf-relay-udp-v3:");
    mac.update(&out[..prefix_end]);
    mac.update(payload);
    let full = mac.finalize().into_bytes();
    out.extend_from_slice(&full[..RELAY_V3_TAG_LEN]);
    out.extend_from_slice(payload);
    Some(out)
}

pub fn build_forwarded_packet(sender_peer_id: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PEER_ID_LEN + payload.len());
    out.extend_from_slice(sender_peer_id.as_bytes());
    out.extend_from_slice(payload);
    out
}

pub async fn run_udp_relay(bind_addr: SocketAddr, registry: RoomRegistry) -> anyhow::Result<()> {
    run_udp_relay_with_options(bind_addr, registry, UdpRelayOptions::default()).await
}

pub async fn run_udp_relay_with_options(
    bind_addr: SocketAddr,
    registry: RoomRegistry,
    options: UdpRelayOptions,
) -> anyhow::Result<()> {
    let socket = UdpSocket::bind(bind_addr).await?;
    info!("UDP packet relay (v3 authenticated + replay-protected) listening on udp://{bind_addr}");
    serve_udp_socket_with_options(socket, registry, options).await
}

pub async fn serve_udp_socket(socket: UdpSocket, registry: RoomRegistry) -> anyhow::Result<()> {
    serve_udp_socket_with_options(socket, registry, UdpRelayOptions::default()).await
}

pub async fn serve_udp_socket_with_options(
    socket: UdpSocket,
    registry: RoomRegistry,
    options: UdpRelayOptions,
) -> anyhow::Result<()> {
    disable_udp_connreset(&socket);
    let mut buf = vec![0u8; 4096];
    let mut ip_limits: BoundedRateTable<IpAddr> =
        BoundedRateTable::new(MAX_RATE_TRACKED_KEYS, UDP_IP_BURST);
    let mut room_limits: BoundedRateTable<String> =
        BoundedRateTable::new(MAX_RATE_TRACKED_KEYS, UDP_ROOM_BURST);

    loop {
        let (len, src_addr) = match socket.recv_from(&mut buf).await {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset
                        | ErrorKind::ConnectionAborted
                        | ErrorKind::WouldBlock
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => {
                warn!("UDP recv_from error: {err}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let now = Instant::now();
        // Pre-auth per-IP rate limit only; room_limits is enforced strictly POST-HMAC + replay check.
        if !ip_limits.allow_cost(src_addr.ip(), 1.0, now, UDP_IP_REFILL_PER_SEC, UDP_IP_BURST) {
            continue;
        }

        let Some(pkt) = parse_relay_packet(&buf[..len]) else {
            continue;
        };
        if pkt.payload.len() > MAX_UDP_RELAY_PAYLOAD {
            continue;
        }

        // Fast path: verify HMAC and check replay window under read lock only.
        let fast_res: Option<(bool, Vec<SocketAddr>)> = {
            let guard = registry.read().await;
            let Some(room) = guard.get(&pkt.room_code) else {
                continue;
            };
            let Some(sender) = room.peers.get(&pkt.peer_id) else {
                continue;
            };
            let needs_addr_update = sender.udp_addr != Some(src_addr);
            if needs_addr_update && !options.allow_cross_ip_udp && src_addr.ip() != sender.signal_ip
            {
                continue;
            }
            let require_strictly_newer = sender.udp_addr.is_some() && needs_addr_update;
            if !sender
                .udp_replay
                .lock()
                .unwrap()
                .check_fresh(pkt.counter, require_strictly_newer)
            {
                continue;
            }
            if !verify_relay_tag(&sender.udp_token, pkt.header_prefix, pkt.payload, &pkt.tag) {
                continue;
            }
            if needs_addr_update {
                Some((true, Vec::new()))
            } else {
                if !sender.udp_replay.lock().unwrap().accept_and_mark(pkt.counter, false) {
                    continue;
                }
                if pkt.payload.is_empty() {
                    Some((false, Vec::new()))
                } else {
                    let mut targets: Vec<SocketAddr> = room
                        .peers
                        .iter()
                        .filter(|(pid, _)| pid.as_str() != pkt.peer_id)
                        .filter_map(|(_, entry)| entry.udp_addr)
                        .collect();
                    targets.sort_unstable();
                    targets.dedup();
                    Some((false, targets))
                }
            }
        };

        let targets = match fast_res {
            Some((true, _)) => {
                // Slow path: initial bind or authenticated NAT migration (requires strictly newer counter).
                let mut guard = registry.write().await;
                let Some(room) = guard.get_mut(&pkt.room_code) else {
                    continue;
                };
                if room
                    .peers
                    .iter()
                    .any(|(pid, e)| pid != &pkt.peer_id && e.udp_addr == Some(src_addr))
                {
                    continue;
                }
                let Some(sender) = room.peers.get_mut(&pkt.peer_id) else {
                    continue;
                };
                if !options.allow_cross_ip_udp && src_addr.ip() != sender.signal_ip {
                    continue;
                }
                let needs_addr_update = sender.udp_addr != Some(src_addr);
                let require_strictly_newer = sender.udp_addr.is_some() && needs_addr_update;
                if !verify_relay_tag(&sender.udp_token, pkt.header_prefix, pkt.payload, &pkt.tag) {
                    continue;
                }
                if !sender
                    .udp_replay
                    .lock()
                    .unwrap()
                    .accept_and_mark(pkt.counter, require_strictly_newer)
                {
                    continue;
                }
                sender.udp_addr = Some(src_addr);
                if pkt.payload.is_empty() {
                    continue;
                }
                let mut targets: Vec<SocketAddr> = room
                    .peers
                    .iter()
                    .filter(|(pid, _)| pid.as_str() != pkt.peer_id)
                    .filter_map(|(_, entry)| entry.udp_addr)
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                targets
            }
            Some((false, t)) => t,
            None => continue,
        };

        if targets.is_empty() {
            continue;
        }

        // Enforce room_limits strictly AFTER HMAC verification and replay-window acceptance
        // and charge proportionally to outbound fan-out count.
        if !room_limits.allow_cost(
            pkt.room_code.clone(),
            targets.len() as f64,
            now,
            UDP_ROOM_REFILL_PER_SEC,
            UDP_ROOM_BURST,
        ) {
            continue;
        }

        let forwarded = build_forwarded_packet(&pkt.peer_id, pkt.payload);
        for dst in targets {
            if let Err(err) = socket.send_to(&forwarded, dst).await {
                warn!("UDP forward error to {dst}: {err}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verifies_and_builds_v3_relay_frames() {
        let token = [0x33u8; 16];
        assert!(encode_relay_packet("a3f91c", "deadbeef", &token, 0, b"nope").is_none());
        let raw = encode_relay_packet("a3f91c", "deadbeef", &token, 42, b"\x01\x02\x03\x04")
            .expect("valid v3 packet");
        let pkt = parse_relay_packet(&raw).expect("parsed v3 packet");
        assert_eq!(pkt.room_code, "A3F91C");
        assert_eq!(pkt.peer_id, "deadbeef");
        assert_eq!(pkt.counter, 42);
        assert_eq!(pkt.payload, b"\x01\x02\x03\x04");
        assert!(verify_relay_tag(&token, pkt.header_prefix, pkt.payload, &pkt.tag));
        assert!(!verify_relay_tag(&[0x44u8; 16], pkt.header_prefix, pkt.payload, &pkt.tag));
        assert!(!verify_relay_tag(&token, pkt.header_prefix, b"tampered", &pkt.tag));

        // Mutating the counter invalidates the HMAC tag.
        let mut tampered_ctr = raw.clone();
        tampered_ctr[16] ^= 0x01;
        let pkt_bad = parse_relay_packet(&tampered_ctr).unwrap();
        assert!(!verify_relay_tag(&token, pkt_bad.header_prefix, pkt_bad.payload, &pkt_bad.tag));

        let fwd = build_forwarded_packet(&pkt.peer_id, pkt.payload);
        assert_eq!(fwd, b"deadbeef\x01\x02\x03\x04");
    }

    #[test]
    fn rejects_legacy_v1_v2_and_short_packets() {
        assert!(parse_relay_packet(b"short").is_none());
        assert!(parse_relay_packet(b"A3F91Cdeadbeef\x01\x02\x03\x04").is_none());
        let mut v2 = vec![0x02, 6];
        v2.extend_from_slice(b"A3F91Cdeadbeefpayload");
        assert!(parse_relay_packet(&v2).is_none());
    }

    #[test]
    fn bounded_rate_table_hard_caps_keys_without_unbounded_growth() {
        let mut table: BoundedRateTable<u32> = BoundedRateTable::new(4, 10.0);
        let now = Instant::now();
        for i in 0..4 {
            assert!(table.allow_cost(i, 1.0, now, 1.0, 10.0));
        }
        assert_eq!(table.map.len(), 4);
        // Distinct keys beyond max_keys must NOT grow map and must share overflow bucket.
        for i in 4..20 {
            let _ = table.allow_cost(i, 1.0, now, 0.0, 10.0);
        }
        assert_eq!(table.map.len(), 4);
        assert!(!table.allow_cost(999, 1.0, now, 0.0, 10.0));
    }

    #[test]
    fn udp_bucket_charges_fanout_cost_proportionally() {
        let mut bucket = UdpBucket::new(5.0);
        let now = Instant::now();
        assert!(bucket.allow_cost(now, 3.0, 0.0, 5.0));
        assert!(!bucket.allow_cost(now, 3.0, 0.0, 5.0));
        assert!(bucket.allow_cost(now, 2.0, 0.0, 5.0));
    }
}
