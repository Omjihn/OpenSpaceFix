//! `OSFV`/`OSFE` data framing, `OSFP` NAT-punching probes, deterministic multi-room
//! virtual subnet mapping, and approval-gated peer routing table.

use osf_core::mqtt_crypto::encode_udp_relay_v3_packet;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const OSFV_MAGIC: [u8; 4] = *b"OSFV";
pub const OSFP_MAGIC: [u8; 4] = *b"OSFP";
pub const DEFAULT_SUBNET_BASE: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 0);
pub const ROOM_CODE_LEN: usize = 6;
pub const PEER_ID_LEN: usize = 8;

/// Deterministically maps an 8-char `peer_id` to a virtual IPv4 in `<subnet_base/24>.2..=.254`.
pub fn virtual_ip_for_peer_in_subnet(subnet_base: Ipv4Addr, peer_id: &str) -> Ipv4Addr {
    let hash = peer_id
        .bytes()
        .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
    let host = ((hash % 253) + 2) as u8;
    let octets = subnet_base.octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], host)
}

/// Deterministically maps an 8-char `peer_id` to a virtual IPv4 in `10.66.0.2..=10.66.0.254`.
pub fn virtual_ip_for_peer(peer_id: &str) -> Ipv4Addr {
    virtual_ip_for_peer_in_subnet(DEFAULT_SUBNET_BASE, peer_id)
}

/// Derives a deterministic `/24` virtual subnet in `10.67.0.0/16 ..= 10.126.255.0/16`
/// from `room_code` so all peers in the same room agree on identical virtual IPs while
/// multiple simultaneous rooms on the same OS avoid `10.66.0.0/24` routing collisions.
pub fn deterministic_subnet_for_room(room_code: &str) -> Ipv4Addr {
    let normalized = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-room-subnet-v1:");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    let second = 67 + (digest[0] % 60); // 67..=126
    let third = digest[1];
    Ipv4Addr::new(10, second, third, 0)
}

/// Compact legacy unencrypted frame wrapping a raw IPv4 packet (`EncryptionMode::Disabled`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsfvFrame<'a> {
    pub payload: &'a [u8],
}

impl<'a> OsfvFrame<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.payload.len());
        out.extend_from_slice(&OSFV_MAGIC);
        out.extend_from_slice(self.payload);
        out
    }

    pub fn decode(data: &'a [u8]) -> Option<Self> {
        if data.len() < 4 || data[0..4] != OSFV_MAGIC {
            return None;
        }
        Some(Self {
            payload: &data[4..],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchKind {
    Ping = 0,
    Ack = 1,
}

/// Legacy unauthenticated NAT hole-punching probe/ack packet: `[b"OSFP"][kind: 1B][8-byte peer_id]`.
/// Only accepted when `EncryptionMode::Disabled`; encrypted sessions use authenticated `OSFPv2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsfpPunch {
    pub kind: PunchKind,
    pub peer_id: String,
}

impl OsfpPunch {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.peer_id.len() != PEER_ID_LEN {
            return None;
        }
        let mut out = Vec::with_capacity(5 + PEER_ID_LEN);
        out.extend_from_slice(&OSFP_MAGIC);
        out.push(self.kind as u8);
        out.extend_from_slice(self.peer_id.as_bytes());
        Some(out)
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() != 5 + PEER_ID_LEN || data[0..4] != OSFP_MAGIC {
            return None;
        }
        let kind = match data[4] {
            0 => PunchKind::Ping,
            1 => PunchKind::Ack,
            _ => return None,
        };
        let peer_id = std::str::from_utf8(&data[5..5 + PEER_ID_LEN])
            .ok()?
            .to_string();
        Some(Self { kind, peer_id })
    }
}

/// Wraps an arbitrary VLAN frame (`OSFE` or `OSFV`) into an authenticated, replay-protected
/// v3 `osf-relay` UDP packet.
pub fn encode_relay_payload(
    room_code: &str,
    peer_id: &str,
    udp_token: &[u8; 16],
    counter: u64,
    frame: &[u8],
) -> Option<Vec<u8>> {
    encode_udp_relay_v3_packet(room_code, peer_id, udp_token, counter, frame)
}

/// Builds an outbound `osf-relay` legacy `OSFV` UDP packet (v3 authenticated + replay-protected).
pub fn encode_relay_osfv(
    room_code: &str,
    peer_id: &str,
    udp_token: &[u8; 16],
    counter: u64,
    ipv4_packet: &[u8],
) -> Option<Vec<u8>> {
    let osfv = OsfvFrame {
        payload: ipv4_packet,
    }
    .encode();
    encode_relay_payload(room_code, peer_id, udp_token, counter, &osfv)
}

/// Builds an authenticated, replay-protected v3 keepalive/registration packet for `osf-relay`.
pub fn encode_relay_keepalive(
    room_code: &str,
    peer_id: &str,
    udp_token: &[u8; 16],
    counter: u64,
) -> Option<Vec<u8>> {
    encode_relay_payload(room_code, peer_id, udp_token, counter, &[])
}

/// Unwraps an incoming UDP datagram into `(relay_sender_peer_id, inner_frame)` where
/// `inner_frame` starts with `OSFE` or `OSFV`.
pub fn unwrap_incoming_vlan_datagram<'a>(
    data: &'a [u8],
    expected_magic: &[u8; 4],
) -> Option<(Option<&'a str>, &'a [u8])> {
    if data.len() >= 4 && &data[0..4] == expected_magic {
        return Some((None, data));
    }
    if data.len() >= PEER_ID_LEN + 4 && &data[PEER_ID_LEN..PEER_ID_LEN + 4] == expected_magic {
        let sender = std::str::from_utf8(&data[..PEER_ID_LEN]).ok()?;
        return Some((Some(sender), &data[PEER_ID_LEN..]));
    }
    None
}

/// Decodes either a forwarded `osf-relay` packet (`[8-byte sender_peer_id][OSFV][ipv4]`)
/// or a direct P2P packet (`[OSFV][ipv4]`).
pub fn decode_incoming_osfv(data: &[u8]) -> Option<(Option<&str>, &[u8])> {
    let (sender, frame) = unwrap_incoming_vlan_datagram(data, &OSFV_MAGIC)?;
    Some((sender, &frame[4..]))
}

#[derive(Debug, Clone)]
pub struct PeerRoute {
    pub peer_id: String,
    pub virtual_ip: Ipv4Addr,
    pub approved: bool,
    pub candidate_addrs: Vec<SocketAddr>,
    pub direct_addr: Option<SocketAddr>,
    pub last_direct_rx: Option<Instant>,
}

/// Tracks room peers' candidate endpoints, approval status, and confirmed direct NAT-punched routes.
#[derive(Debug)]
pub struct PeerTable {
    subnet_base: Ipv4Addr,
    reserved_local_ip: Option<Ipv4Addr>,
    peers: HashMap<String, PeerRoute>,
    ip_to_peer: HashMap<Ipv4Addr, String>,
}

impl Default for PeerTable {
    fn default() -> Self {
        Self::with_subnet(DEFAULT_SUBNET_BASE)
    }
}

const MAX_PEERS: usize = 256;
pub const MAX_CANDIDATE_ADDRS: usize = 8;
/// Keep an active direct IPv6 path sticky over IPv4 replies until IPv6 goes stale,
/// preventing v4/v6 route flapping when both paths work.
const IPV6_STICKY_GRACE: Duration = Duration::from_secs(6);

/// Validates a peer-supplied UDP candidate address (rejects port 0, unspecified,
/// loopback, multicast, broadcast, and link-local IPv4; rejects special/mapped IPv6 ranges).
pub fn is_valid_peer_candidate(addr: SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    match addr.ip() {
        std::net::IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        std::net::IpAddr::V6(v6) => osf_core::diagnostics::is_valid_p2p_ipv6(v6),
    }
}

impl PeerTable {
    pub fn with_subnet(subnet_base: Ipv4Addr) -> Self {
        Self {
            subnet_base,
            reserved_local_ip: None,
            peers: HashMap::new(),
            ip_to_peer: HashMap::new(),
        }
    }

    pub fn set_local_ip(&mut self, local_ip: Ipv4Addr) {
        self.reserved_local_ip = Some(local_ip);
        if let Some(existing_pid) = self.ip_to_peer.remove(&local_ip) {
            self.peers.remove(&existing_pid);
        }
    }

    pub fn subnet_base(&self) -> Ipv4Addr {
        self.subnet_base
    }

    pub fn virtual_ip_for(&self, peer_id: &str) -> Ipv4Addr {
        virtual_ip_for_peer_in_subnet(self.subnet_base, peer_id)
    }

    pub fn ensure_peer(&mut self, peer_id: &str) {
        if !self.peers.contains_key(peer_id) && self.peers.len() >= MAX_PEERS {
            tracing::warn!("PeerTable reached max capacity ({MAX_PEERS}); ignoring {peer_id}");
            return;
        }
        let vip = self.virtual_ip_for(peer_id);
        if self.reserved_local_ip == Some(vip) {
            tracing::warn!(
                "Refusing remote peer {peer_id} colliding with reserved local virtual IP {vip}"
            );
            return;
        }
        if let Some(existing) = self.ip_to_peer.get(&vip) {
            if existing != peer_id && self.peers.contains_key(existing) {
                tracing::warn!(
                    "Virtual IP collision on {vip} between existing {existing} and {peer_id}; keeping existing route"
                );
                return;
            }
        }
        self.ip_to_peer.insert(vip, peer_id.to_string());
        let entry = self
            .peers
            .entry(peer_id.to_string())
            .or_insert_with(|| PeerRoute {
                peer_id: peer_id.to_string(),
                virtual_ip: vip,
                approved: true,
                candidate_addrs: Vec::new(),
                direct_addr: None,
                last_direct_rx: None,
            });
        entry.approved = true;
    }

    pub fn ensure_peer_with_approval(&mut self, peer_id: &str, approved: bool) {
        if !approved {
            self.remove_peer(peer_id);
            return;
        }
        self.ensure_peer(peer_id);
    }

    pub fn set_approved(&mut self, peer_id: &str, approved: bool) {
        self.ensure_peer_with_approval(peer_id, approved);
    }

    pub fn is_approved(&self, peer_id: &str) -> bool {
        self.peers.get(peer_id).is_some_and(|p| p.approved)
    }

    pub fn peer_id_for_ip(&self, dst_ip: Ipv4Addr) -> Option<&str> {
        let pid = self.ip_to_peer.get(&dst_ip)?;
        let route = self.peers.get(pid)?;
        if route.approved {
            Some(pid.as_str())
        } else {
            None
        }
    }

    /// Returns `true` when `addr` matches the approved peer's confirmed direct UDP endpoint.
    pub fn is_direct_addr_for(&self, peer_id: &str, addr: SocketAddr) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(|r| r.approved && r.direct_addr == Some(addr))
    }

    pub fn upsert_candidates(&mut self, peer_id: &str, addrs: Vec<SocketAddr>) {
        if let Some(entry) = self.peers.get_mut(peer_id) {
            if !entry.approved {
                return;
            }
            for addr in addrs {
                if !is_valid_peer_candidate(addr) {
                    continue;
                }
                if !entry.candidate_addrs.contains(&addr) {
                    if entry.candidate_addrs.len() >= MAX_CANDIDATE_ADDRS {
                        entry.candidate_addrs.remove(0);
                    }
                    entry.candidate_addrs.push(addr);
                }
            }
        }
    }

    /// Replaces a peer's candidate list with a freshly validated set (bounded to
    /// `MAX_CANDIDATE_ADDRS`) and clears `direct_addr` if it is no longer present.
    pub fn replace_candidates(&mut self, peer_id: &str, addrs: Vec<SocketAddr>) {
        if let Some(entry) = self.peers.get_mut(peer_id) {
            if !entry.approved {
                return;
            }
            let mut fresh = Vec::with_capacity(addrs.len().min(MAX_CANDIDATE_ADDRS));
            for addr in addrs {
                if !is_valid_peer_candidate(addr) || fresh.contains(&addr) {
                    continue;
                }
                if fresh.len() >= MAX_CANDIDATE_ADDRS {
                    break;
                }
                fresh.push(addr);
            }
            entry.candidate_addrs = fresh;
            if entry
                .direct_addr
                .is_some_and(|cur| !entry.candidate_addrs.contains(&cur))
            {
                entry.direct_addr = None;
                entry.last_direct_rx = None;
            }
        }
    }

    /// Clears all active direct P2P endpoints across peers (used when the local node
    /// switches network interfaces or NAT mappings).
    pub fn clear_all_direct_paths(&mut self) {
        for entry in self.peers.values_mut() {
            entry.direct_addr = None;
            entry.last_direct_rx = None;
        }
    }

    /// Returns true if the RX path should acquire a write lock to record or refresh `addr` for `peer_id`.
    pub fn needs_direct_refresh(&self, peer_id: &str, addr: SocketAddr) -> bool {
        match self.peers.get(peer_id) {
            Some(entry) if !entry.approved => false,
            Some(entry) => {
                if let Some(cur) = entry.direct_addr {
                    if cur.is_ipv6()
                        && addr.is_ipv4()
                        && entry
                            .last_direct_rx
                            .is_some_and(|t| t.elapsed() < IPV6_STICKY_GRACE)
                    {
                        return false;
                    }
                }
                entry.direct_addr != Some(addr)
                    || entry
                        .last_direct_rx
                        .map_or(true, |t| t.elapsed() >= Duration::from_secs(2))
            }
            None => false,
        }
    }

    /// Returns true if the RX path should acquire a write lock to refresh the direct route for `src_ip`.
    pub fn needs_direct_refresh_by_ip(&self, src_ip: Ipv4Addr, addr: SocketAddr) -> bool {
        let Some(pid) = self.ip_to_peer.get(&src_ip) else {
            return false;
        };
        self.needs_direct_refresh(pid, addr)
    }

    pub fn is_confirmed_direct(&self, peer_id: &str, addr: SocketAddr) -> bool {
        self.peers
            .get(peer_id)
            .is_some_and(|e| e.approved && e.direct_addr == Some(addr))
    }

    /// Returns `true` only when `addr` is already the approved peer's confirmed direct endpoint
    /// and its `last_direct_rx` timestamp is due for a lightweight keepalive refresh.
    pub fn needs_confirmed_direct_touch(&self, peer_id: &str, addr: SocketAddr) -> bool {
        self.peers.get(peer_id).is_some_and(|e| {
            e.approved
                && e.direct_addr == Some(addr)
                && e.last_direct_rx
                    .map_or(true, |t| t.elapsed() >= Duration::from_secs(2))
        })
    }

    /// Updates `last_direct_rx` in place ONLY when `addr` matches the approved peer's already
    /// confirmed direct endpoint. Never promotes a new `direct_addr` or mutates `candidate_addrs`.
    pub fn touch_direct_rx(&mut self, peer_id: &str, addr: SocketAddr) -> bool {
        let Some(entry) = self.peers.get_mut(peer_id) else {
            return false;
        };
        if !entry.approved || entry.direct_addr != Some(addr) {
            return false;
        }
        entry.last_direct_rx = Some(Instant::now());
        true
    }

    /// Returns `true` when `addr` matches either an advertised candidate or the confirmed direct
    /// endpoint for an approved peer.
    pub fn has_candidate_or_direct(&self, peer_id: &str, addr: SocketAddr) -> bool {
        self.peers.get(peer_id).is_some_and(|e| {
            e.approved && (e.direct_addr == Some(addr) || e.candidate_addrs.contains(&addr))
        })
    }

    /// Marks `addr` as the active direct P2P endpoint for an approved `peer_id`.
    /// Returns true if newly confirmed. Ignored if `peer_id` is unknown or unapproved.
    pub fn confirm_direct(&mut self, peer_id: &str, addr: SocketAddr) -> bool {
        if !is_valid_peer_candidate(addr) {
            return false;
        }
        let Some(entry) = self.peers.get_mut(peer_id) else {
            return false;
        };
        if !entry.approved {
            return false;
        }
        if !entry.candidate_addrs.contains(&addr) {
            if entry.candidate_addrs.len() >= MAX_CANDIDATE_ADDRS {
                entry.candidate_addrs.remove(0);
            }
            entry.candidate_addrs.push(addr);
        }
        if let Some(cur) = entry.direct_addr {
            if cur.is_ipv6()
                && addr.is_ipv4()
                && entry
                    .last_direct_rx
                    .is_some_and(|t| t.elapsed() < IPV6_STICKY_GRACE)
            {
                return false;
            }
        }
        let newly_confirmed = entry.direct_addr != Some(addr);
        entry.direct_addr = Some(addr);
        entry.last_direct_rx = Some(Instant::now());
        newly_confirmed
    }

    pub fn touch_direct_by_ip(&mut self, src_ip: Ipv4Addr, addr: SocketAddr) {
        if let Some(pid) = self.ip_to_peer.get(&src_ip).cloned() {
            let _ = self.confirm_direct(&pid, addr);
        }
    }

    pub fn remove_peer(&mut self, peer_id: &str) {
        if let Some(removed) = self.peers.remove(peer_id) {
            if self
                .ip_to_peer
                .get(&removed.virtual_ip)
                .is_some_and(|p| p == peer_id)
            {
                self.ip_to_peer.remove(&removed.virtual_ip);
            }
        }
    }

    pub fn direct_addr_for_ip(&self, dst_ip: Ipv4Addr) -> Option<SocketAddr> {
        let pid = self.ip_to_peer.get(&dst_ip)?;
        let route = self.peers.get(pid)?;
        if route.approved {
            route.direct_addr
        } else {
            None
        }
    }

    pub fn direct_addr_for_peer(&self, peer_id: &str) -> Option<SocketAddr> {
        let route = self.peers.get(peer_id)?;
        if route.approved {
            route.direct_addr
        } else {
            None
        }
    }

    /// Returns `(peer_id, target_addrs)` for approved peers that have punch/keepalive targets.
    pub fn punch_targets_by_peer(&self) -> Vec<(String, Vec<SocketAddr>)> {
        let mut out = Vec::new();
        for p in self.peers.values() {
            if !p.approved {
                continue;
            }
            if let Some(direct) = p.direct_addr {
                out.push((p.peer_id.clone(), vec![direct]));
            } else if !p.candidate_addrs.is_empty() {
                out.push((p.peer_id.clone(), p.candidate_addrs.clone()));
            }
        }
        out
    }

    /// Returns all candidate addresses across approved peers for legacy `OSFP` probes.
    pub fn punch_targets(&self) -> Vec<SocketAddr> {
        let mut out = Vec::new();
        for (_, addrs) in self.punch_targets_by_peer() {
            out.extend(addrs);
        }
        out
    }

    /// If every approved peer has a confirmed direct P2P route (and >= 1 approved peer exists),
    /// returns those direct addresses so broadcasts skip `osf-relay`.
    pub fn all_direct_broadcast_targets(&self) -> Option<Vec<SocketAddr>> {
        let approved: Vec<&PeerRoute> = self.peers.values().filter(|p| p.approved).collect();
        if approved.is_empty() {
            return None;
        }
        let mut out = Vec::with_capacity(approved.len());
        for p in approved {
            out.push(p.direct_addr?);
        }
        Some(out)
    }

    /// Returns direct addresses for every approved peer that currently has a confirmed direct route.
    pub fn all_direct_available_targets(&self) -> Vec<SocketAddr> {
        self.peers
            .values()
            .filter(|p| p.approved)
            .filter_map(|p| p.direct_addr)
            .collect()
    }

    /// Returns `(peer_id, virtual_ip, has_direct_route)` for all approved peers, sorted by `peer_id`.
    pub fn approved_routes(&self) -> Vec<(String, Ipv4Addr, bool)> {
        let mut out: Vec<(String, Ipv4Addr, bool)> = self
            .peers
            .values()
            .filter(|p| p.approved)
            .map(|p| (p.peer_id.clone(), p.virtual_ip, p.direct_addr.is_some()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn expire_stale(&mut self, timeout: Duration) {
        let now = Instant::now();
        for p in self.peers.values_mut() {
            if let Some(last) = p.last_direct_rx {
                if now.duration_since(last) > timeout {
                    p.direct_addr = None;
                    p.last_direct_rx = None;
                }
            }
        }
    }

    /// Returns `(direct_approved_peers, total_approved_peers)`.
    pub fn counts(&self) -> (usize, usize) {
        let approved = self.peers.values().filter(|p| p.approved).count();
        let direct = self
            .peers
            .values()
            .filter(|p| p.approved && p.direct_addr.is_some())
            .count();
        (direct, approved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_osfv_frame() {
        let payload = b"\x45\x00\x00\x1c";
        let encoded = OsfvFrame { payload }.encode();
        let decoded = OsfvFrame::decode(&encoded).expect("valid OSFV frame");
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn roundtrip_osfp_punch() {
        let ping = OsfpPunch {
            kind: PunchKind::Ping,
            peer_id: "deadbeef".to_string(),
        };
        let bytes = ping.encode().expect("encodes OSFP");
        assert_eq!(OsfpPunch::decode(&bytes), Some(ping));

        let ack = OsfpPunch {
            kind: PunchKind::Ack,
            peer_id: "cafebabe".to_string(),
        };
        let ack_bytes = ack.encode().expect("encodes OSFP ack");
        assert_eq!(OsfpPunch::decode(&ack_bytes), Some(ack));
    }

    #[test]
    fn roundtrip_relay_envelope_v3_and_direct() {
        let ipv4 =
            b"\x45\x00\x00\x1c\x00\x01\x00\x00\x40\x11\x00\x00\x0a\x42\x00\x02\x0a\x42\x00\x03";
        let token = [0x77u8; 16];
        let pkt =
            encode_relay_osfv("a3f91c", "deadbeef", &token, 1, ipv4).expect("valid 6-char v3 envelope");
        assert_eq!(pkt[0], osf_core::mqtt_crypto::RELAY_V3_VERSION);
        assert_eq!(pkt[1], 6);
        assert_eq!(&pkt[2..8], b"A3F91C");
        assert_eq!(&pkt[8..16], b"deadbeef");

        // Simulated forwarded packet from relay: `[8B peer_id][OSFV][ipv4]`
        let mut forwarded = pkt[8..16].to_vec();
        forwarded.extend_from_slice(&pkt[40..]);
        let (sender, inner) = decode_incoming_osfv(&forwarded).expect("decodes relay OSFV");
        assert_eq!(sender, Some("deadbeef"));
        assert_eq!(inner, ipv4);

        let long_code = "PRIVATEHOMEVPN2026ABCDEF";
        let pkt_long = encode_relay_osfv(long_code, "deadbeef", &token, 2, ipv4)
            .expect("valid 24-char v3 envelope");
        assert_eq!(pkt_long[0], osf_core::mqtt_crypto::RELAY_V3_VERSION);
        assert_eq!(pkt_long[1] as usize, long_code.len());

        let direct = OsfvFrame { payload: ipv4 }.encode();
        let (sender_direct, inner_direct) =
            decode_incoming_osfv(&direct).expect("decodes direct OSFV");
        assert_eq!(sender_direct, None);
        assert_eq!(inner_direct, ipv4);
    }

    #[test]
    fn peer_table_gates_unapproved_peers_and_supports_custom_subnets() {
        let subnet = deterministic_subnet_for_room("PRIVATEHOMEVPN2026");
        assert_ne!(subnet, DEFAULT_SUBNET_BASE);

        let mut table = PeerTable::with_subnet(subnet);
        let vip = table.virtual_ip_for("peer0001");
        assert_eq!(vip.octets()[0..3], subnet.octets()[0..3]);

        let cand: SocketAddr = "203.0.113.10:40000".parse().unwrap();
        table.ensure_peer_with_approval("peer0001", false);
        table.upsert_candidates("peer0001", vec![cand]);
        assert!(!table.confirm_direct("peer0001", cand));
        assert_eq!(table.counts(), (0, 0));
        assert!(table.punch_targets().is_empty());

        table.set_approved("peer0001", true);
        table.upsert_candidates("peer0001", vec![cand]);
        assert_eq!(table.counts(), (0, 1));
        assert!(table.confirm_direct("peer0001", cand));
        assert_eq!(table.direct_addr_for_ip(vip), Some(cand));
        assert_eq!(table.all_direct_broadcast_targets(), Some(vec![cand]));
        assert_eq!(table.counts(), (1, 1));
    }

    #[test]
    fn peer_table_expire_stale_forces_relay_fallback_and_remove_peer_cleans_up() {
        let mut table = PeerTable::default();
        let vip = table.virtual_ip_for("peer0002");
        let cand: SocketAddr = "198.51.100.22:41234".parse().unwrap();

        table.ensure_peer_with_approval("peer0002", true);
        table.upsert_candidates("peer0002", vec![cand]);
        assert!(table.confirm_direct("peer0002", cand));
        assert_eq!(table.counts(), (1, 1));
        assert_eq!(table.all_direct_broadcast_targets(), Some(vec![cand]));

        std::thread::sleep(Duration::from_millis(5));
        table.expire_stale(Duration::from_millis(1));

        assert_eq!(table.direct_addr_for_peer("peer0002"), None);
        assert_eq!(table.all_direct_broadcast_targets(), None);
        assert_eq!(table.counts(), (0, 1));
        assert_eq!(
            table.punch_targets_by_peer(),
            vec![("peer0002".to_string(), vec![cand])]
        );

        table.remove_peer("peer0002");
        assert_eq!(table.peer_id_for_ip(vip), None);
        assert_eq!(table.counts(), (0, 0));
    }

    #[test]
    fn peer_table_needs_direct_refresh_skips_write_lock_on_steady_state_traffic() {
        let mut table = PeerTable::default();
        let addr1: SocketAddr = "203.0.113.10:40000".parse().unwrap();
        let addr2: SocketAddr = "203.0.113.10:40001".parse().unwrap();

        // Unknown/unapproved peer never triggers direct refresh until approved.
        assert!(!table.needs_direct_refresh("peer0001", addr1));

        // Confirmed peer with same addr does not immediately need refresh.
        table.ensure_peer_with_approval("peer0001", true);
        assert!(table.confirm_direct("peer0001", addr1));
        assert!(!table.needs_direct_refresh("peer0001", addr1));
        let vip = table.virtual_ip_for("peer0001");
        assert!(!table.needs_direct_refresh_by_ip(vip, addr1));

        // Address change (NAT rebind / roaming) triggers refresh.
        assert!(table.needs_direct_refresh("peer0001", addr2));
        assert!(table.needs_direct_refresh_by_ip(vip, addr2));

        // Unapproved peer never needs direct refresh.
        table.set_approved("peer0001", false);
        assert!(!table.needs_direct_refresh("peer0001", addr1));
        assert!(!table.needs_direct_refresh_by_ip(vip, addr1));
    }

    #[test]
    fn peer_table_enforces_max_peers_and_preserves_ip_route_on_collision() {
        let mut table = PeerTable::default();
        for i in 0..(MAX_PEERS + 10) {
            let pid = format!("p{i:04}");
            let fake_ip = Ipv4Addr::new(10, 66, (i / 250) as u8, ((i % 250) + 2) as u8);
            if table.peers.len() < MAX_PEERS {
                table.ip_to_peer.insert(fake_ip, pid.clone());
                table.peers.insert(
                    pid.clone(),
                    PeerRoute {
                        peer_id: pid,
                        virtual_ip: fake_ip,
                        approved: true,
                        candidate_addrs: Vec::new(),
                        direct_addr: None,
                        last_direct_rx: None,
                    },
                );
            } else {
                table.ensure_peer_with_approval(&pid, true);
            }
        }
        assert_eq!(table.peers.len(), MAX_PEERS);

        let mut collision_table = PeerTable::default();
        let peer_b_ip = collision_table.virtual_ip_for("peer_b");
        collision_table.ip_to_peer.insert(peer_b_ip, "peer_a".to_string());
        collision_table.peers.insert(
            "peer_a".to_string(),
            PeerRoute {
                peer_id: "peer_a".to_string(),
                virtual_ip: peer_b_ip,
                approved: true,
                candidate_addrs: Vec::new(),
                direct_addr: None,
                last_direct_rx: None,
            },
        );
        collision_table.ensure_peer_with_approval("peer_b", true);
        assert_eq!(collision_table.peer_id_for_ip(peer_b_ip), Some("peer_a"));
        assert!(!collision_table.peers.contains_key("peer_b"));
    }

    #[test]
    fn peer_candidates_are_validated_and_capped() {
        assert!(!is_valid_peer_candidate("0.0.0.0:1234".parse().unwrap()));
        assert!(!is_valid_peer_candidate("169.254.1.2:1234".parse().unwrap()));
        assert!(!is_valid_peer_candidate("224.0.0.1:1234".parse().unwrap()));
        assert!(!is_valid_peer_candidate("255.255.255.255:1234".parse().unwrap()));
        assert!(!is_valid_peer_candidate("198.51.100.1:0".parse().unwrap()));
        assert!(is_valid_peer_candidate("198.51.100.1:40000".parse().unwrap()));

        let mut table = PeerTable::default();
        table.ensure_peer_with_approval("peer1111", true);
        let addrs: Vec<SocketAddr> = (1..=20)
            .map(|p| format!("198.51.100.1:{}", 40000 + p).parse().unwrap())
            .collect();
        table.upsert_candidates("peer1111", addrs);
        assert_eq!(
            table.peers["peer1111"].candidate_addrs.len(),
            MAX_CANDIDATE_ADDRS
        );
    }

    #[test]
    fn peer_candidates_reject_ipv4_loopback() {
        assert!(!is_valid_peer_candidate("127.0.0.1:40000".parse().unwrap()));
        assert!(!is_valid_peer_candidate("127.255.255.1:40000".parse().unwrap()));
    }

    #[test]
    fn touch_direct_rx_never_overwrites_confirmed_addr_with_unverified_src() {
        let mut table = PeerTable::default();
        let confirmed: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let spoofed: SocketAddr = "203.0.113.99:50000".parse().unwrap();

        table.ensure_peer_with_approval("peer0001", true);
        assert!(table.confirm_direct("peer0001", confirmed));
        assert!(table.has_candidate_or_direct("peer0001", confirmed));
        assert!(!table.has_candidate_or_direct("peer0001", spoofed));

        // Unverified source must NEVER overwrite direct_addr or enter candidate_addrs.
        assert!(!table.touch_direct_rx("peer0001", spoofed));
        assert_eq!(table.direct_addr_for_peer("peer0001"), Some(confirmed));
        assert!(!table.peers["peer0001"].candidate_addrs.contains(&spoofed));

        // Confirmed source refreshes last_direct_rx in place.
        assert!(table.touch_direct_rx("peer0001", confirmed));
        assert_eq!(table.direct_addr_for_peer("peer0001"), Some(confirmed));
    }

    #[test]
    fn ipv6_candidate_validation_and_sticky_preference() {
        assert!(!is_valid_peer_candidate("[::]:5000".parse().unwrap()));
        assert!(!is_valid_peer_candidate("[::1]:5000".parse().unwrap()));
        assert!(!is_valid_peer_candidate("[fe80::1]:5000".parse().unwrap()));
        assert!(!is_valid_peer_candidate("[ff02::1]:5000".parse().unwrap()));
        assert!(!is_valid_peer_candidate(
            "[::ffff:192.0.2.1]:5000".parse().unwrap()
        ));
        assert!(!is_valid_peer_candidate(
            "[2606:4700::1]:0".parse().unwrap()
        ));
        assert!(is_valid_peer_candidate(
            "[2606:4700::1]:5000".parse().unwrap()
        ));
        assert!(is_valid_peer_candidate("[fd00::1]:5000".parse().unwrap()));

        let v4: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let v6: SocketAddr = "[2606:4700::10]:5000".parse().unwrap();
        let mut table = PeerTable::default();
        table.ensure_peer_with_approval("peer2222", true);

        // First IPv4 confirms immediately
        assert!(table.confirm_direct("peer2222", v4));
        assert_eq!(table.direct_addr_for_peer("peer2222"), Some(v4));

        // Upgrading IPv4 -> IPv6 succeeds immediately
        assert!(table.confirm_direct("peer2222", v6));
        assert_eq!(table.direct_addr_for_peer("peer2222"), Some(v6));

        // Fresh IPv6 does NOT downgrade back to IPv4 (no flapping)
        assert!(!table.confirm_direct("peer2222", v4));
        assert!(!table.needs_direct_refresh("peer2222", v4));
        assert_eq!(table.direct_addr_for_peer("peer2222"), Some(v6));
    }

    #[test]
    fn replace_candidates_purges_stale_and_clear_all_resets_direct_paths() {
        let old_v4: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let old_lan: SocketAddr = "192.168.1.20:5000".parse().unwrap();
        let new_v4: SocketAddr = "203.0.113.30:6000".parse().unwrap();
        let new_v6: SocketAddr = "[2606:4700::30]:6000".parse().unwrap();

        let mut table = PeerTable::default();
        table.ensure_peer_with_approval("peer3333", true);
        table.upsert_candidates("peer3333", vec![old_v4, old_lan]);
        assert!(table.confirm_direct("peer3333", old_v4));

        // Replacing with a set that still includes old_v4 keeps direct_addr.
        table.replace_candidates("peer3333", vec![old_v4, new_v6]);
        assert_eq!(table.peers["peer3333"].candidate_addrs, vec![old_v4, new_v6]);
        assert_eq!(table.direct_addr_for_peer("peer3333"), Some(old_v4));

        // Replacing with entirely new endpoints clears stale direct_addr and purges old ones.
        table.replace_candidates("peer3333", vec![new_v4, new_v6, new_v4]);
        assert_eq!(table.peers["peer3333"].candidate_addrs, vec![new_v4, new_v6]);
        assert_eq!(table.direct_addr_for_peer("peer3333"), None);

        // Confirm direct and verify clear_all_direct_paths resets every peer.
        table.ensure_peer_with_approval("peer4444", true);
        assert!(table.confirm_direct("peer3333", new_v6));
        assert!(table.confirm_direct("peer4444", new_v4));
        table.clear_all_direct_paths();
        assert_eq!(table.direct_addr_for_peer("peer3333"), None);
        assert_eq!(table.direct_addr_for_peer("peer4444"), None);
    }

    #[test]
    fn unapproved_peer_flood_and_colliding_peer_ids_cannot_exhaust_table_or_squat_vip_or_local_ip() {
        let mut table = PeerTable::default();
        let local_vip = table.virtual_ip_for("host0001");
        table.set_local_ip(local_vip);

        // 1. Remote peer colliding with reserved local_ip cannot claim local_vip.
        table.set_approved("host0001", true);
        assert!(!table.is_approved("host0001"));
        assert_eq!(table.peer_id_for_ip(local_vip), None);

        // 2. Flood 350 unapproved peers — zero PeerTable slots or VIPs may be consumed.
        for i in 0..350u32 {
            let pid = format!("unap{i:04}");
            table.ensure_peer_with_approval(&pid, false);
        }
        assert!(table.peers.is_empty());
        assert!(table.ip_to_peer.is_empty());

        // 3. Unapproved peer sharing target's VIP cannot block approved target from claiming its VIP.
        let target_id = "legit001";
        let target_vip = table.virtual_ip_for(target_id);
        let mut squatter_id = String::new();
        for i in 0..5000u32 {
            let cand = format!("sqt{i:05}");
            if cand != target_id && table.virtual_ip_for(&cand) == target_vip {
                squatter_id = cand;
                break;
            }
        }
        assert!(!squatter_id.is_empty(), "found colliding squatter peer_id");
        table.ensure_peer_with_approval(&squatter_id, false);
        table.ensure_peer_with_approval(target_id, true);
        assert!(table.is_approved(target_id));
        assert_eq!(table.peer_id_for_ip(target_vip), Some(target_id));
    }
}
