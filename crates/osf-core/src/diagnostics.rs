use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};
use thiserror::Error;

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

#[derive(Debug, Error)]
pub enum DiagnosticsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DNS resolution failed for '{0}'")]
    DnsResolution(String),
    #[error("invalid STUN response")]
    InvalidResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NatType {
    /// Same external port mapped across multiple STUN servers: hole punching usually succeeds.
    Cone,
    /// Different external ports mapped per destination: hole punching usually fails (common on 5G/CGNAT).
    Symmetric,
    /// UDP packets to STUN servers timed out.
    UdpBlocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkReport {
    pub nat_type: NatType,
    pub public_endpoints: Vec<SocketAddr>,
    pub udp_available: bool,
    pub likely_cgnat_or_mobile: bool,
    pub p2p_viable: bool,
    #[serde(default)]
    pub ipv6_available: bool,
    #[serde(default)]
    pub ipv6_endpoints: Vec<SocketAddr>,
    pub recommendation: String,
}

/// Returns true for globally routable unicast IPv6 addresses (`2000::/3`).
pub fn is_global_unicast_ipv6(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xe000) == 0x2000
}

/// Validates an IPv6 candidate address for direct P2P use.
/// Allows strictly Global Unicast (`2000::/3`, excluding Teredo `2001:0000::/32`,
/// Benchmarking `2001:0002::/48`, Documentation `2001:0db8::/32`, and 6to4 `2002::/16`)
/// and Unique Local (`fc00::/7`). Rejects unspecified, loopback, multicast, link-local,
/// IPv4-mapped/compatible, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and discard (`0100::/64`).
pub fn is_valid_p2p_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
        return false;
    }
    let seg = v6.segments();
    let is_global = (seg[0] & 0xe000) == 0x2000;
    let is_ula = (seg[0] & 0xfe00) == 0xfc00;
    if !is_global && !is_ula {
        return false;
    }
    // 6to4 transition prefix 2002::/16 (embeds arbitrary IPv4)
    if seg[0] == 0x2002 {
        return false;
    }
    if seg[0] == 0x2001 {
        // Teredo 2001:0000::/32, Benchmarking 2001:0002::/48, Documentation 2001:0db8::/32
        if seg[1] == 0x0000 || seg[1] == 0x0db8 || (seg[1] == 0x0002 && seg[2] == 0x0000) {
            return false;
        }
    }
    true
}

/// Validates a peer-supplied IP address for public/LAN P2P use (rejects loopback
/// for both IPv4 and IPv6, unspecified, link-local, multicast, broadcast, and
/// IPv4-mapped/compatible IPv6 addresses).
pub fn is_valid_p2p_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_loopback()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_link_local()
        }
        IpAddr::V6(v6) => is_valid_p2p_ipv6(v6),
    }
}

/// Runs STUN Binding queries against up to two STUN endpoints from the SAME local socket
/// to classify NAT mapping behavior (RFC 5389 / RFC 5780), and additionally probes IPv6 STUN
/// on a `[::]:0` socket to detect whether direct IPv6 P2P can bypass IPv4 CGNAT.
pub fn diagnose_network(stun_servers: &[String], timeout: Duration) -> NetworkReport {
    let mut ipv6_endpoints = Vec::new();
    if let Ok(v6_sock) = UdpSocket::bind("[::]:0") {
        let _ = v6_sock.set_read_timeout(Some(timeout));
        let _ = v6_sock.set_write_timeout(Some(timeout));
        for server in stun_servers.iter().take(2) {
            if let Ok(addr) = query_stun_on_socket(&v6_sock, server) {
                if let IpAddr::V6(v6) = addr.ip() {
                    if is_valid_p2p_ipv6(v6) && !ipv6_endpoints.contains(&addr) {
                        ipv6_endpoints.push(addr);
                    }
                }
            }
        }
    }
    let ipv6_available = !ipv6_endpoints.is_empty();

    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else {
        return NetworkReport {
            nat_type: NatType::UdpBlocked,
            public_endpoints: Vec::new(),
            udp_available: ipv6_available,
            likely_cgnat_or_mobile: false,
            p2p_viable: ipv6_available,
            ipv6_available,
            ipv6_endpoints,
            recommendation: if ipv6_available {
                "Failed to bind local IPv4 UDP socket, but IPv6 STUN succeeded — direct IPv6 P2P is available with IPv6 peers."
                    .to_string()
            } else {
                "Failed to bind local UDP socket.".to_string()
            },
        };
    };
    let _ = socket.set_read_timeout(Some(timeout));
    let _ = socket.set_write_timeout(Some(timeout));

    let mut endpoints = Vec::new();
    for server in stun_servers.iter().take(2) {
        if let Ok(addr) = query_stun_on_socket(&socket, server) {
            endpoints.push(addr);
        }
    }

    if endpoints.is_empty() {
        return NetworkReport {
            nat_type: NatType::UdpBlocked,
            public_endpoints: endpoints,
            udp_available: ipv6_available,
            likely_cgnat_or_mobile: false,
            p2p_viable: ipv6_available,
            ipv6_available,
            ipv6_endpoints,
            recommendation: if ipv6_available {
                "IPv4 UDP appears blocked, but public IPv6 UDP is open — direct IPv6 P2P works with IPv6 peers (use osf-relay for IPv4-only peers)."
                    .to_string()
            } else {
                "UDP traffic appears blocked or STUN servers are unreachable. Use a TCP/WebSocket relay or Steam SDR mode."
                    .to_string()
            },
        };
    }

    if endpoints.len() == 1 {
        return NetworkReport {
            nat_type: NatType::Cone,
            public_endpoints: endpoints,
            udp_available: true,
            likely_cgnat_or_mobile: false,
            p2p_viable: true,
            ipv6_available,
            ipv6_endpoints,
            recommendation: if ipv6_available {
                "Only one IPv4 STUN server responded, and public IPv6 is also available. Direct P2P should work with relay fallback."
                    .to_string()
            } else {
                "Only one STUN server responded. UDP is open; direct P2P should work, with relay fallback available."
                    .to_string()
            },
        };
    }

    let same_ip = endpoints[0].ip() == endpoints[1].ip();
    let same_port = endpoints[0].port() == endpoints[1].port();

    if same_ip && same_port {
        endpoints.truncate(1);
        NetworkReport {
            nat_type: NatType::Cone,
            public_endpoints: endpoints,
            udp_available: true,
            likely_cgnat_or_mobile: false,
            p2p_viable: true,
            ipv6_available,
            ipv6_endpoints,
            recommendation: if ipv6_available {
                "Cone NAT detected with public IPv6 available. Direct P2P NAT hole punching is ready to use (IPv6 preferred)."
                    .to_string()
            } else {
                "Cone NAT detected (same mapped port across STUN servers). Direct P2P NAT hole punching is ready to use."
                    .to_string()
            },
        }
    } else if ipv6_available {
        NetworkReport {
            nat_type: NatType::Symmetric,
            public_endpoints: endpoints,
            udp_available: true,
            likely_cgnat_or_mobile: true,
            p2p_viable: true,
            ipv6_available,
            ipv6_endpoints,
            recommendation:
                "Symmetric IPv4 NAT / CGNAT detected, BUT public IPv6 is available — direct IPv6 P2P will bypass IPv4 CGNAT with other IPv6 peers (osf-relay fallback remains available for IPv4-only peers)."
                    .to_string(),
        }
    } else {
        NetworkReport {
            nat_type: NatType::Symmetric,
            public_endpoints: endpoints,
            udp_available: true,
            likely_cgnat_or_mobile: true,
            p2p_viable: false,
            ipv6_available,
            ipv6_endpoints,
            recommendation:
                "Symmetric NAT detected (different mapped ports for the same local socket; occurs on strict routers, ISP CGNAT/shared IPv4, and mobile 4G/5G). Direct P2P will likely fail; use osf-relay or Steam SDR mode."
                    .to_string(),
        }
    }
}

/// Sends an RFC 5389 STUN Binding Request from a bound local IPv4 socket and returns the mapped public SocketAddr.
pub fn query_stun_mapped_address(
    server: &str,
    timeout: Duration,
) -> Result<SocketAddr, DiagnosticsError> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    query_stun_on_socket(&socket, server)
}

/// Sends an RFC 5389 STUN Binding Request from a bound local IPv6 socket and returns the mapped public IPv6 SocketAddr.
pub fn query_stun_mapped_address_v6(
    server: &str,
    timeout: Duration,
) -> Result<SocketAddr, DiagnosticsError> {
    let socket = UdpSocket::bind("[::]:0")?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    query_stun_on_socket(&socket, server)
}

/// Sends a STUN Binding Request on an existing `UdpSocket` (IPv4 or IPv6) so multiple servers
/// observe the same local source port. Resolves matching A or AAAA records automatically.
pub fn query_stun_on_socket(
    socket: &UdpSocket,
    server: &str,
) -> Result<SocketAddr, DiagnosticsError> {
    struct RestoreTimeout<'a> {
        socket: &'a UdpSocket,
        orig: Option<Duration>,
    }
    impl Drop for RestoreTimeout<'_> {
        fn drop(&mut self) {
            let _ = self.socket.set_read_timeout(self.orig);
        }
    }

    let want_v6 = socket.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let remote = server
        .to_socket_addrs()?
        .find(|a| a.is_ipv6() == want_v6)
        .ok_or_else(|| DiagnosticsError::DnsResolution(server.to_string()))?;

    let orig_timeout = socket.read_timeout().ok().flatten();
    let budget = orig_timeout.unwrap_or(Duration::from_secs(3));
    let _restore = RestoreTimeout {
        socket,
        orig: orig_timeout,
    };
    let deadline = Instant::now() + budget;

    let tx_id = generate_tx_id();
    let packet = build_stun_binding_request(tx_id);
    socket.send_to(&packet, remote)?;

    let mut buf = [0u8; 1024];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(DiagnosticsError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "STUN query timed out",
            )));
        }
        let _ = socket.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        let (len, src) = socket.recv_from(&mut buf)?;
        if src != remote {
            continue;
        }
        match parse_stun_binding_response(&buf[..len], tx_id) {
            Ok(addr) => return Ok(addr),
            Err(DiagnosticsError::InvalidResponse) => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes()); // message length = 0
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

pub fn parse_stun_binding_response(
    data: &[u8],
    expected_tx_id: [u8; 12],
) -> Result<SocketAddr, DiagnosticsError> {
    if data.len() < 20 {
        return Err(DiagnosticsError::InvalidResponse);
    }
    let msg_type = u16::from_be_bytes([data[0], data[1]]);
    let msg_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);

    if msg_type != STUN_BINDING_RESPONSE
        || cookie != STUN_MAGIC_COOKIE
        || data[8..20] != expected_tx_id
        || data.len() < 20 + msg_len
    {
        return Err(DiagnosticsError::InvalidResponse);
    }

    let mut offset = 20;
    let end = 20 + msg_len;
    let mut fallback_mapped = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let attr_len = u16::from_be_bytes([data[offset + 2], data[offset + 3]]) as usize;
        let value_start = offset + 4;
        if value_start + attr_len > end {
            return Err(DiagnosticsError::InvalidResponse);
        }
        let value = &data[value_start..value_start + attr_len];

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = decode_mapped_addr(value, Some(&expected_tx_id)) {
                    return Ok(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                fallback_mapped = decode_mapped_addr(value, None);
            }
            _ => {}
        }

        let padded_len = (attr_len + 3) & !3;
        offset = value_start + padded_len;
    }

    fallback_mapped.ok_or(DiagnosticsError::InvalidResponse)
}

fn decode_mapped_addr(value: &[u8], xor_tx_id: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let raw_port = u16::from_be_bytes([value[2], value[3]]);
    let port = match xor_tx_id {
        Some(_) => raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16),
        None => raw_port,
    };

    match family {
        0x01 if value.len() >= 8 => {
            let raw_ip = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            let ip_u32 = match xor_tx_id {
                Some(_) => raw_ip ^ STUN_MAGIC_COOKIE,
                None => raw_ip,
            };
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip_u32)), port))
        }
        0x02 if value.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            if let Some(tx_id) = xor_tx_id {
                let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    octets[i] ^= cookie_bytes[i];
                }
                for i in 0..12 {
                    octets[4 + i] ^= tx_id[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

fn generate_tx_id() -> [u8; 12] {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    tx_id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mock_stun_response(tx_id: &[u8], mapped: SocketAddr) -> Vec<u8> {
        let IpAddr::V4(ip) = mapped.ip() else {
            panic!("IPv4 only in mock");
        };
        let xor_port = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let xor_ip = u32::from(ip) ^ STUN_MAGIC_COOKIE;

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(tx_id);
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.push(0x00);
        resp.push(0x01);
        resp.extend_from_slice(&xor_port.to_be_bytes());
        resp.extend_from_slice(&xor_ip.to_be_bytes());
        resp
    }

    #[test]
    fn stun_request_header_matches_rfc5389() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &tx);
    }

    #[test]
    fn parses_xor_mapped_ipv4_response() {
        let tx = [0xAA; 12];
        let expected_ip = Ipv4Addr::new(203, 0, 113, 42);
        let expected_port: u16 = 54321;
        let resp = build_mock_stun_response(&tx, SocketAddr::new(IpAddr::V4(expected_ip), expected_port));

        let parsed = parse_stun_binding_response(&resp, tx).expect("valid STUN response");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(expected_ip), expected_port));
    }

    #[test]
    fn parses_xor_mapped_ipv6_response() {
        let tx = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0,
        ];
        let expected_ip: Ipv6Addr = "2606:4700::1234".parse().unwrap();
        let expected_port: u16 = 54321;
        let xor_port = expected_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let mut xor_ip = expected_ip.octets();
        let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
        for i in 0..4 {
            xor_ip[i] ^= cookie_bytes[i];
        }
        for i in 0..12 {
            xor_ip[4 + i] ^= tx[i];
        }

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&24u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx);
        resp.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&20u16.to_be_bytes());
        resp.push(0x00);
        resp.push(0x02);
        resp.extend_from_slice(&xor_port.to_be_bytes());
        resp.extend_from_slice(&xor_ip);

        let parsed = parse_stun_binding_response(&resp, tx).expect("valid IPv6 STUN response");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V6(expected_ip), expected_port));
    }

    #[test]
    fn ipv6_p2p_validation_rejects_special_ranges() {
        for bad in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.0.2.1",
            "::192.0.2.1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "64:ff9b:1::7f00:1",
            "2002:a9fe:a9fe::1",
            "2002:7f00:1::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:db8::1",
            "100::1",
        ] {
            let v6: Ipv6Addr = bad.parse().unwrap();
            assert!(!is_valid_p2p_ipv6(v6), "expected {bad} to be rejected");
            assert!(!is_valid_p2p_ip(IpAddr::V6(v6)));
        }
        let global: Ipv6Addr = "2606:4700::1".parse().unwrap();
        let ula: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        assert!(is_valid_p2p_ipv6(global));
        assert!(is_global_unicast_ipv6(global));
        assert!(is_valid_p2p_ipv6(ula));
        assert!(!is_global_unicast_ipv6(ula));
        assert!(!is_valid_p2p_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_valid_p2p_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
    }

    #[test]
    fn diagnose_network_reuses_same_local_socket_for_cone_nat() {
        let srv1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr1 = srv1.local_addr().unwrap().to_string();
        let addr2 = srv2.local_addr().unwrap().to_string();

        let h1 = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (_, src) = srv1.recv_from(&mut buf).unwrap();
            let resp = build_mock_stun_response(&buf[8..20], src);
            srv1.send_to(&resp, src).unwrap();
            src.port()
        });
        let h2 = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (_, src) = srv2.recv_from(&mut buf).unwrap();
            let resp = build_mock_stun_response(&buf[8..20], src);
            srv2.send_to(&resp, src).unwrap();
            src.port()
        });

        let report = diagnose_network(&[addr1, addr2], Duration::from_secs(2));
        let p1 = h1.join().unwrap();
        let p2 = h2.join().unwrap();

        assert_eq!(p1, p2, "both STUN requests must originate from the same local port");
        assert_eq!(report.nat_type, NatType::Cone);
        assert_eq!(report.public_endpoints.len(), 1);
        assert!(report.p2p_viable);
    }
}
