use crate::presets::VlanFilterConfig;
use std::net::Ipv4Addr;

pub const MINECRAFT_MCAST_IP: Ipv4Addr = Ipv4Addr::new(224, 0, 2, 60);
pub const MINECRAFT_MCAST_PORT: u16 = 4445;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProto {
    Icmp,
    Tcp,
    Udp,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4PacketInfo {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub proto: TransportProto,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    /// Route to a specific peer owning `dst_ip`.
    Unicast(Ipv4Addr),
    /// Fan out to all connected peers in the room.
    BroadcastOrMulticast,
    /// Drop packet (not relevant to virtual LAN or filtered out).
    Drop,
}

/// Parses an IPv4 packet header (minimum 20 bytes) and extracts routing metadata.
pub fn parse_ipv4(packet: &[u8]) -> Option<Ipv4PacketInfo> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return None;
    }
    let flags_frag = u16::from_be_bytes([packet[6], packet[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        // Reject fragmented IPv4 packets (MF or non-zero fragment offset) to prevent port-filter bypass.
        return None;
    }

    let proto = match packet[9] {
        1 => TransportProto::Icmp,
        6 => TransportProto::Tcp,
        17 => TransportProto::Udp,
        other => TransportProto::Other(other),
    };

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let (src_port, dst_port) = match proto {
        TransportProto::Tcp | TransportProto::Udp if total_len >= ihl + 4 => (
            Some(u16::from_be_bytes([packet[ihl], packet[ihl + 1]])),
            Some(u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]])),
        ),
        _ => (None, None),
    };

    Some(Ipv4PacketInfo {
        src_ip,
        dst_ip,
        proto,
        src_port,
        dst_port,
    })
}

/// Determines how an outbound IPv4 packet from the local TUN device should be routed.
pub fn classify_packet(packet: &[u8], filter: &VlanFilterConfig) -> PacketAction {
    let Some(info) = parse_ipv4(packet) else {
        return PacketAction::Drop;
    };

    if !filter.allows_packet_proto(info.proto, info.dst_ip, info.src_port, info.dst_port) {
        return PacketAction::Drop;
    }

    if info.dst_ip == Ipv4Addr::BROADCAST
        || info.dst_ip == filter.subnet_broadcast()
        || info.dst_ip.is_multicast()
    {
        PacketAction::BroadcastOrMulticast
    } else if filter.is_in_subnet(info.dst_ip) {
        PacketAction::Unicast(info.dst_ip)
    } else {
        PacketAction::Drop
    }
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for oct in [src_ip.octets(), dst_ip.octets()] {
        sum += u16::from_be_bytes([oct[0], oct[1]]) as u32;
        sum += u16::from_be_bytes([oct[2], oct[3]]) as u32;
    }
    sum += 17u32; // UDP protocol
    sum += udp_segment.len() as u32;

    let mut i = 0;
    while i + 1 < udp_segment.len() {
        sum += u16::from_be_bytes([udp_segment[i], udp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < udp_segment.len() {
        sum += (udp_segment[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let cksum = !(sum as u16);
    if cksum == 0 {
        0xFFFF
    } else {
        cksum
    }
}

/// Builds a valid IPv4/UDP packet with computed IPv4 header and UDP checksums.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8usize + payload.len();
    let total_len = 20usize + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 header (20 bytes)
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP header (8 bytes) + payload
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let udp_cksum = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    pkt
}

/// Rewrites an IPv4 packet's destination IP and updates IPv4/UDP checksums in place.
pub fn rewrite_ipv4_dst_ip(packet: &mut [u8], new_dst: Ipv4Addr) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return false;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return false;
    }

    packet[16..20].copy_from_slice(&new_dst.octets());
    packet[10] = 0;
    packet[11] = 0;
    let ip_cksum = ipv4_header_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    if packet[9] == 17 && total_len >= ihl + 8 {
        let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        packet[ihl + 6] = 0;
        packet[ihl + 7] = 0;
        let udp_cksum = udp_ipv4_checksum(src_ip, new_dst, &packet[ihl..total_len]);
        packet[ihl + 6..ihl + 8].copy_from_slice(&udp_cksum.to_be_bytes());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presets::{PortRange, VlanPreset};

    fn make_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        make_ipv4_udp_ports(src, dst, 54321, dst_port)
    }

    fn make_ipv4_udp_ports(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn minecraft_lan_multicast_is_forwarded() {
        let filter = VlanFilterConfig::with_preset(VlanPreset::MinecraftLan);
        let pkt = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 2, 60),
            4445,
        );
        assert_eq!(classify_packet(&pkt, &filter), PacketAction::BroadcastOrMulticast);
    }

    #[test]
    fn ollama_preset_filters_non_11434_ports_and_allows_bidirectional_replies() {
        let filter = VlanFilterConfig::with_preset(VlanPreset::Ollama);
        let req_pkt =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 3), 51000, 11434);
        let reply_pkt =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 3), Ipv4Addr::new(10, 66, 0, 2), 11434, 51000);
        let blocked_req =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 3), 51000, 8080);
        let blocked_reply =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 3), Ipv4Addr::new(10, 66, 0, 2), 8080, 51000);

        assert_eq!(
            classify_packet(&req_pkt, &filter),
            PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 3))
        );
        assert_eq!(
            classify_packet(&reply_pkt, &filter),
            PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 2))
        );
        assert_eq!(classify_packet(&blocked_req, &filter), PacketAction::Drop);
        assert_eq!(classify_packet(&blocked_reply, &filter), PacketAction::Drop);
    }

    #[test]
    fn custom_port_range_allows_only_configured_range_bidirectionally() {
        let filter = VlanFilterConfig::with_preset(VlanPreset::Custom {
            target_ip: None,
            port_range: PortRange::new(25565, 25575),
        });
        let in_range_req =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 5), 49152, 25565);
        let in_range_reply =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 5), Ipv4Addr::new(10, 66, 0, 2), 25565, 49152);
        let out_of_range =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 5), 49152, 80);
        let out_of_range_reply =
            make_ipv4_udp_ports(Ipv4Addr::new(10, 66, 0, 5), Ipv4Addr::new(10, 66, 0, 2), 80, 49152);

        assert_eq!(
            classify_packet(&in_range_req, &filter),
            PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 5))
        );
        assert_eq!(
            classify_packet(&in_range_reply, &filter),
            PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 2))
        );
        assert_eq!(classify_packet(&out_of_range, &filter), PacketAction::Drop);
        assert_eq!(classify_packet(&out_of_range_reply, &filter), PacketAction::Drop);
    }

    #[test]
    fn parse_ipv4_rejects_malformed_and_handles_ip_options() {
        assert!(parse_ipv4(&[0x45; 19]).is_none());

        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        assert!(parse_ipv4(&ipv6).is_none());

        let mut bad_ihl = vec![0u8; 20];
        bad_ihl[0] = 0x44;
        assert!(parse_ipv4(&bad_ihl).is_none());

        let mut truncated_ihl = vec![0u8; 20];
        truncated_ihl[0] = 0x46; // IHL = 24 bytes
        assert!(parse_ipv4(&truncated_ihl).is_none());

        // Valid IPv4 with 4 bytes of IP options (IHL=6 -> 24B) + TCP dst_port=11434 at [26..28]
        let mut with_opts = vec![0u8; 28];
        with_opts[0] = 0x46;
        with_opts[2..4].copy_from_slice(&28u16.to_be_bytes());
        with_opts[9] = 6; // TCP
        with_opts[12..16].copy_from_slice(&[10, 66, 0, 2]);
        with_opts[16..20].copy_from_slice(&[10, 66, 0, 3]);
        with_opts[26..28].copy_from_slice(&11434u16.to_be_bytes());
        let info = parse_ipv4(&with_opts).expect("parses IPv4 with options");
        assert_eq!(info.proto, TransportProto::Tcp);
        assert_eq!(info.dst_port, Some(11434));

        // Fragmented IPv4 (MF bit or offset) must be rejected
        let mut frag_mf = with_opts.clone();
        frag_mf[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(parse_ipv4(&frag_mf).is_none());
        let mut frag_off = with_opts.clone();
        frag_off[6..8].copy_from_slice(&0x0008u16.to_be_bytes());
        assert!(parse_ipv4(&frag_off).is_none());

        // Bad total_len must be rejected
        let mut bad_total = with_opts.clone();
        bad_total[2..4].copy_from_slice(&100u16.to_be_bytes());
        assert!(parse_ipv4(&bad_total).is_none());
    }

    #[test]
    fn general_lan_and_icmp_classification_across_presets() {
        let mut icmp = vec![0u8; 28];
        icmp[0] = 0x45;
        icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp[9] = 1; // ICMP
        icmp[12..16].copy_from_slice(&[10, 66, 0, 2]);
        icmp[16..20].copy_from_slice(&[10, 66, 0, 9]);

        for preset in [
            VlanPreset::GeneralLan,
            VlanPreset::Ollama,
            VlanPreset::MinecraftLan,
            VlanPreset::DedicatedServer,
            VlanPreset::Custom {
                target_ip: None,
                port_range: PortRange::new(25565, 25575),
            },
        ] {
            let filter = VlanFilterConfig::with_preset(preset);
            assert_eq!(
                classify_packet(&icmp, &filter),
                PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 9))
            );
        }

        let general = VlanFilterConfig::with_preset(VlanPreset::GeneralLan);
        let bcast = make_ipv4_udp(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::BROADCAST, 5000);
        assert_eq!(classify_packet(&bcast, &general), PacketAction::BroadcastOrMulticast);

        let custom_subnet = VlanFilterConfig {
            preset: VlanPreset::GeneralLan,
            subnet_base: Ipv4Addr::new(10, 77, 5, 0),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        };
        let sub_bcast = make_ipv4_udp(
            Ipv4Addr::new(10, 77, 5, 2),
            Ipv4Addr::new(10, 77, 5, 255),
            5000,
        );
        assert_eq!(
            classify_packet(&sub_bcast, &custom_subnet),
            PacketAction::BroadcastOrMulticast
        );

        let external = make_ipv4_udp(Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(8, 8, 8, 8), 53);
        assert_eq!(classify_packet(&external, &general), PacketAction::Drop);
    }

    #[test]
    fn minecraft_and_custom_preset_edge_cases() {
        let mc = VlanFilterConfig::with_preset(VlanPreset::MinecraftLan);
        let mc_wrong_port = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 2, 60),
            1234,
        );
        let mdns = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 0, 251),
            5353,
        );
        assert_eq!(classify_packet(&mc_wrong_port, &mc), PacketAction::Drop);
        assert_eq!(classify_packet(&mdns, &mc), PacketAction::Drop);

        let custom = VlanFilterConfig::with_preset(VlanPreset::Custom {
            target_ip: Some(Ipv4Addr::new(224, 0, 2, 60)),
            port_range: PortRange::new(25575, 25565), // reversed bounds still work
        });
        let ok = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 2, 60),
            25570,
        );
        let bad_port = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 2, 60),
            25580,
        );
        let bad_mcast = make_ipv4_udp(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 0, 251),
            25570,
        );
        assert_eq!(classify_packet(&ok, &custom), PacketAction::BroadcastOrMulticast);
        assert_eq!(classify_packet(&bad_port, &custom), PacketAction::Drop);
        assert_eq!(classify_packet(&bad_mcast, &custom), PacketAction::Drop);
    }

    #[test]
    fn build_and_rewrite_minecraft_lan_udp_packet_preserves_valid_checksums() {
        let src = Ipv4Addr::new(10, 66, 0, 236);
        let client_vip = Ipv4Addr::new(10, 66, 0, 29);
        let payload = b"[MOTD]World[/MOTD][AD]61081[/AD]";
        let mut pkt = build_ipv4_udp_packet(
            src,
            MINECRAFT_MCAST_IP,
            MINECRAFT_MCAST_PORT,
            MINECRAFT_MCAST_PORT,
            payload,
        );

        let info = parse_ipv4(&pkt).expect("valid synthesized IPv4");
        assert_eq!(info.src_ip, src);
        assert_eq!(info.dst_ip, MINECRAFT_MCAST_IP);
        assert_eq!(info.src_port, Some(MINECRAFT_MCAST_PORT));
        assert_eq!(info.dst_port, Some(MINECRAFT_MCAST_PORT));
        assert_eq!(
            classify_packet(&pkt, &VlanFilterConfig::with_preset(VlanPreset::MinecraftLan)),
            PacketAction::BroadcastOrMulticast
        );
        assert_eq!(ipv4_header_checksum(&pkt[..20]), 0);

        assert!(rewrite_ipv4_dst_ip(&mut pkt, client_vip));
        let rewritten = parse_ipv4(&pkt).expect("valid rewritten IPv4");
        assert_eq!(rewritten.src_ip, src);
        assert_eq!(rewritten.dst_ip, client_vip);
        assert_eq!(rewritten.dst_port, Some(MINECRAFT_MCAST_PORT));
        assert_eq!(ipv4_header_checksum(&pkt[..20]), 0);

        // Verify UDP checksum folds to all-1s (udp_ipv4_checksum returns 0xFFFF when valid)
        assert_eq!(udp_ipv4_checksum(src, client_vip, &pkt[20..]), 0xFFFF);
        assert_eq!(&pkt[28..], payload);
    }

    #[test]
    fn file_transfer_port_allowed_on_restricted_presets() {
        use crate::presets::OSF_FILE_TRANSFER_PORT;

        let ollama = VlanFilterConfig::with_preset(VlanPreset::Ollama);
        let custom = VlanFilterConfig::with_preset(VlanPreset::Custom {
            target_ip: None,
            port_range: PortRange::new(25565, 25575),
        });

        let mut req = make_ipv4_udp_ports(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 3),
            51234,
            OSF_FILE_TRANSFER_PORT,
        );
        req[9] = 6; // TCP
        let mut reply = make_ipv4_udp_ports(
            Ipv4Addr::new(10, 66, 0, 3),
            Ipv4Addr::new(10, 66, 0, 2),
            OSF_FILE_TRANSFER_PORT,
            51234,
        );
        reply[9] = 6; // TCP
        let udp_req = make_ipv4_udp_ports(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 3),
            51234,
            OSF_FILE_TRANSFER_PORT,
        );
        let mut mcast = make_ipv4_udp_ports(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(224, 0, 2, 60),
            51234,
            OSF_FILE_TRANSFER_PORT,
        );
        mcast[9] = 6;
        let mut bcast = make_ipv4_udp_ports(
            Ipv4Addr::new(10, 66, 0, 2),
            Ipv4Addr::new(10, 66, 0, 255),
            51234,
            OSF_FILE_TRANSFER_PORT,
        );
        bcast[9] = 6;

        for filter in [&ollama, &custom] {
            assert_eq!(
                classify_packet(&req, filter),
                PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 3))
            );
            assert_eq!(
                classify_packet(&reply, filter),
                PacketAction::Unicast(Ipv4Addr::new(10, 66, 0, 2))
            );
            assert_eq!(classify_packet(&udp_req, filter), PacketAction::Drop);
            assert_eq!(classify_packet(&mcast, filter), PacketAction::Drop);
            assert_eq!(classify_packet(&bcast, filter), PacketAction::Drop);
        }
    }
}
