use crate::packet::{Ipv4PacketInfo, TransportProto};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

/// Reserved TCP port inside the encrypted `osf-vlan` subnet for built-in E2EE file & folder transfers.
pub const OSF_FILE_TRANSFER_PORT: u16 = 39662;

/// Maximum number of rules allowed in a single `FirewallRuleSet`.
pub const MAX_FIREWALL_RULES: usize = 64;

/// Maximum label length (in Unicode scalar values) for a single `FirewallRule`.
pub const MAX_FIREWALL_RULE_LABEL_LEN: usize = 64;

fn default_true() -> bool {
    true
}

/// Inclusive TCP/UDP port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const fn new(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub fn normalized(&self) -> (u16, u16) {
        if self.start <= self.end {
            (self.start, self.end)
        } else {
            (self.end, self.start)
        }
    }

    pub fn contains(&self, port: u16) -> bool {
        let (lo, hi) = self.normalized();
        port >= lo && port <= hi
    }

    pub fn format_display(&self) -> String {
        let (lo, hi) = self.normalized();
        if lo == hi {
            lo.to_string()
        } else {
            format!("{lo}-{hi}")
        }
    }

    /// Parses a single port (`"25565"`) or inclusive range (`"2456-2458"`).
    /// Rejects port `0` and normalizes `start <= end`.
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("port or range is required".to_string());
        }
        let (a, b) = if let Some((lo, hi)) = trimmed.split_once('-') {
            (lo.trim(), hi.trim())
        } else {
            (trimmed, trimmed)
        };
        let p1 = a
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{a}'"))?;
        let p2 = b
            .parse::<u16>()
            .map_err(|_| format!("invalid port '{b}'"))?;
        if p1 == 0 || p2 == 0 {
            return Err("port 0 is not allowed".to_string());
        }
        let (lo, hi) = if p1 <= p2 { (p1, p2) } else { (p2, p1) };
        Ok(Self::new(lo, hi))
    }
}

/// Direction to which a `FirewallRule` applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    Inbound,
    Outbound,
    #[default]
    Both,
}

impl RuleDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Both => "both",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Inbound => "Inbound",
            Self::Outbound => "Outbound",
            Self::Both => "Both",
        }
    }

    pub fn allows_inbound(&self) -> bool {
        matches!(self, Self::Inbound | Self::Both)
    }

    pub fn allows_outbound(&self) -> bool {
        matches!(self, Self::Outbound | Self::Both)
    }
}

/// Transport protocol matched by a `FirewallRule`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleProtocol {
    Tcp,
    Udp,
    #[default]
    Both,
}

impl RuleProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Both => "both",
        }
    }

    pub fn display_label(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Both => "Both",
        }
    }

    pub fn matches(&self, proto: TransportProto) -> bool {
        matches!(
            (self, proto),
            (Self::Tcp, TransportProto::Tcp)
                | (Self::Udp, TransportProto::Udp)
                | (Self::Both, TransportProto::Tcp | TransportProto::Udp)
        )
    }
}

/// Source (for inbound) or destination (for outbound) peer scoping for a `FirewallRule`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerScope {
    /// Any approved peer inside the room's virtual subnet (unicast).
    #[default]
    AnyPeer,
    /// Specific authenticated peer identified by canonical 64-hex Ed25519 public key.
    PeerPubkey { pubkey_hex: String },
    /// Specific in-subnet virtual IPv4 address, multicast group, or broadcast address.
    VirtualIp { ip: Ipv4Addr },
    /// Subnet broadcast or `255.255.255.255` (UDP only).
    Broadcast,
}

/// A single allow rule in a `FirewallRuleSet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub direction: RuleDirection,
    pub protocol: RuleProtocol,
    pub port_range: PortRange,
    #[serde(default)]
    pub scope: PeerScope,
}

/// Explicit default-deny firewall rule set for a room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRuleSet {
    #[serde(default = "default_true")]
    pub allow_icmp: bool,
    #[serde(default = "default_true")]
    pub allow_file_transfer: bool,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

impl Default for FirewallRuleSet {
    fn default() -> Self {
        Self {
            allow_icmp: true,
            allow_file_transfer: true,
            rules: Vec::new(),
        }
    }
}

/// One-click built-in firewall templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuiltinFirewallTemplate {
    Minecraft,
    Terraria,
    Factorio,
    Valheim,
    Ollama,
    SshRdp,
    Jellyfin,
    FileTransferOnly,
}

impl BuiltinFirewallTemplate {
    pub const ALL: &'static [Self] = &[
        Self::Minecraft,
        Self::Terraria,
        Self::Factorio,
        Self::Valheim,
        Self::Ollama,
        Self::SshRdp,
        Self::Jellyfin,
        Self::FileTransferOnly,
    ];

    pub fn id(&self) -> &'static str {
        match self {
            Self::Minecraft => "minecraft",
            Self::Terraria => "terraria",
            Self::Factorio => "factorio",
            Self::Valheim => "valheim",
            Self::Ollama => "ollama",
            Self::SshRdp => "ssh_rdp",
            Self::Jellyfin => "jellyfin",
            Self::FileTransferOnly => "file_transfer_only",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "minecraft" => Some(Self::Minecraft),
            "terraria" => Some(Self::Terraria),
            "factorio" => Some(Self::Factorio),
            "valheim" => Some(Self::Valheim),
            "ollama" => Some(Self::Ollama),
            "ssh_rdp" => Some(Self::SshRdp),
            "jellyfin" => Some(Self::Jellyfin),
            "file_transfer_only" => Some(Self::FileTransferOnly),
            _ => None,
        }
    }

    pub fn from_cli_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "minecraft" | "mc" => Some(Self::Minecraft),
            "terraria" => Some(Self::Terraria),
            "factorio" => Some(Self::Factorio),
            "valheim" => Some(Self::Valheim),
            "ollama" => Some(Self::Ollama),
            "ssh" | "rdp" | "ssh_rdp" | "ssh-rdp" => Some(Self::SshRdp),
            "jellyfin" => Some(Self::Jellyfin),
            "file_transfer" | "file_transfer_only" | "file-transfer" | "ft" => {
                Some(Self::FileTransferOnly)
            }
            _ => None,
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Minecraft => "Minecraft",
            Self::Terraria => "Terraria",
            Self::Factorio => "Factorio",
            Self::Valheim => "Valheim",
            Self::Ollama => "Ollama",
            Self::SshRdp => "SSH / RDP",
            Self::Jellyfin => "Jellyfin",
            Self::FileTransferOnly => "File Transfer Only",
        }
    }

    pub fn summary(&self) -> &'static str {
        match self {
            Self::Minecraft => {
                "UDP 4445 (224.0.2.60 multicast), TCP 25565 (Java), TCP 32768-65535 (LAN), UDP 19132-19133 (Bedrock)"
            }
            Self::Terraria => "TCP 7777 (Server), UDP 8888 (Broadcast LAN discovery)",
            Self::Factorio => "UDP 34197 (Game), UDP 34196 (Broadcast LAN discovery)",
            Self::Valheim => "UDP 2456-2458 (Dedicated/Co-op server)",
            Self::Ollama => "TCP 11434 (Ollama API) — strict, file transfer disabled by default",
            Self::SshRdp => "TCP 22 (SSH), TCP+UDP 3389 (RDP)",
            Self::Jellyfin => {
                "TCP 8096 (HTTP), TCP 8920 (HTTPS), UDP 7359 (Broadcast discovery) — file transfer disabled by default"
            }
            Self::FileTransferOnly => {
                "TCP 39662 (OSF E2EE File Transfer only) — ICMP disabled"
            }
        }
    }

    pub fn to_rule_set(&self) -> FirewallRuleSet {
        let mk = |label: &str,
                  direction: RuleDirection,
                  protocol: RuleProtocol,
                  start: u16,
                  end: u16,
                  scope: PeerScope| FirewallRule {
            label: label.to_string(),
            enabled: true,
            direction,
            protocol,
            port_range: PortRange::new(start, end),
            scope,
        };
        match self {
            Self::Minecraft => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: true,
                rules: vec![
                    mk(
                        "LAN Discovery",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        4445,
                        4445,
                        PeerScope::VirtualIp {
                            ip: Ipv4Addr::new(224, 0, 2, 60),
                        },
                    ),
                    mk(
                        "Java Server",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        25565,
                        25565,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "Open to LAN",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        32768,
                        65535,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "Bedrock Server",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        19132,
                        19133,
                        PeerScope::AnyPeer,
                    ),
                ],
            },
            Self::Terraria => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: true,
                rules: vec![
                    mk(
                        "Terraria Server",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        7777,
                        7777,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "LAN Discovery",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        8888,
                        8888,
                        PeerScope::Broadcast,
                    ),
                ],
            },
            Self::Factorio => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: true,
                rules: vec![
                    mk(
                        "Factorio Game",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        34197,
                        34197,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "LAN Discovery",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        34196,
                        34196,
                        PeerScope::Broadcast,
                    ),
                ],
            },
            Self::Valheim => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: true,
                rules: vec![mk(
                    "Valheim Server",
                    RuleDirection::Both,
                    RuleProtocol::Udp,
                    2456,
                    2458,
                    PeerScope::AnyPeer,
                )],
            },
            Self::Ollama => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: false,
                rules: vec![mk(
                    "Ollama API",
                    RuleDirection::Both,
                    RuleProtocol::Tcp,
                    11434,
                    11434,
                    PeerScope::AnyPeer,
                )],
            },
            Self::SshRdp => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: true,
                rules: vec![
                    mk(
                        "SSH",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        22,
                        22,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "RDP",
                        RuleDirection::Both,
                        RuleProtocol::Both,
                        3389,
                        3389,
                        PeerScope::AnyPeer,
                    ),
                ],
            },
            Self::Jellyfin => FirewallRuleSet {
                allow_icmp: true,
                allow_file_transfer: false,
                rules: vec![
                    mk(
                        "Jellyfin HTTP",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        8096,
                        8096,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "Jellyfin HTTPS",
                        RuleDirection::Both,
                        RuleProtocol::Tcp,
                        8920,
                        8920,
                        PeerScope::AnyPeer,
                    ),
                    mk(
                        "Client Discovery",
                        RuleDirection::Both,
                        RuleProtocol::Udp,
                        7359,
                        7359,
                        PeerScope::Broadcast,
                    ),
                ],
            },
            Self::FileTransferOnly => FirewallRuleSet {
                allow_icmp: false,
                allow_file_transfer: true,
                rules: vec![mk(
                    "OSF File Transfer",
                    RuleDirection::Both,
                    RuleProtocol::Tcp,
                    OSF_FILE_TRANSFER_PORT,
                    OSF_FILE_TRANSFER_PORT,
                    PeerScope::AnyPeer,
                )],
            },
        }
    }
}

/// Zero-allocation case-insensitive comparison between a 64-hex Ed25519 key string
/// (optionally prefixed with `"osf1:"`) and raw 32-byte key material.
pub fn hex_matches_pubkey(hex_str: &str, pk: &[u8; 32]) -> bool {
    let trimmed = hex_str.trim();
    let raw = trimmed
        .strip_prefix("osf1:")
        .or_else(|| trimmed.strip_prefix("OSF1:"))
        .unwrap_or(trimmed)
        .as_bytes();
    if raw.len() != 64 {
        return false;
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    for (i, &byte) in pk.iter().enumerate() {
        let (Some(hi), Some(lo)) = (hex_val(raw[i * 2]), hex_val(raw[i * 2 + 1])) else {
            return false;
        };
        if ((hi << 4) | lo) != byte {
            return false;
        }
    }
    true
}

/// Built-in classic LAN/service presets plus a Custom option and explicit RuleSet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum VlanPreset {
    /// Allow all unicast traffic on 10.66.0.0/24 + standard LAN broadcasts.
    #[default]
    GeneralLan,
    /// Minecraft "Open to LAN" (UDP multicast 224.0.2.60:4445 + TCP/UDP game ports).
    MinecraftLan,
    /// Local Ollama API server (TCP 11434) + unicast.
    Ollama,
    /// Terraria / Factorio / classic dedicated server ports.
    DedicatedServer,
    /// User-defined IP (optional) and port range.
    Custom {
        /// Optional target/multicast IPv4 address (None = any virtual LAN / broadcast IP).
        target_ip: Option<Ipv4Addr>,
        /// Allowed destination port range.
        port_range: PortRange,
    },
    /// Explicit default-deny firewall rule set.
    RuleSet(FirewallRuleSet),
}

impl VlanPreset {
    /// Parses a preset name + optional custom target IP / `"start-end"` port range.
    pub fn from_cli(
        preset: &str,
        target_ip: Option<Ipv4Addr>,
        port_range: Option<&str>,
    ) -> Self {
        match preset.to_lowercase().as_str() {
            "minecraft" | "mc" => Self::MinecraftLan,
            "ollama" => Self::Ollama,
            "dedicated" | "server" => Self::DedicatedServer,
            "custom" => {
                let range = port_range
                    .and_then(|s| {
                        let (a, b) = s.split_once('-').unwrap_or((s, s));
                        Some(PortRange::new(
                            a.trim().parse().ok()?,
                            b.trim().parse().ok()?,
                        ))
                    })
                    .unwrap_or_else(|| PortRange::new(1, 65535));
                Self::Custom {
                    target_ip,
                    port_range: range,
                }
            }
            other => {
                if let Some(tpl) = BuiltinFirewallTemplate::from_cli_name(other) {
                    Self::RuleSet(tpl.to_rule_set())
                } else {
                    Self::GeneralLan
                }
            }
        }
    }
}

/// Active filter configuration for `osf-vlan` packet routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlanFilterConfig {
    pub preset: VlanPreset,
    /// Virtual subnet base (default: 10.66.0.0).
    pub subnet_base: Ipv4Addr,
    /// Virtual subnet mask (default: 255.255.255.0).
    pub subnet_mask: Ipv4Addr,
}

impl Default for VlanFilterConfig {
    fn default() -> Self {
        Self {
            preset: VlanPreset::GeneralLan,
            subnet_base: Ipv4Addr::new(10, 66, 0, 0),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
        }
    }
}

impl VlanFilterConfig {
    pub fn with_preset(preset: VlanPreset) -> Self {
        Self {
            preset,
            ..Default::default()
        }
    }

    pub fn is_in_subnet(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.subnet_mask);
        (u32::from(ip) & mask) == (u32::from(self.subnet_base) & mask)
    }

    pub fn subnet_broadcast(&self) -> Ipv4Addr {
        let mask = u32::from(self.subnet_mask);
        let base = u32::from(self.subnet_base) & mask;
        Ipv4Addr::from(base | !mask)
    }

    pub fn is_unicast_in_subnet(&self, ip: Ipv4Addr) -> bool {
        self.is_in_subnet(ip)
            && !ip.is_multicast()
            && ip != Ipv4Addr::BROADCAST
            && ip != self.subnet_broadcast()
            && ip != self.subnet_base
    }

    /// Validates rule counts, label lengths, port bounds, pubkey hex, and scoped IPv4 addresses.
    pub fn validate(&self) -> Result<(), String> {
        if let VlanPreset::RuleSet(rs) = &self.preset {
            if rs.rules.len() > MAX_FIREWALL_RULES {
                return Err(format!(
                    "too many firewall rules ({} > max {MAX_FIREWALL_RULES})",
                    rs.rules.len()
                ));
            }
            for (idx, rule) in rs.rules.iter().enumerate() {
                let row = idx + 1;
                if rule.label.chars().count() > MAX_FIREWALL_RULE_LABEL_LEN {
                    return Err(format!(
                        "rule #{row}: label exceeds {MAX_FIREWALL_RULE_LABEL_LEN} characters"
                    ));
                }
                if rule.port_range.start == 0 || rule.port_range.end == 0 {
                    return Err(format!("rule #{row}: port 0 is not allowed"));
                }
                match &rule.scope {
                    PeerScope::AnyPeer | PeerScope::Broadcast => {}
                    PeerScope::PeerPubkey { pubkey_hex } => {
                        crate::crypto::parse_pubkey_hex(pubkey_hex)
                            .map_err(|e| format!("rule #{row}: invalid peer public key: {e}"))?;
                    }
                    PeerScope::VirtualIp { ip } => {
                        if ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() {
                            return Err(format!(
                                "rule #{row}: virtual IP {ip} cannot be unspecified, loopback, or link-local"
                            ));
                        }
                        let ok = ip.is_multicast()
                            || *ip == Ipv4Addr::BROADCAST
                            || *ip == self.subnet_broadcast()
                            || self.is_unicast_in_subnet(*ip);
                        if !ok {
                            return Err(format!(
                                "rule #{row}: IP {ip} must be inside {}/{} or a multicast/broadcast address",
                                self.subnet_base, self.subnet_mask
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Returns true if packet evaluation needs to resolve the remote peer's Ed25519 public key.
    pub fn needs_peer_pubkey_lookup(&self) -> bool {
        match &self.preset {
            VlanPreset::RuleSet(rs) => rs
                .rules
                .iter()
                .any(|r| r.enabled && matches!(r.scope, PeerScope::PeerPubkey { .. })),
            _ => false,
        }
    }

    /// Returns true if inbound UDP multicast packets to `dst_ip:dst_port` are explicitly permitted.
    pub fn allows_multicast_dst(&self, dst_ip: Ipv4Addr, dst_port: Option<u16>) -> bool {
        if !dst_ip.is_multicast() {
            return false;
        }
        match &self.preset {
            VlanPreset::MinecraftLan => {
                dst_ip == Ipv4Addr::new(224, 0, 2, 60) && dst_port == Some(4445)
            }
            VlanPreset::RuleSet(rs) => {
                let Some(dp) = dst_port else {
                    return false;
                };
                rs.rules.iter().any(|r| {
                    r.enabled
                        && r.direction.allows_inbound()
                        && r.protocol.matches(TransportProto::Udp)
                        && r.port_range.contains(dp)
                        && matches!(&r.scope, PeerScope::VirtualIp { ip } if *ip == dst_ip)
                })
            }
            _ => false,
        }
    }

    /// Evaluates an outbound packet against the active filter, optionally scoped by target Ed25519 pubkey.
    pub fn allows_outbound_packet(
        &self,
        info: &Ipv4PacketInfo,
        target_pubkey: Option<&[u8; 32]>,
    ) -> bool {
        if matches!(info.proto, TransportProto::Other(_)) {
            return false;
        }
        let VlanPreset::RuleSet(rs) = &self.preset else {
            return self.allows_packet_proto(info.proto, info.dst_ip, info.src_port, info.dst_port);
        };

        if rs.allow_file_transfer
            && info.proto == TransportProto::Tcp
            && self.is_unicast_in_subnet(info.dst_ip)
            && info.dst_port == Some(OSF_FILE_TRANSFER_PORT)
        {
            return true;
        }
        if info.proto == TransportProto::Icmp {
            return rs.allow_icmp && self.is_unicast_in_subnet(info.dst_ip);
        }
        let Some(dp) = info.dst_port else {
            return false;
        };
        let is_bcast_dst =
            info.dst_ip == Ipv4Addr::BROADCAST || info.dst_ip == self.subnet_broadcast();

        rs.rules.iter().any(|rule| {
            if !rule.enabled
                || !rule.direction.allows_outbound()
                || !rule.protocol.matches(info.proto)
                || !rule.port_range.contains(dp)
            {
                return false;
            }
            match &rule.scope {
                PeerScope::AnyPeer => self.is_unicast_in_subnet(info.dst_ip),
                PeerScope::PeerPubkey { pubkey_hex } => {
                    self.is_unicast_in_subnet(info.dst_ip)
                        && target_pubkey.is_some_and(|pk| hex_matches_pubkey(pubkey_hex, pk))
                }
                PeerScope::VirtualIp { ip } => {
                    if ip.is_multicast() {
                        info.proto == TransportProto::Udp && info.dst_ip == *ip
                    } else if *ip == Ipv4Addr::BROADCAST || *ip == self.subnet_broadcast() {
                        info.proto == TransportProto::Udp && is_bcast_dst
                    } else {
                        self.is_unicast_in_subnet(info.dst_ip) && info.dst_ip == *ip
                    }
                }
                PeerScope::Broadcast => info.proto == TransportProto::Udp && is_bcast_dst,
            }
        })
    }

    /// Evaluates an inbound packet against the active filter, optionally scoped by sender Ed25519 pubkey.
    pub fn allows_inbound_packet_with_peer(
        &self,
        info: &Ipv4PacketInfo,
        sender_pubkey: Option<&[u8; 32]>,
        allow_file_transfer_port: bool,
    ) -> bool {
        if matches!(info.proto, TransportProto::Other(_)) {
            return false;
        }
        let VlanPreset::RuleSet(rs) = &self.preset else {
            return self.allows_inbound_packet_proto(
                info.proto,
                info.dst_ip,
                info.dst_port,
                allow_file_transfer_port,
            );
        };

        if (allow_file_transfer_port || rs.allow_file_transfer)
            && info.proto == TransportProto::Tcp
            && self.is_unicast_in_subnet(info.dst_ip)
            && info.dst_port == Some(OSF_FILE_TRANSFER_PORT)
        {
            return true;
        }
        if info.proto == TransportProto::Icmp {
            return rs.allow_icmp && self.is_unicast_in_subnet(info.dst_ip);
        }
        let Some(dp) = info.dst_port else {
            return false;
        };
        let is_bcast_dst =
            info.dst_ip == Ipv4Addr::BROADCAST || info.dst_ip == self.subnet_broadcast();

        rs.rules.iter().any(|rule| {
            if !rule.enabled
                || !rule.direction.allows_inbound()
                || !rule.protocol.matches(info.proto)
                || !rule.port_range.contains(dp)
            {
                return false;
            }
            match &rule.scope {
                PeerScope::AnyPeer => {
                    self.is_unicast_in_subnet(info.dst_ip) && self.is_unicast_in_subnet(info.src_ip)
                }
                PeerScope::PeerPubkey { pubkey_hex } => {
                    self.is_unicast_in_subnet(info.dst_ip)
                        && sender_pubkey.is_some_and(|pk| hex_matches_pubkey(pubkey_hex, pk))
                }
                PeerScope::VirtualIp { ip } => {
                    if ip.is_multicast() {
                        info.proto == TransportProto::Udp && info.dst_ip == *ip
                    } else if *ip == Ipv4Addr::BROADCAST || *ip == self.subnet_broadcast() {
                        info.proto == TransportProto::Udp && is_bcast_dst
                    } else {
                        self.is_unicast_in_subnet(info.dst_ip) && info.src_ip == *ip
                    }
                }
                PeerScope::Broadcast => info.proto == TransportProto::Udp && is_bcast_dst,
            }
        })
    }

    /// Returns true if a packet with explicit transport protocol is allowed by the active preset.
    pub fn allows_packet_proto(
        &self,
        proto: TransportProto,
        dst_ip: Ipv4Addr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> bool {
        if matches!(proto, TransportProto::Other(_)) {
            return false;
        }
        if matches!(self.preset, VlanPreset::RuleSet(_)) {
            let info = Ipv4PacketInfo {
                src_ip: self.subnet_base,
                dst_ip,
                proto,
                src_port,
                dst_port,
            };
            return self.allows_outbound_packet(&info, None);
        }
        // Built-in E2EE file & folder transfer uses in-subnet unicast TCP on OSF_FILE_TRANSFER_PORT.
        if proto == TransportProto::Tcp
            && self.is_in_subnet(dst_ip)
            && !dst_ip.is_multicast()
            && dst_ip != Ipv4Addr::BROADCAST
            && dst_ip != self.subnet_broadcast()
            && (src_port == Some(OSF_FILE_TRANSFER_PORT)
                || dst_port == Some(OSF_FILE_TRANSFER_PORT))
        {
            return true;
        }

        match &self.preset {
            VlanPreset::GeneralLan => {
                self.is_in_subnet(dst_ip)
                    || dst_ip == Ipv4Addr::BROADCAST
                    || dst_ip == self.subnet_broadcast()
            }
            VlanPreset::MinecraftLan => {
                // Allow Minecraft LAN multicast (UDP 224.0.2.60:4445) and any unicast in subnet
                if dst_ip == Ipv4Addr::new(224, 0, 2, 60) {
                    return proto == TransportProto::Udp && dst_port == Some(4445);
                }
                self.is_in_subnet(dst_ip) || dst_ip == Ipv4Addr::BROADCAST
            }
            VlanPreset::Ollama => {
                if !self.is_in_subnet(dst_ip) {
                    return false;
                }
                if proto == TransportProto::Icmp {
                    return true;
                }
                src_port == Some(11434) || dst_port == Some(11434)
            }
            VlanPreset::DedicatedServer => {
                self.is_in_subnet(dst_ip) || dst_ip == Ipv4Addr::BROADCAST
            }
            VlanPreset::Custom {
                target_ip,
                port_range,
            } => {
                let ip_ok = match target_ip {
                    Some(ip) => dst_ip == *ip || self.is_in_subnet(dst_ip),
                    None => {
                        self.is_in_subnet(dst_ip)
                            || dst_ip == Ipv4Addr::BROADCAST
                            || dst_ip.is_multicast()
                    }
                };
                if !ip_ok {
                    return false;
                }
                if proto == TransportProto::Icmp {
                    return !dst_ip.is_multicast()
                        && dst_ip != Ipv4Addr::BROADCAST
                        && dst_ip != self.subnet_broadcast();
                }
                if dst_ip.is_multicast()
                    || dst_ip == Ipv4Addr::BROADCAST
                    || dst_ip == self.subnet_broadcast()
                {
                    return dst_port.is_some_and(|p| port_range.contains(p));
                }
                src_port.is_some_and(|p| port_range.contains(p))
                    || dst_port.is_some_and(|p| port_range.contains(p))
            }
            VlanPreset::RuleSet(_) => unreachable!(),
        }
    }

    /// Returns true if a destination IP + optional source/destination ports are allowed by the active preset.
    pub fn allows_packet(
        &self,
        dst_ip: Ipv4Addr,
        src_port: Option<u16>,
        dst_port: Option<u16>,
    ) -> bool {
        let proto = if src_port.is_some() || dst_port.is_some() {
            TransportProto::Udp
        } else {
            TransportProto::Icmp
        };
        self.allows_packet_proto(proto, dst_ip, src_port, dst_port)
    }

    /// Inbound packet policy with explicit transport protocol checks.
    pub fn allows_inbound_packet_proto(
        &self,
        proto: TransportProto,
        dst_ip: Ipv4Addr,
        dst_port: Option<u16>,
        allow_file_transfer_port: bool,
    ) -> bool {
        if matches!(proto, TransportProto::Other(_)) {
            return false;
        }
        if matches!(self.preset, VlanPreset::RuleSet(_)) {
            let info = Ipv4PacketInfo {
                src_ip: dst_ip,
                dst_ip,
                proto,
                src_port: None,
                dst_port,
            };
            return self.allows_inbound_packet_with_peer(&info, None, allow_file_transfer_port);
        }
        if allow_file_transfer_port
            && proto == TransportProto::Tcp
            && self.is_in_subnet(dst_ip)
            && !dst_ip.is_multicast()
            && dst_ip != Ipv4Addr::BROADCAST
            && dst_ip != self.subnet_broadcast()
            && dst_port == Some(OSF_FILE_TRANSFER_PORT)
        {
            return true;
        }

        match &self.preset {
            VlanPreset::GeneralLan => {
                self.is_in_subnet(dst_ip)
                    || dst_ip == Ipv4Addr::BROADCAST
                    || dst_ip == self.subnet_broadcast()
            }
            VlanPreset::MinecraftLan => {
                if dst_ip == Ipv4Addr::new(224, 0, 2, 60) {
                    return proto == TransportProto::Udp && dst_port == Some(4445);
                }
                self.is_in_subnet(dst_ip) || dst_ip == Ipv4Addr::BROADCAST
            }
            VlanPreset::Ollama => {
                if !self.is_in_subnet(dst_ip) {
                    return false;
                }
                if proto == TransportProto::Icmp {
                    return true;
                }
                dst_port == Some(11434)
            }
            VlanPreset::DedicatedServer => {
                self.is_in_subnet(dst_ip) || dst_ip == Ipv4Addr::BROADCAST
            }
            VlanPreset::Custom {
                target_ip,
                port_range,
            } => {
                let ip_ok = match target_ip {
                    Some(ip) => dst_ip == *ip || self.is_in_subnet(dst_ip),
                    None => {
                        self.is_in_subnet(dst_ip)
                            || dst_ip == Ipv4Addr::BROADCAST
                            || dst_ip.is_multicast()
                    }
                };
                if !ip_ok {
                    return false;
                }
                if proto == TransportProto::Icmp {
                    return !dst_ip.is_multicast()
                        && dst_ip != Ipv4Addr::BROADCAST
                        && dst_ip != self.subnet_broadcast();
                }
                dst_port.is_some_and(|p| port_range.contains(p))
            }
            VlanPreset::RuleSet(_) => unreachable!(),
        }
    }

    /// Inbound packet policy (strict destination-port matching so peers cannot bypass
    /// `Ollama` / `Custom` preset filters simply by spoofing their source port).
    pub fn allows_inbound_packet(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: Option<u16>,
        allow_file_transfer_port: bool,
    ) -> bool {
        let proto = if dst_port.is_some() {
            TransportProto::Udp
        } else {
            TransportProto::Icmp
        };
        self.allows_inbound_packet_proto(proto, dst_ip, dst_port, allow_file_transfer_port)
    }

    /// Returns true if a destination IP + optional destination port is allowed by the active preset.
    pub fn allows_traffic(&self, dst_ip: Ipv4Addr, dst_port: Option<u16>) -> bool {
        self.allows_packet(dst_ip, None, dst_port)
    }
}

/// Bounded symmetric stateful flow table so return packets from legitimate outbound
/// AND inbound connections are admitted even when strict directional rules are active.
pub struct OutboundFlowTable {
    flows: std::collections::HashMap<(u8, Ipv4Addr, u16, u16), std::time::Instant>,
    inbound_flows: std::collections::HashMap<(u8, Ipv4Addr, u16, u16), std::time::Instant>,
}

impl Default for OutboundFlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl OutboundFlowTable {
    const MAX_FLOWS: usize = 2048;
    const FLOW_TTL: std::time::Duration = std::time::Duration::from_secs(120);

    pub fn new() -> Self {
        Self {
            flows: std::collections::HashMap::new(),
            inbound_flows: std::collections::HashMap::new(),
        }
    }

    fn proto_byte(proto: TransportProto) -> Option<u8> {
        match proto {
            TransportProto::Tcp => Some(6),
            TransportProto::Udp => Some(17),
            _ => None,
        }
    }

    fn insert_bounded(
        map: &mut std::collections::HashMap<(u8, Ipv4Addr, u16, u16), std::time::Instant>,
        key: (u8, Ipv4Addr, u16, u16),
    ) {
        let now = std::time::Instant::now();
        if map.len() >= Self::MAX_FLOWS {
            map.retain(|_, ts| now.saturating_duration_since(*ts) < Self::FLOW_TTL);
            if map.len() >= Self::MAX_FLOWS {
                if let Some(oldest) = map.keys().next().copied() {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(key, now);
    }

    fn check_and_refresh(
        map: &mut std::collections::HashMap<(u8, Ipv4Addr, u16, u16), std::time::Instant>,
        key: (u8, Ipv4Addr, u16, u16),
    ) -> bool {
        let now = std::time::Instant::now();
        if let Some(ts) = map.get_mut(&key) {
            if now.saturating_duration_since(*ts) < Self::FLOW_TTL {
                *ts = now;
                return true;
            }
            map.remove(&key);
        }
        false
    }

    /// Records an allowed outbound flow `(proto, remote_dst_ip, local_src_port, remote_dst_port)`.
    pub fn record_outbound(&mut self, info: &Ipv4PacketInfo) {
        let (Some(p), Some(sp), Some(dp)) =
            (Self::proto_byte(info.proto), info.src_port, info.dst_port)
        else {
            return;
        };
        Self::insert_bounded(&mut self.flows, (p, info.dst_ip, sp, dp));
    }

    /// Returns true if an inbound packet is a reply to a previously recorded outbound flow.
    pub fn matches_inbound_reply(&mut self, info: &Ipv4PacketInfo) -> bool {
        let (Some(p), Some(sp), Some(dp)) =
            (Self::proto_byte(info.proto), info.src_port, info.dst_port)
        else {
            return false;
        };
        Self::check_and_refresh(&mut self.flows, (p, info.src_ip, dp, sp))
    }

    /// Records an allowed inbound flow `(proto, remote_src_ip, local_dst_port, remote_src_port)`.
    pub fn record_inbound(&mut self, info: &Ipv4PacketInfo) {
        let (Some(p), Some(sp), Some(dp)) =
            (Self::proto_byte(info.proto), info.src_port, info.dst_port)
        else {
            return;
        };
        Self::insert_bounded(&mut self.inbound_flows, (p, info.src_ip, dp, sp));
    }

    /// Returns true if an outbound packet is a reply to a previously recorded inbound flow.
    pub fn matches_outbound_reply(&mut self, info: &Ipv4PacketInfo) -> bool {
        let (Some(p), Some(sp), Some(dp)) =
            (Self::proto_byte(info.proto), info.src_port, info.dst_port)
        else {
            return false;
        };
        Self::check_and_refresh(&mut self.inbound_flows, (p, info.dst_ip, sp, dp))
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.inbound_flows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbound_filter_blocks_src_port_bypass_and_allows_outbound_replies() {
        let filter = VlanFilterConfig {
            subnet_base: Ipv4Addr::new(10, 66, 0, 0),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            preset: VlanPreset::Ollama,
        };
        let local = Ipv4Addr::new(10, 66, 0, 2);
        let peer = Ipv4Addr::new(10, 66, 0, 5);

        // Unsolicited inbound to SSH (22) with spoofed sport=11434 must be blocked.
        assert!(!filter.allows_inbound_packet(local, Some(22), false));
        // Unsolicited inbound to OSF_FILE_TRANSFER_PORT on strict Ollama preset must be blocked.
        assert!(!filter.allows_inbound_packet(local, Some(OSF_FILE_TRANSFER_PORT), false));
        // Legitimate inbound to Ollama port 11434 is allowed.
        assert!(filter.allows_inbound_packet(local, Some(11434), false));

        let mut flows = OutboundFlowTable::new();
        // Record outbound client connection local:51234 -> peer:11434.
        flows.record_outbound(&Ipv4PacketInfo {
            src_ip: local,
            dst_ip: peer,
            proto: TransportProto::Tcp,
            src_port: Some(51234),
            dst_port: Some(11434),
        });
        // Reply peer:11434 -> local:51234 is allowed.
        assert!(flows.matches_inbound_reply(&Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(11434),
            dst_port: Some(51234),
        }));
        // Unsolicited peer:11434 -> local:22 is NOT allowed.
        assert!(!flows.matches_inbound_reply(&Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(11434),
            dst_port: Some(22),
        }));
        // TransportProto::Other(_) and portless TCP/UDP must be denied on Ollama.
        assert!(!filter.allows_inbound_packet_proto(TransportProto::Other(47), local, None, false));
        assert!(!filter.allows_inbound_packet_proto(TransportProto::Tcp, local, None, false));
        assert!(!filter.allows_packet_proto(TransportProto::Other(47), local, None, None));
        assert!(!filter.allows_packet_proto(TransportProto::Udp, local, None, None));
        flows.clear();
        assert!(!flows.matches_inbound_reply(&Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(11434),
            dst_port: Some(51234),
        }));
    }

    #[test]
    fn directional_ruleset_and_symmetric_flow_replies() {
        let local = Ipv4Addr::new(10, 66, 0, 2);
        let peer = Ipv4Addr::new(10, 66, 0, 5);

        // Inbound-only TCP 11434 (hosting Ollama)
        let inbound_filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            allow_icmp: false,
            allow_file_transfer: false,
            rules: vec![FirewallRule {
                label: "Host Ollama".to_string(),
                enabled: true,
                direction: RuleDirection::Inbound,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(11434),
                scope: PeerScope::AnyPeer,
            }],
        }));
        let mut flows = OutboundFlowTable::new();

        let incoming_syn = Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(51000),
            dst_port: Some(11434),
        };
        assert!(inbound_filter.allows_inbound_packet_with_peer(&incoming_syn, None, false));
        flows.record_inbound(&incoming_syn);

        // Reply local:11434 -> peer:51000 is allowed via inbound flow table
        let outgoing_reply = Ipv4PacketInfo {
            src_ip: local,
            dst_ip: peer,
            proto: TransportProto::Tcp,
            src_port: Some(11434),
            dst_port: Some(51000),
        };
        assert!(!inbound_filter.allows_outbound_packet(&outgoing_reply, None));
        assert!(flows.matches_outbound_reply(&outgoing_reply));

        // Unsolicited outbound to peer:11434 or peer:22 is rejected
        let unsolicited_out = Ipv4PacketInfo {
            src_ip: local,
            dst_ip: peer,
            proto: TransportProto::Tcp,
            src_port: Some(52000),
            dst_port: Some(11434),
        };
        assert!(!inbound_filter.allows_outbound_packet(&unsolicited_out, None));
        assert!(!flows.matches_outbound_reply(&unsolicited_out));

        // Outbound-only TCP 22 (SSH client)
        let outbound_filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            allow_icmp: false,
            allow_file_transfer: false,
            rules: vec![FirewallRule {
                label: "SSH Client".to_string(),
                enabled: true,
                direction: RuleDirection::Outbound,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(22),
                scope: PeerScope::AnyPeer,
            }],
        }));
        let out_ssh = Ipv4PacketInfo {
            src_ip: local,
            dst_ip: peer,
            proto: TransportProto::Tcp,
            src_port: Some(53000),
            dst_port: Some(22),
        };
        assert!(outbound_filter.allows_outbound_packet(&out_ssh, None));
        flows.record_outbound(&out_ssh);

        let ssh_reply = Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(22),
            dst_port: Some(53000),
        };
        assert!(!outbound_filter.allows_inbound_packet_with_peer(&ssh_reply, None, false));
        assert!(flows.matches_inbound_reply(&ssh_reply));

        // Unsolicited inbound SSH is rejected
        let unsolicited_in = Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(54000),
            dst_port: Some(22),
        };
        assert!(!outbound_filter.allows_inbound_packet_with_peer(&unsolicited_in, None, false));
        assert!(!flows.matches_inbound_reply(&unsolicited_in));

        // clear() wipes both outbound and inbound tables
        flows.clear();
        assert!(!flows.matches_outbound_reply(&outgoing_reply));
        assert!(!flows.matches_inbound_reply(&ssh_reply));
    }

    #[test]
    fn protocol_and_port_range_matching() {
        let local = Ipv4Addr::new(10, 66, 0, 2);
        let peer = Ipv4Addr::new(10, 66, 0, 9);
        let filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            allow_icmp: false,
            allow_file_transfer: false,
            rules: vec![FirewallRule {
                label: "Valheim".to_string(),
                enabled: true,
                direction: RuleDirection::Both,
                protocol: RuleProtocol::Udp,
                port_range: PortRange::new(2458, 2456), // reversed bounds
                scope: PeerScope::AnyPeer,
            }],
        }));

        let udp_ok = Ipv4PacketInfo {
            src_ip: peer,
            dst_ip: local,
            proto: TransportProto::Udp,
            src_port: Some(50000),
            dst_port: Some(2457),
        };
        let tcp_bad = Ipv4PacketInfo {
            proto: TransportProto::Tcp,
            ..udp_ok
        };
        let other_bad = Ipv4PacketInfo {
            proto: TransportProto::Other(47),
            dst_port: None,
            src_port: None,
            ..udp_ok
        };
        let portless_udp = Ipv4PacketInfo {
            dst_port: None,
            src_port: None,
            ..udp_ok
        };

        assert!(filter.allows_inbound_packet_with_peer(&udp_ok, None, false));
        assert!(!filter.allows_inbound_packet_with_peer(&tcp_bad, None, false));
        assert!(!filter.allows_inbound_packet_with_peer(&other_bad, None, false));
        assert!(!filter.allows_inbound_packet_with_peer(&portless_udp, None, false));

        assert_eq!(PortRange::parse_str("25565"), Ok(PortRange::single(25565)));
        assert_eq!(
            PortRange::parse_str("2458 - 2456"),
            Ok(PortRange::new(2456, 2458))
        );
        assert!(PortRange::parse_str("0").is_err());
        assert!(PortRange::parse_str("0-100").is_err());
        assert!(PortRange::parse_str("70000").is_err());
        assert!(PortRange::parse_str("").is_err());
    }

    #[test]
    fn peer_scope_pubkey_virtual_ip_and_broadcast() {
        let local = Ipv4Addr::new(10, 66, 0, 2);
        let peer_a = Ipv4Addr::new(10, 66, 0, 5);
        let peer_b = Ipv4Addr::new(10, 66, 0, 6);
        let pk_a = crate::crypto::NodeIdentity::generate().public_key_bytes();
        let pk_b = crate::crypto::NodeIdentity::generate().public_key_bytes();
        let pk_a_upper = hex::encode_upper(pk_a);

        assert!(hex_matches_pubkey(&pk_a_upper, &pk_a));
        assert!(hex_matches_pubkey(&format!("osf1:{}", hex::encode(pk_a)), &pk_a));
        assert!(!hex_matches_pubkey(&pk_a_upper, &pk_b));
        assert!(!hex_matches_pubkey("short", &pk_a));

        let filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            allow_icmp: false,
            allow_file_transfer: false,
            rules: vec![
                FirewallRule {
                    label: "SSH From A".to_string(),
                    enabled: true,
                    direction: RuleDirection::Both,
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(22),
                    scope: PeerScope::PeerPubkey {
                        pubkey_hex: pk_a_upper,
                    },
                },
                FirewallRule {
                    label: "HTTP Peer B".to_string(),
                    enabled: true,
                    direction: RuleDirection::Both,
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(8080),
                    scope: PeerScope::VirtualIp { ip: peer_b },
                },
                FirewallRule {
                    label: "Discovery".to_string(),
                    enabled: true,
                    direction: RuleDirection::Both,
                    protocol: RuleProtocol::Both,
                    port_range: PortRange::single(7359),
                    scope: PeerScope::Broadcast,
                },
            ],
        }));

        assert!(filter.needs_peer_pubkey_lookup());
        assert!(filter.validate().is_ok());

        let ssh_in = Ipv4PacketInfo {
            src_ip: peer_a,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(50001),
            dst_port: Some(22),
        };
        assert!(filter.allows_inbound_packet_with_peer(&ssh_in, Some(&pk_a), false));
        assert!(!filter.allows_inbound_packet_with_peer(&ssh_in, Some(&pk_b), false));
        // Fail closed when unauthenticated (None)
        assert!(!filter.allows_inbound_packet_with_peer(&ssh_in, None, false));

        let http_from_b = Ipv4PacketInfo {
            src_ip: peer_b,
            dst_ip: local,
            proto: TransportProto::Tcp,
            src_port: Some(50002),
            dst_port: Some(8080),
        };
        let http_from_a = Ipv4PacketInfo {
            src_ip: peer_a,
            ..http_from_b
        };
        assert!(filter.allows_inbound_packet_with_peer(&http_from_b, None, false));
        assert!(!filter.allows_inbound_packet_with_peer(&http_from_a, None, false));

        let http_to_b = Ipv4PacketInfo {
            src_ip: local,
            dst_ip: peer_b,
            proto: TransportProto::Tcp,
            src_port: Some(50003),
            dst_port: Some(8080),
        };
        assert!(filter.allows_outbound_packet(&http_to_b, None));
        assert!(!filter.allows_outbound_packet(
            &Ipv4PacketInfo {
                dst_ip: peer_a,
                ..http_to_b
            },
            None
        ));

        let bcast_udp = Ipv4PacketInfo {
            src_ip: local,
            dst_ip: Ipv4Addr::BROADCAST,
            proto: TransportProto::Udp,
            src_port: Some(50004),
            dst_port: Some(7359),
        };
        let sub_bcast_udp = Ipv4PacketInfo {
            dst_ip: Ipv4Addr::new(10, 66, 0, 255),
            ..bcast_udp
        };
        let bcast_tcp = Ipv4PacketInfo {
            proto: TransportProto::Tcp,
            ..bcast_udp
        };
        assert!(filter.allows_outbound_packet(&bcast_udp, None));
        assert!(filter.allows_outbound_packet(&sub_bcast_udp, None));
        assert!(!filter.allows_outbound_packet(&bcast_tcp, None));
    }

    #[test]
    fn all_builtin_templates_validate_and_behave_correctly() {
        let mut seen_ids = std::collections::HashSet::new();
        for tpl in BuiltinFirewallTemplate::ALL {
            assert!(seen_ids.insert(tpl.id()), "duplicate template id {}", tpl.id());
            assert_eq!(BuiltinFirewallTemplate::from_id(tpl.id()), Some(*tpl));
            let rs = tpl.to_rule_set();
            assert!(!rs.rules.is_empty(), "template {} should have rules", tpl.id());
            let filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(rs));
            assert!(
                filter.validate().is_ok(),
                "template {} failed validation: {:?}",
                tpl.id(),
                filter.validate()
            );
        }
        assert_eq!(BuiltinFirewallTemplate::ALL.len(), 8);

        // Minecraft template allows 224.0.2.60:4445 UDP multicast discovery
        let mc = VlanFilterConfig::with_preset(VlanPreset::RuleSet(
            BuiltinFirewallTemplate::Minecraft.to_rule_set(),
        ));
        assert!(mc.allows_packet(Ipv4Addr::new(224, 0, 2, 60), None, Some(4445)));
        assert!(mc.allows_multicast_dst(Ipv4Addr::new(224, 0, 2, 60), Some(4445)));
        assert!(!mc.allows_multicast_dst(Ipv4Addr::new(224, 0, 0, 251), Some(5353)));

        // FileTransferOnly allows TCP 39662 and denies ICMP / SSH
        let ft = VlanFilterConfig::with_preset(VlanPreset::RuleSet(
            BuiltinFirewallTemplate::FileTransferOnly.to_rule_set(),
        ));
        let local = Ipv4Addr::new(10, 66, 0, 2);
        let peer = Ipv4Addr::new(10, 66, 0, 5);
        assert!(ft.allows_inbound_packet_with_peer(
            &Ipv4PacketInfo {
                src_ip: peer,
                dst_ip: local,
                proto: TransportProto::Tcp,
                src_port: Some(50000),
                dst_port: Some(OSF_FILE_TRANSFER_PORT),
            },
            None,
            false
        ));
        assert!(!ft.allows_inbound_packet_with_peer(
            &Ipv4PacketInfo {
                src_ip: peer,
                dst_ip: local,
                proto: TransportProto::Icmp,
                src_port: None,
                dst_port: None,
            },
            None,
            false
        ));
        assert!(!ft.allows_inbound_packet_with_peer(
            &Ipv4PacketInfo {
                src_ip: peer,
                dst_ip: local,
                proto: TransportProto::Tcp,
                src_port: Some(50000),
                dst_port: Some(22),
            },
            None,
            false
        ));

        // from_cli recognizes new templates
        assert!(matches!(
            VlanPreset::from_cli("jellyfin", None, None),
            VlanPreset::RuleSet(_)
        ));
        assert!(matches!(
            VlanPreset::from_cli("file_transfer", None, None),
            VlanPreset::RuleSet(_)
        ));
    }

    #[test]
    fn validate_rejects_malformed_rulesets() {
        // Port 0
        let f_zero = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            rules: vec![FirewallRule {
                label: "bad".to_string(),
                enabled: true,
                direction: RuleDirection::Both,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(0),
                scope: PeerScope::AnyPeer,
            }],
            ..Default::default()
        }));
        assert!(f_zero.validate().is_err());

        // Too many rules
        let f_many = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            rules: (0..=MAX_FIREWALL_RULES)
                .map(|i| FirewallRule {
                    label: format!("r{i}"),
                    enabled: true,
                    direction: RuleDirection::Both,
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(1000 + i as u16),
                    scope: PeerScope::AnyPeer,
                })
                .collect(),
            ..Default::default()
        }));
        assert!(f_many.validate().is_err());

        // Invalid pubkey
        let f_pk = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            rules: vec![FirewallRule {
                label: "bad pk".to_string(),
                enabled: true,
                direction: RuleDirection::Both,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(22),
                scope: PeerScope::PeerPubkey {
                    pubkey_hex: "not-hex".to_string(),
                },
            }],
            ..Default::default()
        }));
        assert!(f_pk.validate().is_err());

        // Forbidden VirtualIp values
        for bad_ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
        ] {
            let f_ip = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
                rules: vec![FirewallRule {
                    label: "bad ip".to_string(),
                    enabled: true,
                    direction: RuleDirection::Both,
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(22),
                    scope: PeerScope::VirtualIp { ip: bad_ip },
                }],
                ..Default::default()
            }));
            assert!(f_ip.validate().is_err(), "expected {bad_ip} to fail validation");
        }

        // Label too long
        let f_lbl = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            rules: vec![FirewallRule {
                label: "x".repeat(MAX_FIREWALL_RULE_LABEL_LEN + 1),
                enabled: true,
                direction: RuleDirection::Both,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(22),
                scope: PeerScope::AnyPeer,
            }],
            ..Default::default()
        }));
        assert!(f_lbl.validate().is_err());
    }
}
