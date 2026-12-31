//! Split-tunnel / Host-to-LAN bridge configuration, validation, and route advertisement types.
//!
//! Security model:
//! - Disabled by default (`LanBridgeConfig::default().enabled == false`).
//! - Never exposes the entire LAN; only explicit allowlisted `IP:port`/protocol rules.
//! - Direct split-tunnel targets are restricted strictly to RFC1918 private IPv4 ranges
//!   (`/24..=/32`) that do not overlap the room's virtual subnet.
//! - `127.0.0.1/32` is permitted **only** with an explicit `virtual_port` mapping on a single
//!   port (never as a routable split-tunnel CIDR) so localhost-only apps like Ollama or dev
//!   servers can be exposed cleanly without rebinding them to `0.0.0.0`.
//! - Link-local (`169.254.0.0/16`), unspecified (`0.0.0.0/8`), multicast, broadcast, non-`.1`
//!   loopback (`127.0.0.2`, etc.), and public IPv4 targets are always rejected.

use crate::crypto::parse_pubkey_hex;
use crate::packet::Ipv4PacketInfo;
use crate::presets::{hex_matches_pubkey, PortRange, RuleProtocol, OSF_FILE_TRANSFER_PORT};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::Ipv4Addr;

pub const MAX_BRIDGE_RULES: usize = 32;
pub const MAX_BRIDGE_LABEL_LEN: usize = 64;
pub const MAX_BRIDGE_SPECIFIC_PEERS: usize = 32;
pub const MIN_BRIDGE_PREFIX_LEN: u8 = 24;

fn default_true() -> bool {
    true
}

/// Normalized IPv4 CIDR block (host bits cleared).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, String> {
        if prefix_len > 32 {
            return Err(format!("invalid CIDR prefix length /{prefix_len}"));
        }
        let mask = prefix_to_mask(prefix_len);
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub const fn host(ip: Ipv4Addr) -> Self {
        Self {
            network: ip,
            prefix_len: 32,
        }
    }

    /// Parses `"192.168.1.50"` (as `/32`) or `"192.168.1.48/28"`.
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("target IP or CIDR is required".to_string());
        }
        if let Some((ip_s, pref_s)) = trimmed.split_once('/') {
            let ip = ip_s
                .trim()
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("invalid IPv4 address '{}'", ip_s.trim()))?;
            let prefix_len = pref_s
                .trim()
                .parse::<u8>()
                .map_err(|_| format!("invalid CIDR prefix '/{}'", pref_s.trim()))?;
            Self::new(ip, prefix_len)
        } else {
            let ip = trimmed
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("invalid IPv4 address '{trimmed}'"))?;
            Ok(Self::host(ip))
        }
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(prefix_to_mask(self.prefix_len))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        let mask = prefix_to_mask(self.prefix_len);
        Ipv4Addr::from((u32::from(self.network) & mask) | !mask)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = prefix_to_mask(self.prefix_len);
        (u32::from(ip) & mask) == (u32::from(self.network) & mask)
    }

    pub fn is_single_host(&self) -> bool {
        self.prefix_len == 32
    }

    /// Strictly matches `127.0.0.1/32` only (mapped virtual-port forwarding only).
    pub fn is_loopback_host(&self) -> bool {
        self.prefix_len == 32 && self.network == Ipv4Addr::LOCALHOST
    }

    /// Returns true if every address in this CIDR lies inside RFC1918 private space
    /// (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`).
    pub fn is_rfc1918_range(&self) -> bool {
        if self.prefix_len > 32 {
            return false;
        }
        let first = self.network;
        let last = self.broadcast();
        first.is_private() && last.is_private() && is_same_rfc1918_block(first, last)
    }

    pub fn overlaps_subnet(&self, subnet_base: Ipv4Addr, subnet_mask: Ipv4Addr) -> bool {
        let m1 = prefix_to_mask(self.prefix_len);
        let m2 = u32::from(subnet_mask);
        let common = m1 & m2;
        (u32::from(self.network) & common) == (u32::from(subnet_base) & common)
    }

    pub fn format_display(&self) -> String {
        if self.prefix_len == 32 {
            self.network.to_string()
        } else {
            format!("{}/{}", self.network, self.prefix_len)
        }
    }

    pub fn format_cidr(&self) -> String {
        format!("{}/{}", self.network, self.prefix_len)
    }
}

fn prefix_to_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn is_same_rfc1918_block(a: Ipv4Addr, b: Ipv4Addr) -> bool {
    let ao = a.octets();
    let bo = b.octets();
    let block = |o: [u8; 4]| -> Option<u8> {
        if o[0] == 10 {
            Some(1)
        } else if o[0] == 172 && (16..=31).contains(&o[1]) {
            Some(2)
        } else if o[0] == 192 && o[1] == 168 {
            Some(3)
        } else {
            None
        }
    };
    matches!((block(ao), block(bo)), (Some(x), Some(y)) if x == y)
}

/// Which authenticated room peers may reach a bridged LAN target.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BridgePeerAccess {
    #[default]
    AnyApprovedPeer,
    SpecificPeers {
        pubkeys_hex: Vec<String>,
    },
}

impl BridgePeerAccess {
    pub fn allows_peer(&self, peer_pubkey: &[u8; 32]) -> bool {
        match self {
            Self::AnyApprovedPeer => true,
            Self::SpecificPeers { pubkeys_hex } => pubkeys_hex
                .iter()
                .any(|k| hex_matches_pubkey(k, peer_pubkey)),
        }
    }
}

/// Explicit allowlist rule exposing a local LAN target (or mapped `127.0.0.1` port) over `osf-vlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanBridgeRule {
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub target_cidr: Ipv4Cidr,
    pub protocol: RuleProtocol,
    pub port_range: PortRange,
    /// Optional mapped port on this node's `osf-vlan` virtual IP (zero route changes required).
    /// Required for `127.0.0.1` targets; only valid on single-host (`/32`) single-port rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_port: Option<u16>,
    #[serde(default)]
    pub allowed_peer: BridgePeerAccess,
}

impl LanBridgeRule {
    /// Returns true if remote peers may opt in to a direct split-tunnel OS route for this rule.
    /// `127.0.0.1` is NEVER routable as a split-tunnel CIDR.
    pub fn is_routable_split_tunnel(&self) -> bool {
        !self.target_cidr.is_loopback_host()
    }

    pub fn to_advertised_entry(&self) -> BridgeAdvertisedEntry {
        BridgeAdvertisedEntry {
            label: self.label.clone(),
            target_cidr: self.target_cidr,
            protocol: self.protocol,
            port_range: self.port_range,
            virtual_port: self.virtual_port,
            routable: self.is_routable_split_tunnel(),
        }
    }

    /// Formats a rule for `osf-vlan.ini` / CLI `--bridge-rule`.
    /// Format: `<label>|<cidr>|<tcp|udp|both>|<port_or_range>|<virtual_port_or_none>|<any_or_comma_pubkeys>`
    pub fn format_rule_spec(&self) -> String {
        let label = self.label.replace('|', " ");
        let vport = self
            .virtual_port
            .map(|p| p.to_string())
            .unwrap_or_else(|| "none".to_string());
        let peers = match &self.allowed_peer {
            BridgePeerAccess::AnyApprovedPeer => "any".to_string(),
            BridgePeerAccess::SpecificPeers { pubkeys_hex } => pubkeys_hex.join(","),
        };
        format!(
            "{}|{}|{}|{}|{}|{}",
            label.trim(),
            self.target_cidr.format_cidr(),
            self.protocol.as_str(),
            self.port_range.format_display(),
            vport,
            peers
        )
    }

    /// Parses a rule spec formatted by `format_rule_spec`.
    pub fn parse_rule_spec(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.split('|').map(str::trim).collect();
        if parts.len() != 6 {
            return Err(
                "bridge rule format: label|cidr|tcp/udp/both|port[-end]|vport/none|any/pk1,pk2"
                    .to_string(),
            );
        }
        let label = parts[0].to_string();
        let target_cidr = Ipv4Cidr::parse_str(parts[1])?;
        let protocol = match parts[2].to_ascii_lowercase().as_str() {
            "tcp" => RuleProtocol::Tcp,
            "udp" => RuleProtocol::Udp,
            "both" => RuleProtocol::Both,
            other => return Err(format!("invalid bridge protocol '{other}'")),
        };
        let port_range = PortRange::parse_str(parts[3])?;
        let virtual_port = match parts[4].to_ascii_lowercase().as_str() {
            "" | "none" | "-" => None,
            raw => {
                let p = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid virtual_port '{raw}'"))?;
                if p == 0 {
                    return Err("virtual_port 0 is not allowed".to_string());
                }
                Some(p)
            }
        };
        let allowed_peer = match parts[5].to_ascii_lowercase().as_str() {
            "" | "any" | "*" => BridgePeerAccess::AnyApprovedPeer,
            _ => {
                let mut keys = Vec::new();
                for k in parts[5].split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let pk = parse_pubkey_hex(k)
                        .map_err(|e| format!("invalid peer pubkey '{k}': {e}"))?;
                    keys.push(hex::encode(pk));
                }
                if keys.is_empty() {
                    BridgePeerAccess::AnyApprovedPeer
                } else {
                    BridgePeerAccess::SpecificPeers { pubkeys_hex: keys }
                }
            }
        };
        Ok(Self {
            label,
            enabled: true,
            target_cidr,
            protocol,
            port_range,
            virtual_port,
            allowed_peer,
        })
    }
}

/// Match result returned by `LanBridgeConfig::resolve_inbound`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeMatch {
    pub lan_ip: Ipv4Addr,
    pub lan_port: u16,
    pub rule_index: usize,
}

/// Per-room Host-to-LAN bridge configuration (disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LanBridgeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rules: Vec<LanBridgeRule>,
}

impl LanBridgeConfig {
    pub fn active_rule_count(&self) -> usize {
        if !self.enabled {
            0
        } else {
            self.rules.iter().filter(|r| r.enabled).count()
        }
    }

    pub fn validate(&self, vlan_subnet_base: Ipv4Addr, vlan_subnet_mask: Ipv4Addr) -> Result<(), String> {
        if self.rules.len() > MAX_BRIDGE_RULES {
            return Err(format!(
                "too many bridge rules ({} > max {MAX_BRIDGE_RULES})",
                self.rules.len()
            ));
        }
        let mut seen_virtual_ports: HashSet<(u8, u16)> = HashSet::new();

        for (idx, rule) in self.rules.iter().enumerate() {
            let row = idx + 1;
            if rule.label.chars().count() > MAX_BRIDGE_LABEL_LEN {
                return Err(format!(
                    "bridge rule #{row}: label exceeds {MAX_BRIDGE_LABEL_LEN} characters"
                ));
            }
            if rule.port_range.start == 0 || rule.port_range.end == 0 {
                return Err(format!("bridge rule #{row}: port 0 is not allowed"));
            }
            let (lo, hi) = rule.port_range.normalized();
            if rule.target_cidr.prefix_len < MIN_BRIDGE_PREFIX_LEN
                || rule.target_cidr.prefix_len > 32
            {
                return Err(format!(
                    "bridge rule #{row}: CIDR prefix /{} must be between /{MIN_BRIDGE_PREFIX_LEN} and /32",
                    rule.target_cidr.prefix_len
                ));
            }

            if rule.target_cidr.is_loopback_host() {
                if rule.virtual_port.is_none() || lo != hi {
                    return Err(format!(
                        "bridge rule #{row}: 127.0.0.1 requires a single port and an explicit mapped virtual port"
                    ));
                }
            } else {
                if !rule.target_cidr.is_rfc1918_range() {
                    return Err(format!(
                        "bridge rule #{row}: target {} must be an RFC1918 private LAN range (or 127.0.0.1 with mapped virtual port)",
                        rule.target_cidr.format_display()
                    ));
                }
                if rule
                    .target_cidr
                    .overlaps_subnet(vlan_subnet_base, vlan_subnet_mask)
                {
                    return Err(format!(
                        "bridge rule #{row}: target {} overlaps the active Virtual LAN subnet {}/{}",
                        rule.target_cidr.format_display(),
                        vlan_subnet_base,
                        u32::from(vlan_subnet_mask).count_ones()
                    ));
                }
            }

            if let Some(vp) = rule.virtual_port {
                if vp == 0 || vp == OSF_FILE_TRANSFER_PORT {
                    return Err(format!(
                        "bridge rule #{row}: virtual port {vp} is reserved or invalid"
                    ));
                }
                if !rule.target_cidr.is_single_host() || lo != hi {
                    return Err(format!(
                        "bridge rule #{row}: mapped virtual port is only allowed on single-host (/32) single-port rules"
                    ));
                }
                if rule.enabled {
                    let protos: &[u8] = match rule.protocol {
                        RuleProtocol::Tcp => &[6],
                        RuleProtocol::Udp => &[17],
                        RuleProtocol::Both => &[6, 17],
                    };
                    for &p in protos {
                        if !seen_virtual_ports.insert((p, vp)) {
                            let pname = if p == 6 { "TCP" } else { "UDP" };
                            return Err(format!(
                                "bridge rule #{row}: duplicate mapped {pname} virtual port {vp}"
                            ));
                        }
                    }
                }
            }

            if let BridgePeerAccess::SpecificPeers { pubkeys_hex } = &rule.allowed_peer {
                if pubkeys_hex.is_empty() || pubkeys_hex.len() > MAX_BRIDGE_SPECIFIC_PEERS {
                    return Err(format!(
                        "bridge rule #{row}: specific peer list must have 1..={MAX_BRIDGE_SPECIFIC_PEERS} keys"
                    ));
                }
                for raw_key in pubkeys_hex {
                    parse_pubkey_hex(raw_key).map_err(|e| {
                        format!("bridge rule #{row}: invalid peer public key: {e}")
                    })?;
                }
            }
        }
        Ok(())
    }

    /// Returns true if an inbound packet from an authenticated peer matches any enabled bridge rule.
    pub fn resolve_inbound(
        &self,
        local_ip: Ipv4Addr,
        info: &Ipv4PacketInfo,
        sender_pubkey: &[u8; 32],
    ) -> Option<BridgeMatch> {
        if !self.enabled {
            return None;
        }
        let dp = info.dst_port?;
        if info.dst_ip == local_ip {
            for (idx, rule) in self.rules.iter().enumerate() {
                if rule.enabled
                    && rule.virtual_port == Some(dp)
                    && rule.protocol.matches(info.proto)
                    && rule.allowed_peer.allows_peer(sender_pubkey)
                {
                    let (lo, _) = rule.port_range.normalized();
                    return Some(BridgeMatch {
                        lan_ip: rule.target_cidr.network,
                        lan_port: lo,
                        rule_index: idx,
                    });
                }
            }
            None
        } else {
            for (idx, rule) in self.rules.iter().enumerate() {
                if rule.enabled
                    && !rule.target_cidr.is_loopback_host()
                    && rule.target_cidr.contains(info.dst_ip)
                    && rule.protocol.matches(info.proto)
                    && rule.port_range.contains(dp)
                    && rule.allowed_peer.allows_peer(sender_pubkey)
                {
                    return Some(BridgeMatch {
                        lan_ip: info.dst_ip,
                        lan_port: dp,
                        rule_index: idx,
                    });
                }
            }
            None
        }
    }

    /// Returns true if an existing bridged session `(rule_index, lan_ip, lan_port, proto, peer_pk)`
    /// is still allowed under this configuration (used to tear down sessions on live rule edits).
    pub fn is_session_allowed(
        &self,
        rule_index: usize,
        lan_ip: Ipv4Addr,
        lan_port: u16,
        proto: crate::packet::TransportProto,
        peer_pubkey: &[u8; 32],
    ) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(rule) = self.rules.get(rule_index) else {
            return false;
        };
        rule.enabled
            && rule.target_cidr.contains(lan_ip)
            && rule.port_range.contains(lan_port)
            && rule.protocol.matches(proto)
            && rule.allowed_peer.allows_peer(peer_pubkey)
    }

    /// Builds the filtered advertisement list visible to a specific authenticated peer.
    pub fn advertised_entries_for_peer(&self, peer_pubkey: &[u8; 32]) -> Vec<BridgeAdvertisedEntry> {
        if !self.enabled {
            return Vec::new();
        }
        self.rules
            .iter()
            .filter(|r| r.enabled && r.allowed_peer.allows_peer(peer_pubkey))
            .map(LanBridgeRule::to_advertised_entry)
            .collect()
    }
}

/// Wire entry inside a signed `VlanBridgeAnnounce` signaling payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeAdvertisedEntry {
    #[serde(default)]
    pub label: String,
    pub target_cidr: Ipv4Cidr,
    pub protocol: RuleProtocol,
    pub port_range: PortRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_port: Option<u16>,
    #[serde(default)]
    pub routable: bool,
}

impl BridgeAdvertisedEntry {
    pub fn validate(&self) -> Result<(), String> {
        if self.label.chars().count() > MAX_BRIDGE_LABEL_LEN {
            return Err("advertised bridge label too long".to_string());
        }
        if self.port_range.start == 0 || self.port_range.end == 0 {
            return Err("advertised bridge port 0 is invalid".to_string());
        }
        if self.target_cidr.prefix_len < MIN_BRIDGE_PREFIX_LEN || self.target_cidr.prefix_len > 32 {
            return Err("advertised bridge CIDR prefix out of bounds".to_string());
        }
        if self.target_cidr.is_loopback_host() {
            if self.routable || self.virtual_port.is_none() {
                return Err("advertised 127.0.0.1 entry must be non-routable with virtual_port".to_string());
            }
        } else if !self.target_cidr.is_rfc1918_range() {
            return Err("advertised bridge target is not RFC1918".to_string());
        }
        if let Some(vp) = self.virtual_port {
            if vp == 0 || vp == OSF_FILE_TRANSFER_PORT {
                return Err("advertised bridge virtual_port is reserved".to_string());
            }
        }
        Ok(())
    }
}

/// Remote peer's advertised bridge route enriched with sender metadata for UI/telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvertisedBridgeRoute {
    pub bridge_peer_id: String,
    pub bridge_peer_name: String,
    pub bridge_pubkey_hex: String,
    pub bridge_virtual_ip: Ipv4Addr,
    pub label: String,
    pub target_cidr: Ipv4Cidr,
    pub protocol: RuleProtocol,
    pub port_range: PortRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_port: Option<u16>,
    #[serde(default)]
    pub routable: bool,
}

/// Client-side explicit opt-in to route a specific RFC1918 CIDR via a trusted bridge peer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AcceptedBridgeRoute {
    pub bridge_pubkey_hex: String,
    pub target_cidr: Ipv4Cidr,
}

impl AcceptedBridgeRoute {
    pub fn validate(&self, vlan_subnet_base: Ipv4Addr, vlan_subnet_mask: Ipv4Addr) -> Result<(), String> {
        parse_pubkey_hex(&self.bridge_pubkey_hex)
            .map_err(|e| format!("invalid accepted bridge peer pubkey: {e}"))?;
        if self.target_cidr.prefix_len < MIN_BRIDGE_PREFIX_LEN || self.target_cidr.prefix_len > 32 {
            return Err(format!(
                "accepted bridge CIDR /{} must be between /{MIN_BRIDGE_PREFIX_LEN} and /32",
                self.target_cidr.prefix_len
            ));
        }
        if self.target_cidr.is_loopback_host() || !self.target_cidr.is_rfc1918_range() {
            return Err(format!(
                "accepted bridge CIDR {} must be an RFC1918 private LAN range",
                self.target_cidr.format_display()
            ));
        }
        if self
            .target_cidr
            .overlaps_subnet(vlan_subnet_base, vlan_subnet_mask)
        {
            return Err(format!(
                "accepted bridge CIDR {} overlaps active Virtual LAN subnet",
                self.target_cidr.format_display()
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::NodeIdentity;
    use crate::packet::TransportProto;

    #[test]
    fn cidr_parsing_normalization_and_validation() {
        let host = Ipv4Cidr::parse_str("192.168.1.50").unwrap();
        assert_eq!(host.prefix_len, 32);
        assert_eq!(host.network, Ipv4Addr::new(192, 168, 1, 50));
        assert!(host.contains(Ipv4Addr::new(192, 168, 1, 50)));
        assert!(!host.contains(Ipv4Addr::new(192, 168, 1, 51)));
        assert!(host.is_rfc1918_range());

        let sub = Ipv4Cidr::parse_str("192.168.1.55/28").unwrap();
        assert_eq!(sub.network, Ipv4Addr::new(192, 168, 1, 48));
        assert!(sub.contains(Ipv4Addr::new(192, 168, 1, 63)));
        assert!(!sub.contains(Ipv4Addr::new(192, 168, 1, 64)));
        assert!(sub.overlaps_subnet(Ipv4Addr::new(192, 168, 1, 0), Ipv4Addr::new(255, 255, 255, 0)));
        assert!(!sub.overlaps_subnet(Ipv4Addr::new(10, 66, 0, 0), Ipv4Addr::new(255, 255, 255, 0)));

        let lo = Ipv4Cidr::parse_str("127.0.0.1").unwrap();
        assert!(lo.is_loopback_host());
        assert!(!lo.is_rfc1918_range());

        let lo2 = Ipv4Cidr::parse_str("127.0.0.2").unwrap();
        assert!(!lo2.is_loopback_host());

        assert!(Ipv4Cidr::parse_str("192.168.1.1/33").is_err());
        assert!(Ipv4Cidr::parse_str("").is_err());
    }

    #[test]
    fn bridge_config_validation_enforces_security_guardrails() {
        let base = Ipv4Addr::new(10, 66, 0, 0);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let pk_ok = NodeIdentity::generate().public_key_hex();

        // Valid NAS + localhost Ollama mapped port
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![
                LanBridgeRule {
                    label: "NAS SMB".to_string(),
                    enabled: true,
                    target_cidr: Ipv4Cidr::parse_str("192.168.1.50").unwrap(),
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(445),
                    virtual_port: Some(445),
                    allowed_peer: BridgePeerAccess::SpecificPeers {
                        pubkeys_hex: vec![pk_ok.clone()],
                    },
                },
                LanBridgeRule {
                    label: "Local Ollama".to_string(),
                    enabled: true,
                    target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(11434),
                    virtual_port: Some(11434),
                    allowed_peer: BridgePeerAccess::AnyApprovedPeer,
                },
            ],
        };
        assert!(cfg.validate(base, mask).is_ok());
        assert!(!cfg.rules[1].is_routable_split_tunnel());
        assert!(cfg.rules[0].is_routable_split_tunnel());

        // Reject 127.0.0.1 without virtual_port
        let bad_lo = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "bad lo".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(11434),
                virtual_port: None,
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        assert!(bad_lo.validate(base, mask).is_err());

        // Reject forbidden IPs (metadata, other loopback, public, multicast, VLAN overlap)
        for bad_cidr in [
            "169.254.169.254",
            "127.0.0.2",
            "8.8.8.8",
            "224.0.0.1",
            "10.66.0.5",
            "10.0.0.0/16",
        ] {
            let bad = LanBridgeConfig {
                enabled: true,
                rules: vec![LanBridgeRule {
                    label: "bad".to_string(),
                    enabled: true,
                    target_cidr: Ipv4Cidr::parse_str(bad_cidr).unwrap(),
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(80),
                    virtual_port: None,
                    allowed_peer: BridgePeerAccess::AnyApprovedPeer,
                }],
            };
            assert!(bad.validate(base, mask).is_err(), "expected {bad_cidr} rejected");
        }

        // Reject reserved file-transfer virtual port and duplicate virtual port
        let dup_vp = LanBridgeConfig {
            enabled: true,
            rules: vec![
                LanBridgeRule {
                    label: "a".to_string(),
                    enabled: true,
                    target_cidr: Ipv4Cidr::parse_str("192.168.1.10").unwrap(),
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(80),
                    virtual_port: Some(8080),
                    allowed_peer: BridgePeerAccess::AnyApprovedPeer,
                },
                LanBridgeRule {
                    label: "b".to_string(),
                    enabled: true,
                    target_cidr: Ipv4Cidr::parse_str("192.168.1.11").unwrap(),
                    protocol: RuleProtocol::Both,
                    port_range: PortRange::single(81),
                    virtual_port: Some(8080),
                    allowed_peer: BridgePeerAccess::AnyApprovedPeer,
                },
            ],
        };
        assert!(dup_vp.validate(base, mask).is_err());

        let reserved_vp = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "ft".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::parse_str("192.168.1.10").unwrap(),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(80),
                virtual_port: Some(OSF_FILE_TRANSFER_PORT),
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        assert!(reserved_vp.validate(base, mask).is_err());

        // AcceptedBridgeRoute rejects 127.0.0.1 and VLAN overlap
        assert!(AcceptedBridgeRoute {
            bridge_pubkey_hex: pk_ok.clone(),
            target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
        }
        .validate(base, mask)
        .is_err());
        assert!(AcceptedBridgeRoute {
            bridge_pubkey_hex: pk_ok.clone(),
            target_cidr: Ipv4Cidr::parse_str("192.168.1.50").unwrap(),
        }
        .validate(base, mask)
        .is_ok());

        // Rule spec roundtrip
        let spec = cfg.rules[0].format_rule_spec();
        let parsed = LanBridgeRule::parse_rule_spec(&spec).unwrap();
        assert_eq!(parsed.label, "NAS SMB");
        assert_eq!(parsed.target_cidr, cfg.rules[0].target_cidr);
        assert_eq!(parsed.virtual_port, Some(445));
        assert_eq!(parsed.allowed_peer, cfg.rules[0].allowed_peer);
    }

    #[test]
    fn resolve_inbound_respects_peer_scoping_and_virtual_port() {
        let alice = NodeIdentity::generate().public_key_bytes();
        let bob = NodeIdentity::generate().public_key_bytes();
        let local_ip = Ipv4Addr::new(10, 66, 0, 10);
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "Jellyfin".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::parse_str("192.168.1.20").unwrap(),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(8096),
                virtual_port: Some(8096),
                allowed_peer: BridgePeerAccess::SpecificPeers {
                    pubkeys_hex: vec![hex::encode(alice)],
                },
            }],
        };
        let mapped_pkt = Ipv4PacketInfo {
            src_ip: Ipv4Addr::new(10, 66, 0, 25),
            dst_ip: local_ip,
            proto: TransportProto::Tcp,
            src_port: Some(50000),
            dst_port: Some(8096),
        };
        let m = cfg.resolve_inbound(local_ip, &mapped_pkt, &alice).unwrap();
        assert_eq!(m.lan_ip, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(m.lan_port, 8096);
        assert!(cfg.resolve_inbound(local_ip, &mapped_pkt, &bob).is_none());

        let direct_pkt = Ipv4PacketInfo {
            dst_ip: Ipv4Addr::new(192, 168, 1, 20),
            ..mapped_pkt
        };
        assert!(cfg.resolve_inbound(local_ip, &direct_pkt, &alice).is_some());
        assert!(cfg.resolve_inbound(local_ip, &direct_pkt, &bob).is_none());

        assert_eq!(cfg.advertised_entries_for_peer(&alice).len(), 1);
        assert_eq!(cfg.advertised_entries_for_peer(&bob).len(), 0);
    }
}
