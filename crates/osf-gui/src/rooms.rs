use crate::theme::ConnStatus;
use osf_core::config::NetworkingMode;
use osf_core::rendezvous::{is_mqtt_signaling, MqttMember};
use osf_vlan::{
    deterministic_subnet_for_room, parse_pubkey_hex, AcceptedBridgeRoute, BuiltinFirewallTemplate,
    DiffSummary, EncryptionMode, FirewallRule, FirewallRuleSet, LanBridgeConfig, PeerScope,
    PortRange, RoomSecurityConfig, RuleDirection, RuleProtocol, TransferDecision, TransferOffer,
    UserspaceNetHandle, VlanControlCommand, VlanFilterConfig, VlanPreset, VlanStats,
    VlanStatsSnapshot, VlanTransportMode, DEFAULT_SUBNET_BASE,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::mpsc::UnboundedSender;
use zeroize::Zeroize;

fn default_port_start() -> String {
    "25565".to_string()
}

fn default_port_end() -> String {
    "25575".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedPeerEntry {
    pub label: String,
    pub pubkey_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FriendEntry {
    pub pubkey_hex: String,
    pub nickname: String,
    #[serde(default)]
    pub trusted: bool,
}

/// A reusable custom firewall rule profile stored in `profile.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedFirewallProfile {
    pub id: String,
    pub name: String,
    pub rule_set: FirewallRuleSet,
}

/// Per-room firewall selection referencing General LAN, a built-in template,
/// a saved custom profile, or an inline room-specific rule set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoomFirewallSelection {
    #[default]
    GeneralLan,
    BuiltinTemplate {
        template_id: String,
    },
    SavedProfile {
        profile_id: String,
    },
    InlineRules {
        rule_set: FirewallRuleSet,
    },
}

impl RoomFirewallSelection {
    /// Migrates legacy `vlan_preset_idx` + custom IP/port fields to a `RoomFirewallSelection`.
    pub fn from_legacy(
        preset_idx: usize,
        custom_ip: &str,
        port_start: &str,
        port_end: &str,
    ) -> Self {
        match preset_idx {
            1 => Self::BuiltinTemplate {
                template_id: BuiltinFirewallTemplate::Minecraft.id().to_string(),
            },
            2 => Self::BuiltinTemplate {
                template_id: BuiltinFirewallTemplate::Ollama.id().to_string(),
            },
            3 => Self::GeneralLan, // Legacy DedicatedServer allowed all in-subnet + broadcast
            4 => {
                let start = port_start
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .unwrap_or(1);
                let end = port_end
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .unwrap_or(65535);
                let (lo, hi) = if start <= end {
                    (start, end)
                } else {
                    (end, start)
                };
                let scope = match custom_ip.trim().parse::<Ipv4Addr>() {
                    Ok(ip) if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_link_local() => {
                        PeerScope::VirtualIp { ip }
                    }
                    _ => PeerScope::AnyPeer,
                };
                Self::InlineRules {
                    rule_set: FirewallRuleSet {
                        allow_icmp: true,
                        allow_file_transfer: true,
                        rules: vec![FirewallRule {
                            label: "Custom".to_string(),
                            enabled: true,
                            direction: RuleDirection::Both,
                            protocol: RuleProtocol::Both,
                            port_range: PortRange::new(lo, hi),
                            scope,
                        }],
                    },
                }
            }
            _ => Self::GeneralLan,
        }
    }

    /// Resolves this selection to a concrete `VlanPreset`.
    pub fn to_vlan_preset(&self, profiles: &[SavedFirewallProfile]) -> VlanPreset {
        match self {
            Self::GeneralLan => VlanPreset::GeneralLan,
            Self::BuiltinTemplate { template_id } => BuiltinFirewallTemplate::from_id(template_id)
                .map(|t| VlanPreset::RuleSet(t.to_rule_set()))
                .unwrap_or(VlanPreset::GeneralLan),
            Self::SavedProfile { profile_id } => profiles
                .iter()
                .find(|p| p.id == *profile_id)
                .map(|p| VlanPreset::RuleSet(p.rule_set.clone()))
                .unwrap_or(VlanPreset::GeneralLan),
            Self::InlineRules { rule_set } => VlanPreset::RuleSet(rule_set.clone()),
        }
    }

    /// Concise display text for toolbar and modal switcher ComboBoxes.
    pub fn display_summary(&self, profiles: &[SavedFirewallProfile]) -> String {
        let count_suffix = |n: usize| {
            if n == 1 {
                "1 rule".to_string()
            } else {
                format!("{n} rules")
            }
        };
        match self {
            Self::GeneralLan => "General LAN (Allow All)".to_string(),
            Self::BuiltinTemplate { template_id } => {
                if let Some(tpl) = BuiltinFirewallTemplate::from_id(template_id) {
                    let n = tpl.to_rule_set().rules.len();
                    format!("{} ({})", tpl.display_name(), count_suffix(n))
                } else {
                    "General LAN (Allow All)".to_string()
                }
            }
            Self::SavedProfile { profile_id } => {
                if let Some(prof) = profiles.iter().find(|p| p.id == *profile_id) {
                    format!(
                        "Profile: {} ({})",
                        prof.name,
                        count_suffix(prof.rule_set.rules.len())
                    )
                } else {
                    "Missing Profile (Allow All)".to_string()
                }
            }
            Self::InlineRules { rule_set } => {
                format!("Custom Rules ({})", count_suffix(rule_set.rules.len()))
            }
        }
    }

    /// Legacy fallback index for compatibility with older `SavedRoomProfile` fields.
    pub fn legacy_preset_idx(&self) -> usize {
        match self {
            Self::GeneralLan => 0,
            Self::BuiltinTemplate { template_id } if template_id == "minecraft" => 1,
            Self::BuiltinTemplate { template_id } if template_id == "ollama" => 2,
            _ => 4,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRoomProfile {
    pub id: String,
    pub label: String,
    pub room_code: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub allowed_pubkeys: Vec<AllowedPeerEntry>,
    #[serde(default)]
    pub approved_pubkeys: Vec<AllowedPeerEntry>,
    #[serde(default)]
    pub co_hosts: Vec<AllowedPeerEntry>,
    #[serde(default)]
    pub owner_pubkey: Option<String>,
    #[serde(default)]
    pub require_manual_approval: bool,
    #[serde(default)]
    pub vlan_preset_idx: usize,
    #[serde(default)]
    pub vlan_custom_ip: String,
    #[serde(default = "default_port_start")]
    pub vlan_custom_port_start: String,
    #[serde(default = "default_port_end")]
    pub vlan_custom_port_end: String,
    #[serde(default)]
    pub firewall_selection: Option<RoomFirewallSelection>,
    #[serde(default)]
    pub lan_bridge: LanBridgeConfig,
    #[serde(default)]
    pub accepted_bridge_routes: Vec<AcceptedBridgeRoute>,
    #[serde(default)]
    pub signal_server: Option<String>,
    #[serde(default)]
    pub relay_server: Option<String>,
    #[serde(default)]
    pub auto_connect_on_startup: bool,
}

#[allow(dead_code)]
impl SavedRoomProfile {
    pub fn has_passphrase(&self) -> bool {
        self.passphrase
            .as_ref()
            .is_some_and(|p| !p.trim().is_empty())
    }

    pub fn has_allowlist(&self) -> bool {
        !self.allowed_pubkeys.is_empty()
    }

    pub fn has_strong_auth(&self) -> bool {
        self.has_passphrase() || self.has_allowlist()
    }

    pub fn effective_firewall_selection(&self) -> RoomFirewallSelection {
        self.firewall_selection.clone().unwrap_or_else(|| {
            RoomFirewallSelection::from_legacy(
                self.vlan_preset_idx,
                &self.vlan_custom_ip,
                &self.vlan_custom_port_start,
                &self.vlan_custom_port_end,
            )
        })
    }

    pub fn effective_manual_approval(&self) -> bool {
        !self.has_strong_auth() || self.require_manual_approval
    }

    pub fn effective_signal<'a>(&'a self, global: &'a str) -> &'a str {
        self.signal_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(global)
    }

    pub fn effective_relay<'a>(&'a self, global: &'a str) -> &'a str {
        self.relay_server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(global)
    }

    pub fn to_security_config(&self) -> Result<RoomSecurityConfig, String> {
        build_security_config_from_parts(
            self.passphrase.as_deref(),
            &self.allowed_pubkeys,
            &self.approved_pubkeys,
            &self.co_hosts,
            self.owner_pubkey.as_deref(),
            self.require_manual_approval,
        )
    }

    /// Exports this Permanent Room into an `osf_vlan::VlanConfigFile` ready for
    /// `osf-vlan --daemon --config <path>` (or `--service --config <path>` on Windows).
    ///
    /// When `include_passphrase` is `false`, the passphrase is omitted so exported `.ini` files
    /// are portable across machines (on Windows, saved passphrases are DPAPI-bound to the user).
    pub fn to_headless_vlan_config(
        &self,
        global_signal: &str,
        global_relay: &str,
        stun_server: &str,
        player_name: &str,
        transport_mode: VlanTransportMode,
        fw_profiles: &[SavedFirewallProfile],
        include_passphrase: bool,
    ) -> osf_vlan::VlanConfigFile {
        let sig = self.effective_signal(global_signal).trim();
        let rel = self.effective_relay(global_relay).trim();
        let stun = stun_server.trim();
        let fw_sel = self.effective_firewall_selection();
        let (preset, firewall_ruleset) = match fw_sel {
            RoomFirewallSelection::GeneralLan => ("general".to_string(), None),
            RoomFirewallSelection::BuiltinTemplate { template_id } => (template_id, None),
            RoomFirewallSelection::SavedProfile { profile_id } => {
                let rs = fw_profiles
                    .iter()
                    .find(|p| p.id == profile_id)
                    .map(|p| p.rule_set.clone());
                if rs.is_some() {
                    ("custom".to_string(), rs)
                } else {
                    ("general".to_string(), None)
                }
            }
            RoomFirewallSelection::InlineRules { rule_set } => {
                ("custom".to_string(), Some(rule_set))
            }
        };
        let passphrase = if include_passphrase {
            self.passphrase
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        } else {
            None
        };
        let manual_approval = if self.has_strong_auth() {
            Some(self.require_manual_approval)
        } else {
            None
        };
        osf_vlan::VlanConfigFile {
            room: self.room_code.trim().to_ascii_uppercase(),
            signal: (!sig.is_empty()).then(|| sig.to_string()),
            relay: if rel.is_empty() {
                "auto".to_string()
            } else {
                rel.to_string()
            },
            stun: (!stun.is_empty()).then(|| stun.to_string()),
            name: if player_name.trim().is_empty() {
                "Node".to_string()
            } else {
                player_name.trim().to_string()
            },
            peer_id: None,
            preset,
            target_ip: None,
            port_range: None,
            adapter_name: adapter_name_for_room(&self.room_code),
            mtu: 1340,
            transport_mode,
            subnet: Some("auto".to_string()),
            passphrase,
            allowed_pubkeys: self
                .allowed_pubkeys
                .iter()
                .map(|e| e.pubkey_hex.clone())
                .collect(),
            approved_pubkeys: self
                .approved_pubkeys
                .iter()
                .map(|e| e.pubkey_hex.clone())
                .collect(),
            co_hosts: self.co_hosts.iter().map(|e| e.pubkey_hex.clone()).collect(),
            owner_pubkey: self.owner_pubkey.clone(),
            manual_approval,
            encryption: EncryptionMode::Required,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            identity_file: None,
            firewall_ruleset,
            bridge_enabled: self.lan_bridge.enabled,
            bridge_rules: self
                .lan_bridge
                .rules
                .iter()
                .map(|r| r.format_rule_spec())
                .collect(),
            accepted_bridge_routes: self.accepted_bridge_routes.clone(),
        }
    }
}

/// Computes exponential backoff delay for automatic GUI VLAN reconnects:
/// `3s -> 6s -> 12s -> 24s -> 30s` (capped).
pub fn compute_gui_reconnect_backoff(attempts: u32) -> std::time::Duration {
    let shift = attempts.min(4);
    let secs = 3u64.saturating_mul(1u64 << shift).min(30);
    std::time::Duration::from_secs(secs)
}

pub fn build_security_config_from_parts(
    passphrase: Option<&str>,
    allowed_pubkeys: &[AllowedPeerEntry],
    approved_pubkeys: &[AllowedPeerEntry],
    co_hosts: &[AllowedPeerEntry],
    owner_pubkey: Option<&str>,
    require_manual_approval: bool,
) -> Result<RoomSecurityConfig, String> {
    let mut parsed = Vec::with_capacity(allowed_pubkeys.len());
    for entry in allowed_pubkeys {
        let pk = parse_pubkey_hex(&entry.pubkey_hex).map_err(|e| {
            let tag = if entry.label.trim().is_empty() {
                entry.pubkey_hex.as_str()
            } else {
                entry.label.as_str()
            };
            format!("invalid allowlist key '{tag}': {e}")
        })?;
        parsed.push(pk);
    }
    let mut parsed_approved = Vec::with_capacity(approved_pubkeys.len());
    for entry in approved_pubkeys {
        let pk = parse_pubkey_hex(&entry.pubkey_hex).map_err(|e| {
            let tag = if entry.label.trim().is_empty() {
                entry.pubkey_hex.as_str()
            } else {
                entry.label.as_str()
            };
            format!("invalid approved key '{tag}': {e}")
        })?;
        if !parsed_approved.contains(&pk) {
            parsed_approved.push(pk);
        }
    }
    let mut parsed_co_hosts = Vec::with_capacity(co_hosts.len());
    for entry in co_hosts {
        let pk = parse_pubkey_hex(&entry.pubkey_hex).map_err(|e| {
            let tag = if entry.label.trim().is_empty() {
                entry.pubkey_hex.as_str()
            } else {
                entry.label.as_str()
            };
            format!("invalid co-host key '{tag}': {e}")
        })?;
        if !parsed_co_hosts.contains(&pk) {
            parsed_co_hosts.push(pk);
        }
    }
    let expected_owner_pubkey = match owner_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            parse_pubkey_hex(raw)
                .map_err(|e| format!("invalid owner public key: {e}"))?,
        ),
        None => None,
    };
    let clean_pass = passphrase
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let has_strong = clean_pass.is_some() || !parsed.is_empty();
    let cfg = RoomSecurityConfig {
        passphrase: clean_pass,
        allowed_pubkeys: parsed,
        approved_pubkeys: parsed_approved,
        co_host_pubkeys: parsed_co_hosts,
        expected_owner_pubkey,
        require_manual_approval: if has_strong {
            require_manual_approval
        } else {
            true
        },
        explicit_auto_approve_requested: false,
        encryption: EncryptionMode::Required,
        identity_path: None,
        identity_override: None,
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

pub fn vlan_transport_mode_for(mode: NetworkingMode) -> VlanTransportMode {
    match mode {
        NetworkingMode::P2pOnly => VlanTransportMode::P2pOnly,
        NetworkingMode::RelayOnly => VlanTransportMode::RelayOnly,
        NetworkingMode::Auto
        | NetworkingMode::SteamSdr
        | NetworkingMode::Lan
        | NetworkingMode::Offline => VlanTransportMode::Auto,
    }
}

fn resolve_host_with_default_port(
    raw: &str,
    default_port: u16,
    label: &str,
) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("missing {label} address"));
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    let candidate = if !trimmed.starts_with('[') && !trimmed.contains(':') {
        format!("{trimmed}:{default_port}")
    } else {
        trimmed.to_string()
    };
    let mut addrs = candidate
        .to_socket_addrs()
        .map_err(|e| format!("invalid {label} address '{trimmed}': {e}"))?;
    addrs
        .next()
        .ok_or_else(|| format!("unresolved {label} address '{trimmed}'"))
}

pub fn derive_room_key_opt(room_code: &str, passphrase: Option<&str>) -> Option<[u8; 32]> {
    let pass = passphrase?.trim();
    if pass.is_empty() {
        return None;
    }
    osf_core::mqtt_crypto::derive_room_key_from_passphrase(room_code, pass).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolvedVlanEndpoints {
    Relay {
        signal_addr: SocketAddr,
        relay_addr: SocketAddr,
    },
    RelayTls {
        signal_url: String,
        relay_addr: SocketAddr,
    },
    MqttP2p {
        mqtt_server: String,
        relay_addr: Option<SocketAddr>,
    },
}

pub fn resolve_vlan_endpoints(
    signal_raw: &str,
    relay_raw: &str,
    transport_mode: VlanTransportMode,
) -> Result<ResolvedVlanEndpoints, String> {
    let sig_trimmed = signal_raw.trim();
    let rel_trimmed = relay_raw.trim();
    if sig_trimmed.is_empty() || is_mqtt_signaling(sig_trimmed) {
        let mqtt_server = if sig_trimmed.is_empty() {
            "public".to_string()
        } else {
            sig_trimmed.to_string()
        };
        osf_core::rendezvous::resolve_mqtt_brokers_with_policy(&mqtt_server, false)?;
        let relay_addr = if rel_trimmed.is_empty() || rel_trimmed.eq_ignore_ascii_case("auto") {
            None
        } else {
            Some(resolve_host_with_default_port(rel_trimmed, 39661, "relay")?)
        };
        if transport_mode == VlanTransportMode::RelayOnly && relay_addr.is_none() {
            return Err(
                "Relay Only mode requires a self-hosted osf-relay server (set SIGNAL_SERVER or RELAY_SERVER, e.g. <host>:39661)."
                    .to_string(),
            );
        }
        return Ok(ResolvedVlanEndpoints::MqttP2p {
            mqtt_server,
            relay_addr,
        });
    }

    let ep = osf_core::mqtt_crypto::parse_relay_signaling_endpoint(sig_trimmed, 39660, false)?;
    if ep.use_tls {
        let relay_addr = if rel_trimmed.is_empty() || rel_trimmed.eq_ignore_ascii_case("auto") {
            let host_port = if ep.host.contains(':') {
                format!("[{}]:39661", ep.host)
            } else {
                format!("{}:39661", ep.host)
            };
            resolve_host_with_default_port(&host_port, 39661, "relay")?
        } else {
            resolve_host_with_default_port(rel_trimmed, 39661, "relay")?
        };
        let signal_url = if sig_trimmed.contains("://") {
            sig_trimmed.to_string()
        } else if ep.host.contains(':') {
            format!("tls://[{}]:{}", ep.host, ep.port)
        } else {
            format!("tls://{}:{}", ep.host, ep.port)
        };
        return Ok(ResolvedVlanEndpoints::RelayTls {
            signal_url,
            relay_addr,
        });
    }

    let host_port = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    let signal_addr = resolve_host_with_default_port(&host_port, 39660, "signaling")?;
    osf_core::mqtt_crypto::verify_resolved_addr_security(&ep, signal_addr)?;
    let relay_addr = if rel_trimmed.is_empty() || rel_trimmed.eq_ignore_ascii_case("auto") {
        SocketAddr::new(signal_addr.ip(), 39661)
    } else {
        resolve_host_with_default_port(rel_trimmed, 39661, "relay")?
    };
    Ok(ResolvedVlanEndpoints::Relay {
        signal_addr,
        relay_addr,
    })
}

pub fn adapter_name_for_room(code: &str) -> String {
    let clean: String = code
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if clean.is_empty() {
        "OSF-VLAN".to_string()
    } else {
        format!("OSF-{clean}")
    }
}

/// Picks a non-overlapping `/24` virtual subnet and TUN adapter name for a VLAN session
/// so multiple simultaneous rooms never collide on `10.66.0.0/24` or Windows/Linux adapter names.
pub fn allocate_non_overlapping_vlan_target(
    code: &str,
    is_ephemeral: bool,
    used_subnets: &[Ipv4Addr],
    used_adapters: &[String],
) -> (Ipv4Addr, String) {
    let normalized = code.trim().to_ascii_uppercase();
    if is_ephemeral
        && !used_subnets.contains(&DEFAULT_SUBNET_BASE)
        && !used_adapters.iter().any(|a| a == "OSF-VLAN")
    {
        return (DEFAULT_SUBNET_BASE, "OSF-VLAN".to_string());
    }

    let mut subnet = deterministic_subnet_for_room(&normalized);
    if used_subnets.contains(&subnet) {
        let mut oct = subnet.octets();
        for offset in 1u16..=255 {
            let cand = Ipv4Addr::new(oct[0], oct[1], oct[2].wrapping_add(offset as u8), 0);
            if !used_subnets.contains(&cand) {
                subnet = cand;
                break;
            }
        }
        if used_subnets.contains(&subnet) {
            oct[1] = if oct[1] >= 126 { 67 } else { oct[1] + 1 };
            subnet = Ipv4Addr::new(oct[0], oct[1], oct[2], 0);
        }
    }

    let base_adapter = adapter_name_for_room(&normalized);
    let mut adapter = base_adapter.clone();
    if used_adapters.iter().any(|a| a == &adapter) {
        for idx in 2..=64 {
            let candidate = format!("{base_adapter}-{idx}");
            if !used_adapters.iter().any(|a| a == &candidate) {
                adapter = candidate;
                break;
            }
        }
    }

    (subnet, adapter)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayPeerKind {
    VlanRemote {
        peer_id: String,
        pubkey_hex: String,
        virtual_ip: Ipv4Addr,
        direct: bool,
        fingerprint: String,
        game_app_id: u32,
        status: String,
        joinable: bool,
    },
    MqttRemote {
        peer_id: String,
        direct: bool,
        game_app_id: u32,
        status: String,
        joinable: bool,
    },
    LocalSelf {
        virtual_ip: Option<Ipv4Addr>,
        role_label: &'static str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayPeer {
    pub name: String,
    pub kind: DisplayPeerKind,
}

/// Strips control characters, Unicode BiDi override/isolate marks, and zero-width characters
/// from untrusted peer-supplied text before displaying it in the UI or notifications.
pub fn sanitize_display_text(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{200B}'..='\u{200F}'
                        | '\u{202A}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{061C}'
                        | '\u{FEFF}'
                )
        })
        .collect::<String>()
        .trim()
        .to_string()
}

pub fn build_display_peers(
    local_name: &str,
    local_gui_pid: &str,
    vlan_running: bool,
    vlan_snap: &VlanStatsSnapshot,
    mqtt_members: &[MqttMember],
) -> Vec<DisplayPeer> {
    let local_present_in_mqtt = mqtt_members.iter().any(|m| m.peer_id == local_gui_pid);
    let mut merged: BTreeMap<String, &MqttMember> = BTreeMap::new();
    for m in mqtt_members {
        let key = m.peer_id.clone();
        merged
            .entry(key)
            .and_modify(|cur| {
                let replace = (m.app_id != 0 && cur.app_id == 0)
                    || (m.app_id == cur.app_id && m.direct && !cur.direct)
                    || (m.app_id == cur.app_id
                        && m.direct == cur.direct
                        && !m.status.is_empty()
                        && cur.status.is_empty());
                if replace {
                    *cur = m;
                }
            })
            .or_insert(m);
    }

    let mut mqtt_entries: Vec<(&MqttMember, bool)> =
        merged.into_values().map(|m| (m, false)).collect();
    let mut out = Vec::new();

    if vlan_running {
        for vp in &vlan_snap.approved_peers {
            let vp_name = {
                let cleaned = sanitize_display_text(&vp.name);
                if cleaned.is_empty() {
                    sanitize_display_text(&vp.peer_id)
                } else {
                    cleaned
                }
            };

            let matched_idx = mqtt_entries
                .iter()
                .position(|(m, consumed)| !consumed && m.peer_id == vp.peer_id);

            let (game_app_id, status, joinable) = if let Some(idx) = matched_idx {
                mqtt_entries[idx].1 = true;
                let m = mqtt_entries[idx].0;
                if m.app_id != 0 {
                    (m.app_id, sanitize_display_text(&m.status), !m.connect.is_empty())
                } else {
                    (0, String::new(), false)
                }
            } else {
                (0, String::new(), false)
            };

            out.push(DisplayPeer {
                name: vp_name,
                kind: DisplayPeerKind::VlanRemote {
                    peer_id: vp.peer_id.clone(),
                    pubkey_hex: vp.pubkey_hex.clone(),
                    virtual_ip: vp.virtual_ip,
                    direct: vp.direct,
                    fingerprint: vp.fingerprint.clone(),
                    game_app_id,
                    status,
                    joinable,
                },
            });
        }
    }

    let local_has_self = (vlan_running && vlan_snap.local_ip.is_some()) || local_present_in_mqtt;

    for (m, consumed) in mqtt_entries {
        if consumed || m.peer_id == local_gui_pid {
            continue;
        }
        let display_name = {
            let cleaned = sanitize_display_text(&m.name);
            if cleaned.is_empty() {
                sanitize_display_text(&m.peer_id)
            } else {
                cleaned
            }
        };
        out.push(DisplayPeer {
            name: display_name,
            kind: DisplayPeerKind::MqttRemote {
                peer_id: m.peer_id.clone(),
                direct: m.direct,
                game_app_id: m.app_id,
                status: sanitize_display_text(&m.status),
                joinable: !m.connect.is_empty(),
            },
        });
    }

    if local_has_self {
        let role_label = if !vlan_running {
            "LAUNCHER"
        } else if vlan_snap.is_host {
            "HOST"
        } else if vlan_snap.is_co_host {
            "CO-HOST"
        } else {
            "PEER"
        };
        let self_name = {
            let cleaned = sanitize_display_text(local_name);
            if cleaned.is_empty() {
                "You".to_string()
            } else {
                cleaned
            }
        };
        out.push(DisplayPeer {
            name: self_name,
            kind: DisplayPeerKind::LocalSelf {
                virtual_ip: vlan_snap.local_ip.filter(|_| vlan_running),
                role_label,
            },
        });
    }

    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    WaitingAccept,
    InProgress,
    Verified {
        sha256_hex: String,
        saved_path: Option<PathBuf>,
        diff_summary: Option<DiffSummary>,
    },
    Declined(String),
    Cancelled,
    Failed(String),
}

impl TransferStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::WaitingAccept | Self::InProgress)
    }
}

pub struct ActiveTransfer {
    pub id: String,
    pub direction: TransferDirection,
    pub peer_name: String,
    pub peer_ip: Ipv4Addr,
    pub item_name: String,
    pub source_path: Option<PathBuf>,
    pub is_folder: bool,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub total_files: u64,
    pub current_item: String,
    pub bytes_per_sec: f64,
    pub status: TransferStatus,
    pub cancel: Arc<AtomicBool>,
}

pub fn estimate_transfer_eta_secs(
    bytes_transferred: u64,
    total_bytes: u64,
    bytes_per_sec: f64,
) -> Option<u64> {
    if total_bytes == 0 {
        return None;
    }
    if bytes_transferred >= total_bytes {
        return Some(0);
    }
    if !bytes_per_sec.is_finite() || bytes_per_sec < 1.0 {
        return None;
    }
    let remaining = (total_bytes - bytes_transferred) as f64;
    Some((remaining / bytes_per_sec).ceil().min(99.0 * 3600.0) as u64)
}

pub fn format_eta(eta_secs: Option<u64>) -> String {
    match eta_secs {
        None => "--:--".to_string(),
        Some(s) if s < 60 => format!("{s}s"),
        Some(s) if s < 3600 => format!("{:02}:{:02}", s / 60, s % 60),
        Some(s) => format!("{}h {:02}m", s / 3600, (s % 3600) / 60),
    }
}

pub fn resolve_download_destination(
    download_dir: &std::path::Path,
    item_name: &str,
    is_folder: bool,
) -> Result<PathBuf, String> {
    if download_dir.as_os_str().is_empty() {
        return Err("default download folder is empty".to_string());
    }
    if is_folder {
        return Ok(download_dir.to_path_buf());
    }

    let raw_leaf = std::path::Path::new(item_name.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("transfer");
    let safe_name: String = raw_leaf
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let safe_name = safe_name.trim_matches(|c: char| c.is_whitespace() || c == '.');
    let safe_name = if safe_name.is_empty() || safe_name == "." || safe_name == ".." {
        "transfer".to_string()
    } else {
        let stem = safe_name
            .split('.')
            .next()
            .unwrap_or(safe_name)
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        let is_reserved = matches!(
            stem.as_str(),
            "CON"
                | "PRN"
                | "AUX"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        );
        if is_reserved {
            format!("_{safe_name}")
        } else {
            safe_name.to_string()
        }
    };

    let candidate = download_dir.join(&safe_name);
    if !candidate.exists() {
        return Ok(candidate);
    }

    let path_ref = std::path::Path::new(&safe_name);
    let stem = path_ref
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("transfer");
    let ext = path_ref
        .extension()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty());

    for n in 1u32..=9999 {
        let numbered = match ext {
            Some(e) => format!("{stem} ({n}).{e}"),
            None => format!("{stem} ({n})"),
        };
        let next = download_dir.join(numbered);
        if !next.exists() {
            return Ok(next);
        }
    }
    Err(format!("too many existing files named '{safe_name}'"))
}

pub struct PendingIncomingTransfer {
    pub offer: TransferOffer,
    pub peer_ip: Ipv4Addr,
    pub peer_name: String,
    pub peer_fingerprint: String,
    pub peer_pubkey_hex: String,
    pub decision_tx: Option<tokio::sync::oneshot::Sender<TransferDecision>>,
    pub cancel: Arc<AtomicBool>,
    pub picking_save_path: crate::app::InFlightFlag,
}

pub struct RoomSession {
    pub id: String,
    pub label: String,
    pub room_code: String,
    pub last_committed_room_code: String,
    pub is_ephemeral: bool,
    pub saved_room_id: Option<String>,
    pub passphrase: Option<String>,
    pub allowed_pubkeys: Vec<AllowedPeerEntry>,
    pub approved_pubkeys: Vec<AllowedPeerEntry>,
    pub co_hosts: Vec<AllowedPeerEntry>,
    pub owner_pubkey: Option<String>,
    pub require_manual_approval: bool,
    pub signal_server_override: Option<String>,
    pub relay_server_override: Option<String>,

    pub conn: ConnStatus,
    pub listener_gen: u64,
    pub chat_stop: Option<Arc<AtomicBool>>,
    pub chat_room: String,
    pub members: Vec<MqttMember>,
    pub peer_last_seen: HashMap<String, Instant>,
    pub chat_input: String,
    pub chat_log: Vec<String>,
    pub unread_chat: usize,
    pub query_in_flight: crate::app::InFlightFlag,
    pub chat_send_in_flight: crate::app::InFlightFlag,

    pub vlan_preset_idx: usize,
    pub vlan_custom_ip: String,
    pub vlan_custom_port_start: String,
    pub vlan_custom_port_end: String,
    pub firewall_selection: RoomFirewallSelection,
    pub lan_bridge: LanBridgeConfig,
    pub accepted_bridge_routes: Vec<AcceptedBridgeRoute>,
    pub vlan_stop: Option<Arc<AtomicBool>>,
    pub vlan_ctrl_tx: Option<UnboundedSender<VlanControlCommand>>,
    pub vlan_stats: Arc<VlanStats>,
    pub vlan_filter: Arc<RwLock<VlanFilterConfig>>,
    pub vlan_subnet_base: Ipv4Addr,
    pub vlan_adapter_name: String,
    pub userspace_net: Option<Arc<UserspaceNetHandle>>,
    pub auto_connect_on_startup: bool,
    pub vlan_user_stopped: bool,
    pub vlan_reconnect_attempts: u32,
    pub vlan_next_reconnect_at: Option<Instant>,
    pub vlan_started_at: Option<Instant>,
    /// Monotonic generation counter for the VLAN / userspace transport session (ER-1).
    pub vlan_gen: u64,
    /// True while a stopped VLAN worker thread is still tearing down (ER-1).
    pub vlan_stopping: bool,
    /// When `Some(userspace_only)`, restart the transport session cleanly once `VlanStopped` arrives.
    pub vlan_restart_pending: Option<bool>,

    pub transfer_listener_ip: Option<Ipv4Addr>,
    pub transfer_listener_stop: Option<Arc<AtomicBool>>,
    pub pending_incoming_transfers: Vec<PendingIncomingTransfer>,
    pub transfers: Vec<ActiveTransfer>,
    pub send_target_picker_is_folder: Option<bool>,
    pub pending_dropped_paths: Vec<PathBuf>,
}

impl RoomSession {
    pub fn new_quick(seq: u64, code: String) -> Self {
        let normalized = code.trim().to_ascii_uppercase();
        let s = Self {
            id: format!("quick-{seq}"),
            label: format!("Quick #{seq}"),
            room_code: normalized.clone(),
            last_committed_room_code: normalized,
            is_ephemeral: true,
            saved_room_id: None,
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: true,
            signal_server_override: None,
            relay_server_override: None,
            conn: ConnStatus::Disconnected,
            listener_gen: 0,
            chat_stop: None,
            chat_room: String::new(),
            members: Vec::new(),
            peer_last_seen: HashMap::new(),
            chat_input: String::new(),
            chat_log: Vec::new(),
            unread_chat: 0,
            query_in_flight: crate::app::InFlightFlag::new(),
            chat_send_in_flight: crate::app::InFlightFlag::new(),
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: default_port_start(),
            vlan_custom_port_end: default_port_end(),
            firewall_selection: RoomFirewallSelection::GeneralLan,
            lan_bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            vlan_stop: None,
            vlan_ctrl_tx: None,
            vlan_stats: Arc::new(VlanStats::default()),
            vlan_filter: Arc::new(RwLock::new(VlanFilterConfig::default())),
            vlan_subnet_base: DEFAULT_SUBNET_BASE,
            vlan_adapter_name: "OSF-VLAN".to_string(),
            userspace_net: None,
            auto_connect_on_startup: false,
            vlan_user_stopped: false,
            vlan_reconnect_attempts: 0,
            vlan_next_reconnect_at: None,
            vlan_started_at: None,
            vlan_gen: 0,
            vlan_stopping: false,
            vlan_restart_pending: None,
            transfer_listener_ip: None,
            transfer_listener_stop: None,
            pending_incoming_transfers: Vec::new(),
            transfers: Vec::new(),
            send_target_picker_is_folder: None,
            pending_dropped_paths: Vec::new(),
        };
        s.sync_vlan_filter(&[]);
        s
    }

    pub fn from_saved(saved: &SavedRoomProfile, profiles: &[SavedFirewallProfile]) -> Self {
        let code = saved.room_code.trim().to_ascii_uppercase();
        let subnet = deterministic_subnet_for_room(&code);
        let adapter = adapter_name_for_room(&code);
        let fw_sel = saved.effective_firewall_selection();
        let s = Self {
            id: format!("perm-{}", saved.id),
            label: saved.label.clone(),
            room_code: code.clone(),
            last_committed_room_code: code.clone(),
            is_ephemeral: false,
            saved_room_id: Some(saved.id.clone()),
            passphrase: saved.passphrase.clone(),
            allowed_pubkeys: saved.allowed_pubkeys.clone(),
            approved_pubkeys: saved.approved_pubkeys.clone(),
            co_hosts: saved.co_hosts.clone(),
            owner_pubkey: saved.owner_pubkey.clone(),
            require_manual_approval: saved.require_manual_approval,
            signal_server_override: saved.signal_server.clone(),
            relay_server_override: saved.relay_server.clone(),
            conn: ConnStatus::Disconnected,
            listener_gen: 0,
            chat_stop: None,
            chat_room: String::new(),
            members: Vec::new(),
            peer_last_seen: HashMap::new(),
            chat_input: String::new(),
            chat_log: Vec::new(),
            unread_chat: 0,
            query_in_flight: crate::app::InFlightFlag::new(),
            chat_send_in_flight: crate::app::InFlightFlag::new(),
            vlan_preset_idx: fw_sel.legacy_preset_idx(),
            vlan_custom_ip: saved.vlan_custom_ip.clone(),
            vlan_custom_port_start: if saved.vlan_custom_port_start.is_empty() {
                default_port_start()
            } else {
                saved.vlan_custom_port_start.clone()
            },
            vlan_custom_port_end: if saved.vlan_custom_port_end.is_empty() {
                default_port_end()
            } else {
                saved.vlan_custom_port_end.clone()
            },
            firewall_selection: fw_sel,
            lan_bridge: saved.lan_bridge.clone(),
            accepted_bridge_routes: saved.accepted_bridge_routes.clone(),
            vlan_stop: None,
            vlan_ctrl_tx: None,
            vlan_stats: Arc::new(VlanStats::default()),
            vlan_filter: Arc::new(RwLock::new(VlanFilterConfig::default())),
            vlan_subnet_base: subnet,
            vlan_adapter_name: adapter,
            userspace_net: None,
            auto_connect_on_startup: saved.auto_connect_on_startup,
            vlan_user_stopped: false,
            vlan_reconnect_attempts: 0,
            vlan_next_reconnect_at: None,
            vlan_started_at: None,
            vlan_gen: 0,
            vlan_stopping: false,
            vlan_restart_pending: None,
            transfer_listener_ip: None,
            transfer_listener_stop: None,
            pending_incoming_transfers: Vec::new(),
            transfers: Vec::new(),
            send_target_picker_is_folder: None,
            pending_dropped_paths: Vec::new(),
        };
        s.sync_vlan_filter(profiles);
        s
    }

    pub fn is_trusted_transfer_pubkey(&self, pubkey_hex: &str) -> bool {
        let trimmed = pubkey_hex.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.allowed_pubkeys
            .iter()
            .any(|e| e.pubkey_hex.eq_ignore_ascii_case(trimmed))
            || self
                .co_hosts
                .iter()
                .any(|e| e.pubkey_hex.eq_ignore_ascii_case(trimmed))
            || self
                .owner_pubkey
                .as_deref()
                .is_some_and(|o| o.trim().eq_ignore_ascii_case(trimmed))
    }

    pub fn apply_saved_profile(
        &mut self,
        saved: &SavedRoomProfile,
        profiles: &[SavedFirewallProfile],
    ) {
        let new_code = saved.room_code.trim().to_ascii_uppercase();
        let pass_changed = self.passphrase != saved.passphrase;
        let listener_changed = self.room_code != new_code
            || pass_changed
            || self.signal_server_override != saved.signal_server;
        let vlan_changed = listener_changed
            || self.relay_server_override != saved.relay_server
            || self.owner_pubkey != saved.owner_pubkey
            || self.allowed_pubkeys != saved.allowed_pubkeys
            || self.co_hosts != saved.co_hosts
            || self.require_manual_approval != saved.require_manual_approval;

        self.label = saved.label.clone();
        self.room_code = new_code;
        self.last_committed_room_code = self.room_code.clone();
        self.is_ephemeral = false;
        self.saved_room_id = Some(saved.id.clone());
        if pass_changed {
            if let Some(ref mut old_p) = self.passphrase {
                old_p.zeroize();
            }
            self.passphrase = saved.passphrase.clone();
        }
        self.allowed_pubkeys = saved.allowed_pubkeys.clone();
        self.approved_pubkeys = saved.approved_pubkeys.clone();
        self.co_hosts = saved.co_hosts.clone();
        self.owner_pubkey = saved.owner_pubkey.clone();
        self.require_manual_approval = saved.require_manual_approval;
        self.signal_server_override = saved.signal_server.clone();
        self.relay_server_override = saved.relay_server.clone();
        let fw_sel = saved.effective_firewall_selection();
        self.vlan_preset_idx = fw_sel.legacy_preset_idx();
        self.vlan_custom_ip = saved.vlan_custom_ip.clone();
        self.vlan_custom_port_start = if saved.vlan_custom_port_start.is_empty() {
            default_port_start()
        } else {
            saved.vlan_custom_port_start.clone()
        };
        self.vlan_custom_port_end = if saved.vlan_custom_port_end.is_empty() {
            default_port_end()
        } else {
            saved.vlan_custom_port_end.clone()
        };
        self.firewall_selection = fw_sel;
        self.lan_bridge = saved.lan_bridge.clone();
        self.accepted_bridge_routes = saved.accepted_bridge_routes.clone();
        self.auto_connect_on_startup = saved.auto_connect_on_startup;
        if listener_changed {
            let had_listener = self.chat_stop.is_some();
            self.stop_listener();
            self.members.clear();
            self.peer_last_seen.clear();
            if had_listener {
                self.conn = ConnStatus::Degraded;
            }
        }
        if vlan_changed && self.is_vlan_running() {
            self.vlan_restart_pending = Some(self.is_userspace_only());
            self.stop_vlan();
        }
        if !self.is_vlan_running() {
            self.vlan_subnet_base = deterministic_subnet_for_room(&self.room_code);
            self.vlan_adapter_name = adapter_name_for_room(&self.room_code);
        }
        self.sync_vlan_filter(profiles);
    }

    pub fn has_passphrase(&self) -> bool {
        self.passphrase
            .as_ref()
            .is_some_and(|p| !p.trim().is_empty())
    }

    pub fn has_allowlist(&self) -> bool {
        !self.allowed_pubkeys.is_empty()
    }

    pub fn has_strong_auth(&self) -> bool {
        self.has_passphrase() || self.has_allowlist()
    }

    pub fn effective_manual_approval(&self) -> bool {
        !self.has_strong_auth() || self.require_manual_approval
    }

    pub fn build_security_config(&self) -> Result<RoomSecurityConfig, String> {
        build_security_config_from_parts(
            self.passphrase.as_deref(),
            &self.allowed_pubkeys,
            &self.approved_pubkeys,
            &self.co_hosts,
            self.owner_pubkey.as_deref(),
            self.require_manual_approval,
        )
    }

    pub fn effective_signal<'a>(&'a self, global: &'a str) -> &'a str {
        self.signal_server_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(global)
    }

    pub fn effective_relay<'a>(&'a self, global: &'a str) -> &'a str {
        self.relay_server_override
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(global)
    }

    pub fn build_vlan_filter(&self, profiles: &[SavedFirewallProfile]) -> VlanFilterConfig {
        let preset = self.firewall_selection.to_vlan_preset(profiles);
        VlanFilterConfig {
            preset,
            subnet_base: self.vlan_subnet_base,
            ..VlanFilterConfig::default()
        }
    }

    pub fn sync_vlan_filter(&self, profiles: &[SavedFirewallProfile]) {
        let next = self.build_vlan_filter(profiles);
        *self.vlan_filter.write().unwrap() = next.clone();
        if let Some(ref ctrl) = self.vlan_ctrl_tx {
            let _ = ctrl.send(VlanControlCommand::UpdateFilter(next));
        }
    }

    pub fn sync_lan_bridge(&self) {
        if let Some(ref ctrl) = self.vlan_ctrl_tx {
            let _ = ctrl.send(VlanControlCommand::UpdateBridge(self.lan_bridge.clone()));
        }
    }

    pub fn sync_accepted_bridge_routes(&self) {
        if let Some(ref ctrl) = self.vlan_ctrl_tx {
            let _ = ctrl.send(VlanControlCommand::UpdateAcceptedBridgeRoutes(
                self.accepted_bridge_routes.clone(),
            ));
        }
    }

    pub fn is_vlan_running(&self) -> bool {
        self.vlan_stop.is_some() || self.vlan_stats.running.load(Ordering::Relaxed)
    }

    pub fn is_userspace_only(&self) -> bool {
        self.userspace_net.is_some() || self.vlan_stats.userspace_only.load(Ordering::Relaxed)
    }

    pub fn vlan_conn_status(&self) -> (ConnStatus, &'static str) {
        let snap = self.vlan_stats.snapshot();
        let is_running = self.vlan_stop.is_some() || snap.running;
        let no_tun = snap.userspace_only || self.userspace_net.is_some();
        if snap.ownership_mismatch.is_some() {
            (ConnStatus::Disconnected, "OWNER MISMATCH")
        } else if snap.last_error.is_some() && !is_running {
            (ConnStatus::Disconnected, "ERROR")
        } else if !is_running {
            (ConnStatus::Disconnected, "STOPPED")
        } else if snap.local_ip.is_none() {
            (ConnStatus::Degraded, "STARTING")
        } else if !snap.signaling_connected {
            (
                ConnStatus::Degraded,
                if no_tun { "UP (NO SIGNAL · NO TUN)" } else { "UP (NO SIGNAL)" },
            )
        } else if snap.expected_owner_hex.is_some() && !snap.ownership_verified {
            (ConnStatus::Degraded, "VERIFYING OWNER")
        } else if snap.direct_peers > 0 {
            (
                ConnStatus::Connected,
                if no_tun { "UP (P2P · NO TUN)" } else { "UP (P2P)" },
            )
        } else if snap.total_peers > 0 && !snap.has_relay {
            (
                ConnStatus::Degraded,
                if no_tun { "UP (PUNCHING · NO TUN)" } else { "UP (PUNCHING)" },
            )
        } else if snap.total_peers > 0 && snap.transport_mode == VlanTransportMode::RelayOnly {
            (
                ConnStatus::Connected,
                if no_tun { "UP (RELAY · NO TUN)" } else { "UP (RELAY)" },
            )
        } else if snap.total_peers > 0 {
            (
                ConnStatus::Degraded,
                if no_tun { "UP (RELAY · NO TUN)" } else { "UP (RELAY)" },
            )
        } else {
            (
                ConnStatus::Connected,
                if no_tun { "UP (READY · NO TUN)" } else { "UP (READY)" },
            )
        }
    }

    pub fn pending_approval_count(&self) -> usize {
        self.vlan_stats.pending_peers.lock().unwrap().len()
    }

    pub fn pending_transfer_count(&self) -> usize {
        self.pending_incoming_transfers.len()
    }

    pub fn stop_transfer_listener(&mut self) {
        if let Some(stop) = self.transfer_listener_stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        self.transfer_listener_ip = None;
        self.send_target_picker_is_folder = None;
        for mut pending in self.pending_incoming_transfers.drain(..) {
            pending.cancel.store(true, Ordering::Relaxed);
            if let Some(tx) = pending.decision_tx.take() {
                let _ = tx.send(TransferDecision::Decline {
                    reason: Some("VLAN stopped".to_string()),
                });
            }
        }
        for t in &mut self.transfers {
            if t.status.is_active() {
                t.cancel.store(true, Ordering::Relaxed);
                t.status = TransferStatus::Cancelled;
            }
        }
    }

    pub fn stop_listener(&mut self) {
        if let Some(old) = self.chat_stop.take() {
            old.store(true, Ordering::Relaxed);
        }
        self.listener_gen = self.listener_gen.wrapping_add(1);
        self.chat_room.clear();
        self.conn = ConnStatus::Disconnected;
    }

    pub fn stop_vlan(&mut self) {
        self.stop_transfer_listener();
        self.userspace_net = None;
        if let Some(stop) = self.vlan_stop.take() {
            stop.store(true, Ordering::Relaxed);
            self.vlan_stopping = true;
        }
        self.vlan_ctrl_tx = None;
        self.vlan_stats.userspace_only.store(false, Ordering::Relaxed);
    }

    pub fn stop_all(&mut self) {
        self.vlan_restart_pending = None;
        self.stop_listener();
        self.stop_vlan();
        if self.is_ephemeral {
            if let Some(ref mut p) = self.passphrase {
                p.zeroize();
            }
            self.passphrase = None;
        }
    }
}

/// Reconciles `approved_pubkeys` when editing a Permanent Room (ER-3):
/// - Changing `room_code` clears all prior approvals.
/// - Removing a passphrase with an empty allowlist clears all prior approvals.
/// - Tightening a non-empty `allowed_pubkeys` prunes approvals not in `allowed_pubkeys` or `co_hosts`.
/// - Rotating a passphrase (`Some(a) -> Some(b)`) preserves approvals (SPAKE2 gates reconnection).
pub fn reconcile_approved_pubkeys_on_edit(
    existing: Option<&SavedRoomProfile>,
    new_code: &str,
    new_passphrase: Option<&str>,
    new_allowed: &[AllowedPeerEntry],
    new_co_hosts: &[AllowedPeerEntry],
) -> Vec<AllowedPeerEntry> {
    let Some(existing) = existing else {
        return Vec::new();
    };
    let code_changed = !existing
        .room_code
        .trim()
        .eq_ignore_ascii_case(new_code.trim());
    if code_changed {
        return Vec::new();
    }
    let had_pass = existing.has_passphrase();
    let has_new_pass = new_passphrase.is_some_and(|p| !p.trim().is_empty());
    if had_pass && !has_new_pass && new_allowed.is_empty() {
        return Vec::new();
    }
    if !new_allowed.is_empty() {
        let canonical = |raw: &str| -> String {
            parse_pubkey_hex(raw)
                .map(hex::encode)
                .unwrap_or_else(|_| raw.trim().to_ascii_lowercase())
        };
        let permitted: std::collections::HashSet<String> = new_allowed
            .iter()
            .chain(new_co_hosts.iter())
            .map(|e| canonical(&e.pubkey_hex))
            .collect();
        return existing
            .approved_pubkeys
            .iter()
            .filter(|e| permitted.contains(&canonical(&e.pubkey_hex)))
            .cloned()
            .collect();
    }
    existing.approved_pubkeys.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use osf_vlan::NodeIdentity;

    #[test]
    fn quick_room_enforces_mandatory_approval_and_perm_allows_optional() {
        let quick = RoomSession::new_quick(1, "A3F91C".to_string());
        assert!(quick.is_ephemeral);
        assert!(quick.effective_manual_approval());
        let sec = quick.build_security_config().expect("valid quick security");
        assert!(sec.effective_manual_approval());

        let id = NodeIdentity::generate();
        let saved = SavedRoomProfile {
            id: "home".to_string(),
            label: "Home VPN".to_string(),
            room_code: "PRIVATEHOMESERVER2026".to_string(),
            passphrase: Some("hunter2-long-vault".to_string()),
            allowed_pubkeys: vec![AllowedPeerEntry {
                label: "Laptop".to_string(),
                pubkey_hex: id.public_key_hex(),
            }],
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(id.public_key_hex()),
            require_manual_approval: false,
            vlan_preset_idx: 2,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: default_port_start(),
            vlan_custom_port_end: default_port_end(),
            firewall_selection: None,
            lan_bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        assert!(!saved.effective_manual_approval());
        let perm_sec = saved.to_security_config().expect("valid permanent security");
        assert!(!perm_sec.effective_manual_approval());
        assert!(perm_sec.has_passphrase());
        assert!(perm_sec.has_allowlist());
    }

    #[test]
    fn allocate_non_overlapping_vlan_targets_avoids_subnet_and_adapter_collisions() {
        let (sub1, adp1) = allocate_non_overlapping_vlan_target("A3F91C", true, &[], &[]);
        assert_eq!(sub1, DEFAULT_SUBNET_BASE);
        assert_eq!(adp1, "OSF-VLAN");

        let (sub2, adp2) = allocate_non_overlapping_vlan_target(
            "PRIVATEHOMESERVER2026",
            false,
            &[sub1],
            std::slice::from_ref(&adp1),
        );
        assert_ne!(sub2, sub1);
        assert_ne!(adp2, adp1);

        // Even another ephemeral quick room colliding on code/subnet gets a distinct target
        let (sub3, adp3) = allocate_non_overlapping_vlan_target(
            "PRIVATEHOMESERVER2026",
            false,
            &[sub1, sub2],
            &[adp1, adp2.clone()],
        );
        assert_ne!(sub3, sub1);
        assert_ne!(sub3, sub2);
        assert_ne!(adp3, adp2);
    }

    #[test]
    fn vlan_conn_status_transitions_cover_stopped_starting_ready_relay_p2p_error() {
        let session = RoomSession::new_quick(1, "A3F91C".to_string());
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Disconnected));
        assert_eq!(lbl, "STOPPED");

        *session.vlan_stats.last_error.lock().unwrap() = Some("tun open failed".to_string());
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Disconnected));
        assert_eq!(lbl, "ERROR");

        *session.vlan_stats.last_error.lock().unwrap() = None;
        session.vlan_stats.running.store(true, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Degraded));
        assert_eq!(lbl, "STARTING");

        *session.vlan_stats.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Degraded));
        assert_eq!(lbl, "UP (NO SIGNAL)");

        session.vlan_stats.signaling_connected.store(true, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Connected));
        assert_eq!(lbl, "UP (READY)");

        session.vlan_stats.total_peers.store(1, Ordering::Relaxed);
        session.vlan_stats.direct_peers.store(0, Ordering::Relaxed);
        session.vlan_stats.has_relay.store(false, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Degraded));
        assert_eq!(lbl, "UP (PUNCHING)");

        session.vlan_stats.has_relay.store(true, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Degraded));
        assert_eq!(lbl, "UP (RELAY)");

        *session.vlan_stats.transport_mode.lock().unwrap() = VlanTransportMode::RelayOnly;
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Connected));
        assert_eq!(lbl, "UP (RELAY)");

        *session.vlan_stats.transport_mode.lock().unwrap() = VlanTransportMode::Auto;
        session.vlan_stats.direct_peers.store(1, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Connected));
        assert_eq!(lbl, "UP (P2P)");
    }

    #[test]
    fn resolve_vlan_endpoints_supports_mqtt_p2p_and_osf_relay() {
        assert_eq!(
            resolve_vlan_endpoints("public", "auto", VlanTransportMode::Auto).unwrap(),
            ResolvedVlanEndpoints::MqttP2p {
                mqtt_server: "public".to_string(),
                relay_addr: None,
            }
        );
        // Non-loopback plaintext mqtt:// is rejected without ?insecure=1
        assert!(resolve_vlan_endpoints("mqtt://broker.emqx.io:1883", "auto", VlanTransportMode::P2pOnly).is_err());
        assert_eq!(
            resolve_vlan_endpoints(
                "mqtt://broker.emqx.io:1883?insecure=1",
                "auto",
                VlanTransportMode::P2pOnly
            )
            .unwrap(),
            ResolvedVlanEndpoints::MqttP2p {
                mqtt_server: "mqtt://broker.emqx.io:1883?insecure=1".to_string(),
                relay_addr: None,
            }
        );
        assert_eq!(
            resolve_vlan_endpoints("mqtts://broker.emqx.io:8883", "auto", VlanTransportMode::P2pOnly)
                .unwrap(),
            ResolvedVlanEndpoints::MqttP2p {
                mqtt_server: "mqtts://broker.emqx.io:8883".to_string(),
                relay_addr: None,
            }
        );
        assert!(resolve_vlan_endpoints("public", "auto", VlanTransportMode::RelayOnly).is_err());

        // Bare non-loopback osf-relay defaults to TLS
        assert_eq!(
            resolve_vlan_endpoints("192.168.1.39", "auto", VlanTransportMode::Auto).unwrap(),
            ResolvedVlanEndpoints::RelayTls {
                signal_url: "tls://192.168.1.39:39660".to_string(),
                relay_addr: "192.168.1.39:39661".parse().unwrap(),
            }
        );
        // Explicit plaintext tcp:// to non-loopback requires ?insecure=1
        assert!(resolve_vlan_endpoints("tcp://192.168.1.39:39660", "auto", VlanTransportMode::RelayOnly).is_err());
        assert_eq!(
            resolve_vlan_endpoints(
                "tcp://192.168.1.39:39660?insecure=1",
                "10.0.0.5:40001",
                VlanTransportMode::RelayOnly
            )
            .unwrap(),
            ResolvedVlanEndpoints::Relay {
                signal_addr: "192.168.1.39:39660".parse().unwrap(),
                relay_addr: "10.0.0.5:40001".parse().unwrap(),
            }
        );
        // Loopback bare host:port remains plaintext TCP
        assert_eq!(
            resolve_vlan_endpoints("127.0.0.1:40000", "auto", VlanTransportMode::RelayOnly)
                .unwrap(),
            ResolvedVlanEndpoints::Relay {
                signal_addr: "127.0.0.1:40000".parse().unwrap(),
                relay_addr: "127.0.0.1:39661".parse().unwrap(),
            }
        );

        assert_eq!(vlan_transport_mode_for(NetworkingMode::Auto), VlanTransportMode::Auto);
        assert_eq!(vlan_transport_mode_for(NetworkingMode::P2pOnly), VlanTransportMode::P2pOnly);
        assert_eq!(vlan_transport_mode_for(NetworkingMode::RelayOnly), VlanTransportMode::RelayOnly);
        assert_eq!(vlan_transport_mode_for(NetworkingMode::SteamSdr), VlanTransportMode::Auto);
    }

    #[test]
    fn saved_room_profile_co_hosts_roundtrip_and_apply_preserves_running_vlan_target() {
        let legacy_json = r#"{
            "id": "home-1",
            "label": "Home Lab",
            "room_code": "HOMELAB2026"
        }"#;
        let parsed: SavedRoomProfile = serde_json::from_str(legacy_json).expect("legacy profile");
        assert!(parsed.co_hosts.is_empty());

        let id_co = NodeIdentity::generate();
        let dup_co_hosts = vec![
            AllowedPeerEntry {
                label: "Ubuntu".to_string(),
                pubkey_hex: id_co.public_key_hex(),
            },
            AllowedPeerEntry {
                label: "UbuntuDup".to_string(),
                pubkey_hex: format!("osf1:{}", id_co.public_key_hex().to_ascii_uppercase()),
            },
        ];
        let sec = build_security_config_from_parts(None, &[], &[], &dup_co_hosts, None, true)
            .expect("deduplicates co-hosts");
        assert_eq!(sec.co_host_pubkeys, vec![id_co.public_key_bytes()]);

        let bad = build_security_config_from_parts(
            None,
            &[],
            &[],
            &[AllowedPeerEntry {
                label: "BrokenKey".to_string(),
                pubkey_hex: "not-hex".to_string(),
            }],
            None,
            true,
        );
        let err_msg = bad.unwrap_err();
        assert!(err_msg.contains("BrokenKey"));

        let mut session = RoomSession::new_quick(1, "A3F91C".to_string());
        let saved = SavedRoomProfile {
            id: "rpi5".to_string(),
            label: "RPi5 Hub".to_string(),
            room_code: "RPI5HOMEHUB2026X".to_string(),
            passphrase: Some("secret-vault".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: vec![AllowedPeerEntry {
                label: "Ubuntu".to_string(),
                pubkey_hex: id_co.public_key_hex(),
            }],
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 2,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: default_port_start(),
            vlan_custom_port_end: default_port_end(),
            firewall_selection: None,
            lan_bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };

        // When stopped, apply_saved_profile updates subnet and adapter name
        session.apply_saved_profile(&saved, &[]);
        assert_eq!(
            session.vlan_subnet_base,
            deterministic_subnet_for_room("RPI5HOMEHUB2026X")
        );
        assert_eq!(session.vlan_adapter_name, adapter_name_for_room("RPI5HOMEHUB2026X"));

        // When running, apply_saved_profile preserves active subnet and adapter name
        session.vlan_stats.running.store(true, Ordering::Relaxed);
        session.vlan_subnet_base = Ipv4Addr::new(10, 99, 1, 0);
        session.vlan_adapter_name = "OSF-ACTIVE".to_string();
        let mut saved2 = saved;
        saved2.room_code = "OTHERROOMCODE2026".to_string();
        session.apply_saved_profile(&saved2, &[]);
        assert_eq!(session.vlan_subnet_base, Ipv4Addr::new(10, 99, 1, 0));
        assert_eq!(session.vlan_adapter_name, "OSF-ACTIVE");
    }

    #[test]
    fn build_display_peers_deduplicates_vlan_and_mqtt_and_labels_local_self() {
        use osf_vlan::ApprovedPeerInfo;

        let mut snap = VlanStatsSnapshot::default();
        snap.running = true;
        snap.is_host = true;
        snap.local_ip = Some(Ipv4Addr::new(10, 66, 0, 147));
        snap.approved_peers = vec![ApprovedPeerInfo {
            peer_id: "7b018f63".to_string(),
            name: "Player".to_string(),
            virtual_ip: Ipv4Addr::new(10, 66, 0, 142),
            direct: true,
            fingerprint: "E56F-89DD".to_string(),
            pubkey_hex: "aa".repeat(32),
        }];

        let mqtt = vec![
            MqttMember {
                peer_id: "gui00123".to_string(),
                steam_id: 0,
                name: "Groog".to_string(),
                app_id: 0,
                direct: false,
                status: "Online (Launcher)".to_string(),
                connect: String::new(),
                pubkey_hex: None,
            },
            MqttMember {
                peer_id: "gui00999".to_string(),
                steam_id: 0,
                name: "Player".to_string(),
                app_id: 0,
                direct: false,
                status: "Online (Launcher)".to_string(),
                connect: String::new(),
                pubkey_hex: None,
            },
        ];

        let peers = build_display_peers("Groog", "gui00123", true, &snap, &mqtt);
        // Distinct peer_id ("gui00999") must NOT be merged or hidden by matching display name.
        assert_eq!(peers.len(), 3);
        assert_eq!(
            peers[0],
            DisplayPeer {
                name: "Player".to_string(),
                kind: DisplayPeerKind::VlanRemote {
                    peer_id: "7b018f63".to_string(),
                    pubkey_hex: "aa".repeat(32),
                    virtual_ip: Ipv4Addr::new(10, 66, 0, 142),
                    direct: true,
                    fingerprint: "E56F-89DD".to_string(),
                    game_app_id: 0,
                    status: String::new(),
                    joinable: false,
                },
            }
        );
        assert!(matches!(peers[1].kind, DisplayPeerKind::MqttRemote { ref peer_id, .. } if peer_id == "gui00999"));
        assert_eq!(
            peers[2],
            DisplayPeer {
                name: "Groog".to_string(),
                kind: DisplayPeerKind::LocalSelf {
                    virtual_ip: Some(Ipv4Addr::new(10, 66, 0, 147)),
                    role_label: "HOST",
                },
            }
        );

        // Matching peer_id DOES merge MQTT game status into the VLAN peer entry.
        let mut mqtt_match = mqtt.clone();
        mqtt_match.push(MqttMember {
            peer_id: "7b018f63".to_string(),
            steam_id: 0,
            name: "Player".to_string(),
            app_id: 480,
            direct: true,
            status: "In Game".to_string(),
            connect: "+connect".to_string(),
            pubkey_hex: None,
        });
        let peers_merged = build_display_peers("Groog", "gui00123", true, &snap, &mqtt_match);
        assert_eq!(peers_merged.len(), 3);
        assert!(matches!(
            peers_merged[0].kind,
            DisplayPeerKind::VlanRemote {
                game_app_id: 480,
                joinable: true,
                ..
            }
        ));

        // Two distinct VLAN peers sharing the same name are both preserved alongside distinct MQTT peer
        snap.approved_peers.push(ApprovedPeerInfo {
            peer_id: "99aa11bb".to_string(),
            name: "Player".to_string(),
            virtual_ip: Ipv4Addr::new(10, 66, 0, 200),
            direct: false,
            fingerprint: "1122-3344".to_string(),
            pubkey_hex: "bb".repeat(32),
        });
        let peers_two = build_display_peers("Groog", "gui00123", true, &snap, &mqtt);
        assert_eq!(peers_two.len(), 4);
        assert!(matches!(peers_two[0].kind, DisplayPeerKind::VlanRemote { .. }));
        assert!(matches!(peers_two[1].kind, DisplayPeerKind::VlanRemote { .. }));
        assert!(matches!(peers_two[2].kind, DisplayPeerKind::MqttRemote { .. }));
        assert!(matches!(peers_two[3].kind, DisplayPeerKind::LocalSelf { .. }));
    }

    #[test]
    fn saved_room_profile_owner_pubkey_roundtrip_validation_and_status() {
        let legacy_json = r#"{
            "id": "legacy-1",
            "label": "Legacy Room",
            "room_code": "LEGACYROOM2026"
        }"#;
        let legacy: SavedRoomProfile = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.owner_pubkey, None);

        let id_owner = NodeIdentity::generate();
        let mut owned = legacy;
        owned.owner_pubkey = Some(format!(
            "OSF1:{}",
            id_owner.public_key_hex().to_ascii_uppercase()
        ));
        let json = serde_json::to_string(&owned).unwrap();
        let decoded: SavedRoomProfile = serde_json::from_str(&json).unwrap();
        let sec = decoded.to_security_config().expect("valid owner key");
        assert_eq!(sec.expected_owner_pubkey, Some(id_owner.public_key_bytes()));

        let mut bad = decoded;
        bad.owner_pubkey = Some("not-a-valid-key".to_string());
        let err = bad.to_security_config().unwrap_err();
        assert!(err.contains("owner public key"));

        let mut session = RoomSession::from_saved(&owned, &[]);
        session.vlan_stats.running.store(true, Ordering::Relaxed);
        *session.vlan_stats.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        session
            .vlan_stats
            .signaling_connected
            .store(true, Ordering::Relaxed);
        *session.vlan_stats.expected_owner_hex.lock().unwrap() = Some(id_owner.public_key_hex());

        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Degraded));
        assert_eq!(lbl, "VERIFYING OWNER");

        session
            .vlan_stats
            .ownership_verified
            .store(true, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Connected));
        assert_eq!(lbl, "UP (READY)");

        *session.vlan_stats.ownership_mismatch.lock().unwrap() =
            Some("stranger holds room code".to_string());
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Disconnected));
        assert_eq!(lbl, "OWNER MISMATCH");

        // Userspace NO-TUN labels when ownership is verified / no mismatch
        *session.vlan_stats.ownership_mismatch.lock().unwrap() = None;
        session.vlan_stats.userspace_only.store(true, Ordering::Relaxed);
        session.vlan_stats.direct_peers.store(1, Ordering::Relaxed);
        let (st, lbl) = session.vlan_conn_status();
        assert!(matches!(st, ConnStatus::Connected));
        assert_eq!(lbl, "UP (P2P · NO TUN)");

        session.stop_vlan();
        assert!(!session.is_userspace_only());
    }

    #[test]
    fn sync_vlan_filter_forwards_update_filter_over_control_channel() {
        let mut session = RoomSession::new_quick(1, "A3F91C".to_string());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        session.vlan_ctrl_tx = Some(tx);
        session.firewall_selection = RoomFirewallSelection::BuiltinTemplate {
            template_id: BuiltinFirewallTemplate::Ollama.id().to_string(),
        };
        session.sync_vlan_filter(&[]);

        let cmd = rx.try_recv().expect("expected UpdateFilter command");
        match cmd {
            VlanControlCommand::UpdateFilter(f) => {
                assert_eq!(
                    f.preset,
                    VlanPreset::RuleSet(BuiltinFirewallTemplate::Ollama.to_rule_set())
                );
            }
            other => panic!("expected UpdateFilter, got {other:?}"),
        }
    }

    #[test]
    fn legacy_saved_room_migrates_to_firewall_selection_and_profiles_roundtrip() {
        assert_eq!(
            RoomFirewallSelection::from_legacy(0, "", "", ""),
            RoomFirewallSelection::GeneralLan
        );
        assert_eq!(
            RoomFirewallSelection::from_legacy(1, "", "", ""),
            RoomFirewallSelection::BuiltinTemplate {
                template_id: "minecraft".to_string()
            }
        );
        assert_eq!(
            RoomFirewallSelection::from_legacy(2, "", "", ""),
            RoomFirewallSelection::BuiltinTemplate {
                template_id: "ollama".to_string()
            }
        );
        assert_eq!(
            RoomFirewallSelection::from_legacy(3, "", "", ""),
            RoomFirewallSelection::GeneralLan
        );
        let custom = RoomFirewallSelection::from_legacy(4, "224.0.2.60", "25570", "25565");
        match custom {
            RoomFirewallSelection::InlineRules { rule_set } => {
                assert_eq!(rule_set.rules.len(), 1);
                assert_eq!(rule_set.rules[0].port_range, PortRange::new(25565, 25570));
                assert_eq!(
                    rule_set.rules[0].scope,
                    PeerScope::VirtualIp {
                        ip: Ipv4Addr::new(224, 0, 2, 60)
                    }
                );
            }
            other => panic!("expected InlineRules, got {other:?}"),
        }

        let prof = SavedFirewallProfile {
            id: "fp-1".to_string(),
            name: "Home Lab".to_string(),
            rule_set: BuiltinFirewallTemplate::SshRdp.to_rule_set(),
        };
        let json = serde_json::to_string(&prof).unwrap();
        let decoded: SavedFirewallProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, prof);

        let sel = RoomFirewallSelection::SavedProfile {
            profile_id: "fp-1".to_string(),
        };
        assert_eq!(
            sel.to_vlan_preset(&[prof]),
            VlanPreset::RuleSet(BuiltinFirewallTemplate::SshRdp.to_rule_set())
        );
        assert_eq!(sel.to_vlan_preset(&[]), VlanPreset::GeneralLan);
    }

    #[test]
    fn lan_bridge_and_accepted_routes_roundtrip_and_forward_commands() {
        let pk = osf_vlan::NodeIdentity::generate().public_key_hex();
        let legacy_json = r#"{
            "id": "legacy-br",
            "label": "Legacy",
            "room_code": "LEGACYBR2026"
        }"#;
        let parsed: SavedRoomProfile = serde_json::from_str(legacy_json).unwrap();
        assert!(!parsed.lan_bridge.enabled);
        assert!(parsed.lan_bridge.rules.is_empty());
        assert!(parsed.accepted_bridge_routes.is_empty());

        let mut session = RoomSession::from_saved(&parsed, &[]);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        session.vlan_ctrl_tx = Some(tx);
        session.lan_bridge = LanBridgeConfig {
            enabled: true,
            rules: vec![osf_vlan::LanBridgeRule {
                label: "Local Ollama".to_string(),
                enabled: true,
                target_cidr: osf_vlan::Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(11434),
                virtual_port: Some(11434),
                allowed_peer: osf_vlan::BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        session.sync_lan_bridge();
        match rx.try_recv().unwrap() {
            VlanControlCommand::UpdateBridge(cfg) => {
                assert!(cfg.enabled);
                assert_eq!(cfg.rules.len(), 1);
            }
            other => panic!("expected UpdateBridge, got {other:?}"),
        }

        let acc = AcceptedBridgeRoute {
            bridge_pubkey_hex: pk,
            target_cidr: osf_vlan::Ipv4Cidr::parse_str("192.168.1.50").unwrap(),
        };
        session.accepted_bridge_routes.push(acc.clone());
        session.sync_accepted_bridge_routes();
        match rx.try_recv().unwrap() {
            VlanControlCommand::UpdateAcceptedBridgeRoutes(routes) => {
                assert_eq!(routes, vec![acc]);
            }
            other => panic!("expected UpdateAcceptedBridgeRoutes, got {other:?}"),
        }
    }

    #[test]
    fn transfer_eta_and_formatting_handle_edge_cases() {
        assert_eq!(estimate_transfer_eta_secs(0, 0, 1024.0), None);
        assert_eq!(estimate_transfer_eta_secs(100, 100, 0.0), Some(0));
        assert_eq!(estimate_transfer_eta_secs(50, 100, 0.0), None);
        assert_eq!(estimate_transfer_eta_secs(50, 100, f64::NAN), None);
        assert_eq!(estimate_transfer_eta_secs(0, 1000, 250.0), Some(4));
        assert_eq!(estimate_transfer_eta_secs(0, 1001, 250.0), Some(5));

        assert_eq!(format_eta(None), "--:--");
        assert_eq!(format_eta(Some(0)), "0s");
        assert_eq!(format_eta(Some(42)), "42s");
        assert_eq!(format_eta(Some(125)), "02:05");
        assert_eq!(format_eta(Some(3665)), "1h 01m");
    }

    #[test]
    fn resolve_download_destination_avoids_collisions_and_preserves_folder_parent() {
        let dir = std::env::temp_dir().join(format!(
            "osf_dl_dest_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        assert_eq!(
            resolve_download_destination(&dir, "ModsFolder", true).unwrap(),
            dir
        );
        assert_eq!(
            resolve_download_destination(&dir, "../evil/save.zip", false).unwrap(),
            dir.join("save.zip")
        );

        std::fs::write(dir.join("save.zip"), b"one").unwrap();
        let p1 = resolve_download_destination(&dir, "save.zip", false).unwrap();
        assert_eq!(p1, dir.join("save (1).zip"));

        std::fs::write(&p1, b"two").unwrap();
        let p2 = resolve_download_destination(&dir, "save.zip", false).unwrap();
        assert_eq!(p2, dir.join("save (2).zip"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_trusted_transfer_pubkey_matches_allowlist_approved_cohost_and_owner() {
        let mut session = RoomSession::new_quick(1, "A3F91C".to_string());
        let k_allow = "11".repeat(32);
        let k_appr = "22".repeat(32);
        let k_co = "33".repeat(32);
        let k_own = "44".repeat(32);
        let k_stranger = "55".repeat(32);

        session.allowed_pubkeys.push(AllowedPeerEntry {
            label: "A".to_string(),
            pubkey_hex: k_allow.clone(),
        });
        session.approved_pubkeys.push(AllowedPeerEntry {
            label: "B".to_string(),
            pubkey_hex: k_appr.clone(),
        });
        session.co_hosts.push(AllowedPeerEntry {
            label: "C".to_string(),
            pubkey_hex: k_co.clone(),
        });
        session.owner_pubkey = Some(k_own.clone());

        assert!(session.is_trusted_transfer_pubkey(&k_allow.to_ascii_uppercase()));
        // One-time room approval must NOT grant automatic file-transfer trust.
        assert!(!session.is_trusted_transfer_pubkey(&k_appr));
        assert!(session.is_trusted_transfer_pubkey(&k_co));
        assert!(session.is_trusted_transfer_pubkey(&k_own));
        assert!(!session.is_trusted_transfer_pubkey(&k_stranger));
        assert!(!session.is_trusted_transfer_pubkey(""));
    }

    #[test]
    fn resolve_download_destination_sanitizes_windows_reserved_and_trailing_dots() {
        let dir = std::env::temp_dir().join(format!(
            "osf_dl_sanitize_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = resolve_download_destination(&dir, "CON", false).unwrap();
        assert_eq!(p1.file_name().unwrap(), "_CON");
        let p2 = resolve_download_destination(&dir, "NUL.txt", false).unwrap();
        assert_eq!(p2.file_name().unwrap(), "_NUL.txt");
        let p3 = resolve_download_destination(&dir, "COM1.log", false).unwrap();
        assert_eq!(p3.file_name().unwrap(), "_COM1.log");
        let p4 = resolve_download_destination(&dir, "report.pdf...  ", false).unwrap();
        assert_eq!(p4.file_name().unwrap(), "report.pdf");
        let p5 = resolve_download_destination(&dir, "LPT9", false).unwrap();
        assert_eq!(p5.file_name().unwrap(), "_LPT9");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_display_text_strips_bidi_zero_width_and_control_chars() {
        assert_eq!(
            sanitize_display_text("mod\u{202E}txt.exe\u{200B}\u{FEFF}\x07\nnext\tline"),
            "modtxt.exe next line"
        );
        assert_eq!(
            sanitize_display_text("\u{2066}rtl\u{2069}\u{200E}\u{200F}\u{061C}"),
            "rtl"
        );
    }

    #[test]
    fn auto_connect_on_startup_roundtrips_and_exports_headless_ini() {
        let pk_hex = hex::encode(osf_vlan::NodeIdentity::generate().public_key_bytes());
        let saved = SavedRoomProfile {
            id: "auto-1".to_string(),
            label: "Home Server".to_string(),
            room_code: "HOMESERVERROOM2026".to_string(),
            passphrase: Some("my-secret".to_string()),
            allowed_pubkeys: vec![AllowedPeerEntry {
                label: "Peer".to_string(),
                pubkey_hex: pk_hex.clone(),
            }],
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(pk_hex.clone()),
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: Some(RoomFirewallSelection::BuiltinTemplate {
                template_id: "jellyfin".to_string(),
            }),
            lan_bridge: LanBridgeConfig {
                enabled: true,
                rules: vec![osf_vlan::LanBridgeRule {
                    label: "Ollama".to_string(),
                    enabled: true,
                    target_cidr: osf_vlan::Ipv4Cidr::parse_str("127.0.0.1").unwrap(),
                    protocol: RuleProtocol::Tcp,
                    port_range: PortRange::single(11434),
                    virtual_port: Some(11434),
                    allowed_peer: osf_vlan::BridgePeerAccess::AnyApprovedPeer,
                }],
            },
            accepted_bridge_routes: Vec::new(),
            signal_server: Some("public".to_string()),
            relay_server: Some("auto".to_string()),
            auto_connect_on_startup: true,
        };
        let json = serde_json::to_string(&saved).unwrap();
        let decoded: SavedRoomProfile = serde_json::from_str(&json).unwrap();
        assert!(decoded.auto_connect_on_startup);

        // Legacy JSON without auto_connect_on_startup defaults to false
        let mut legacy_val: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy_val.as_object_mut().unwrap().remove("auto_connect_on_startup");
        let legacy: SavedRoomProfile = serde_json::from_value(legacy_val).unwrap();
        assert!(!legacy.auto_connect_on_startup);

        let exported_no_pw = decoded.to_headless_vlan_config(
            "public",
            "auto",
            "stun.l.google.com:19302",
            "ServerNode",
            VlanTransportMode::Auto,
            &[],
            false,
        );
        assert!(exported_no_pw.passphrase.is_none());
        assert_eq!(exported_no_pw.preset, "jellyfin");
        assert!(exported_no_pw.bridge_enabled);
        assert_eq!(exported_no_pw.bridge_rules.len(), 1);
        let parsed = osf_vlan::VlanConfigFile::parse(&exported_no_pw.to_ini_string()).unwrap();
        assert_eq!(parsed.room, "HOMESERVERROOM2026");

        let exported_with_pw = decoded.to_headless_vlan_config(
            "public",
            "auto",
            "stun.l.google.com:19302",
            "ServerNode",
            VlanTransportMode::Auto,
            &[],
            true,
        );
        assert_eq!(exported_with_pw.passphrase.as_deref(), Some("my-secret"));

        assert_eq!(compute_gui_reconnect_backoff(0), std::time::Duration::from_secs(3));
        assert_eq!(compute_gui_reconnect_backoff(1), std::time::Duration::from_secs(6));
        assert_eq!(compute_gui_reconnect_backoff(2), std::time::Duration::from_secs(12));
        assert_eq!(compute_gui_reconnect_backoff(3), std::time::Duration::from_secs(24));
        assert_eq!(compute_gui_reconnect_backoff(4), std::time::Duration::from_secs(30));
        assert_eq!(compute_gui_reconnect_backoff(9), std::time::Duration::from_secs(30));
    }

    #[test]
    fn apply_saved_profile_reconnects_on_passphrase_change_only() {
        let mut saved = SavedRoomProfile {
            id: "r1".to_string(),
            label: "Co-op Room".to_string(),
            room_code: "EDITPWROOM1".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let mut room = RoomSession::from_saved(&saved, &[]);
        room.chat_room = "EDITPWROOM1".to_string();
        room.peer_last_seen
            .insert("peer1".to_string(), Instant::now());
        room.conn = ConnStatus::Connected;
        let chat_stop = Arc::new(AtomicBool::new(false));
        room.chat_stop = Some(chat_stop.clone());
        let vlan_stop = Arc::new(AtomicBool::new(false));
        room.vlan_stop = Some(vlan_stop.clone());
        room.vlan_stats.userspace_only.store(true, Ordering::Relaxed);

        // Label-only edit must NOT disrupt MQTT listener or running VLAN.
        saved.label = "Renamed Room".to_string();
        room.apply_saved_profile(&saved, &[]);
        assert_eq!(room.label, "Renamed Room");
        assert_eq!(room.chat_room, "EDITPWROOM1");
        assert_eq!(room.peer_last_seen.len(), 1);
        assert!(matches!(room.conn, ConnStatus::Connected));
        assert!(room.vlan_restart_pending.is_none());
        assert!(!vlan_stop.load(Ordering::Relaxed));

        // Adding/updating passphrase clears MQTT state and queues VLAN restart.
        saved.passphrase = Some("new-room-pass".to_string());
        room.apply_saved_profile(&saved, &[]);
        assert_eq!(room.passphrase.as_deref(), Some("new-room-pass"));
        assert!(room.chat_room.is_empty());
        assert!(room.peer_last_seen.is_empty());
        assert!(matches!(room.conn, ConnStatus::Degraded));
        assert_eq!(room.vlan_restart_pending, Some(true));
        assert!(vlan_stop.load(Ordering::Relaxed));
        assert!(room.vlan_stop.is_none());
        assert!(room.vlan_stopping);
        assert!(chat_stop.load(Ordering::Relaxed));
    }

    #[test]
    fn reconcile_approved_pubkeys_on_edit_handles_rotation_downgrade_and_allowlist() {
        let peer_a = hex::encode(NodeIdentity::generate().public_key_bytes());
        let peer_b = hex::encode(NodeIdentity::generate().public_key_bytes());
        let cohost = hex::encode(NodeIdentity::generate().public_key_bytes());
        let mk_entry = |lbl: &str, hex: &str| AllowedPeerEntry {
            label: lbl.to_string(),
            pubkey_hex: hex.to_string(),
        };
        let existing = SavedRoomProfile {
            id: "r-er3".to_string(),
            label: "ER3 Room".to_string(),
            room_code: "ER3TEST01".to_string(),
            passphrase: Some("pass-a".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: vec![
                mk_entry("A", &peer_a),
                mk_entry("B", &peer_b),
                mk_entry("C", &cohost),
            ],
            co_hosts: vec![mk_entry("C", &cohost)],
            owner_pubkey: None,
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };

        // 1. Passphrase rotation preserves approved_pubkeys (SPAKE2 gates new session).
        let rotated = reconcile_approved_pubkeys_on_edit(
            Some(&existing),
            "ER3TEST01",
            Some("pass-b"),
            &[],
            &existing.co_hosts,
        );
        assert_eq!(rotated.len(), 3);

        // 2. Room-code change clears all approved_pubkeys.
        let recoded = reconcile_approved_pubkeys_on_edit(
            Some(&existing),
            "DIFFERENT99",
            Some("pass-a"),
            &[],
            &existing.co_hosts,
        );
        assert!(recoded.is_empty());

        // 3. Removing passphrase with empty allowlist clears all approved_pubkeys.
        let downgraded = reconcile_approved_pubkeys_on_edit(
            Some(&existing),
            "ER3TEST01",
            None,
            &[],
            &existing.co_hosts,
        );
        assert!(downgraded.is_empty());

        // 4. Non-empty allowlist prunes entries not in allowlist or co_hosts.
        let narrowed = reconcile_approved_pubkeys_on_edit(
            Some(&existing),
            "ER3TEST01",
            Some("pass-a"),
            &[mk_entry("A", &peer_a)],
            &[mk_entry("C", &cohost)],
        );
        assert_eq!(narrowed.len(), 2);
        assert!(narrowed.iter().any(|e| e.pubkey_hex == peer_a));
        assert!(narrowed.iter().any(|e| e.pubkey_hex == cohost));
        assert!(!narrowed.iter().any(|e| e.pubkey_hex == peer_b));
    }
}
