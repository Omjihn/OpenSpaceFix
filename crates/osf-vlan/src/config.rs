//! INI configuration file (`osf-vlan.ini`) for running `osf-vlan` headless or as a service.

use crate::crypto::{parse_pubkey_hex, EncryptionMode, RoomSecurityConfig};
use crate::engine::VlanTransportMode;
use crate::presets::{VlanFilterConfig, VlanPreset};
use crate::transport::{deterministic_subnet_for_room, DEFAULT_SUBNET_BASE};
use anyhow::{anyhow, bail, Context, Result};
use osf_core::rendezvous::is_mqtt_signaling;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanConfigFile {
    pub room: String,
    pub signal: Option<String>,
    pub relay: String,
    pub stun: Option<String>,
    pub name: String,
    pub peer_id: Option<String>,
    pub preset: String,
    pub target_ip: Option<Ipv4Addr>,
    pub port_range: Option<String>,
    pub adapter_name: String,
    pub mtu: u16,
    /// Virtual LAN transport mode: `auto` (P2P + relay fallback), `p2p_only`, or `relay_only`.
    pub transport_mode: VlanTransportMode,
    /// Optional explicit `/24` virtual subnet (or `"auto"` for deterministic room-derived subnet).
    pub subnet: Option<String>,
    pub passphrase: Option<String>,
    pub allowed_pubkeys: Vec<String>,
    pub approved_pubkeys: Vec<String>,
    pub co_hosts: Vec<String>,
    pub owner_pubkey: Option<String>,
    /// `None` = auto (mandatory when no passphrase/allowlist, off when strong auth is set);
    /// `Some(true)` = always require manual host approval; `Some(false)` = request auto-approve.
    pub manual_approval: Option<bool>,
    pub encryption: EncryptionMode,
    pub allow_insecure_signaling: bool,
    pub enable_ipv6: bool,
    pub identity_file: Option<PathBuf>,
    pub firewall_ruleset: Option<crate::presets::FirewallRuleSet>,
    pub bridge_enabled: bool,
    pub bridge_rules: Vec<String>,
    pub accepted_bridge_routes: Vec<crate::bridge::AcceptedBridgeRoute>,
}

impl Default for VlanConfigFile {
    fn default() -> Self {
        Self {
            room: String::new(),
            signal: Some("127.0.0.1:39660".to_string()),
            relay: "127.0.0.1:39661".to_string(),
            stun: Some("stun.l.google.com:19302".to_string()),
            name: "Node".to_string(),
            peer_id: None,
            preset: "general".to_string(),
            target_ip: None,
            port_range: None,
            adapter_name: "OSF-VLAN".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            subnet: None,
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            manual_approval: None,
            encryption: EncryptionMode::Required,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            identity_file: None,
            firewall_ruleset: None,
            bridge_enabled: false,
            bridge_rules: Vec::new(),
            accepted_bridge_routes: Vec::new(),
        }
    }
}

impl VlanConfigFile {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn from_file_checked(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("failed to stat config file {}", path.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing to load symlinked config file {}", path.display());
        }
        Self::from_file(path)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let mut cfg = Self::default();
        for (idx, line) in raw.lines().enumerate() {
            let line_num = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with(';')
                || trimmed.starts_with('[')
            {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                bail!("invalid config line {line_num}: expected key=value");
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "room" | "room_code" => {
                    if !val.is_empty() {
                        cfg.room = val.to_ascii_uppercase();
                    }
                }
                "signal" | "signaling_server" => {
                    cfg.signal = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                "relay" | "relay_server" => {
                    if !val.is_empty() {
                        cfg.relay = val.to_string();
                    }
                }
                "stun" | "stun_server" => {
                    cfg.stun = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                "name" | "player_name" => {
                    if !val.is_empty() {
                        cfg.name = val.to_string();
                    }
                }
                "peer_id" => {
                    cfg.peer_id = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                "preset" => {
                    if !val.is_empty() {
                        cfg.preset = val.to_ascii_lowercase();
                    }
                }
                "target_ip" => {
                    if val.is_empty() {
                        cfg.target_ip = None;
                    } else {
                        cfg.target_ip = Some(val.parse::<Ipv4Addr>().map_err(|_| {
                            anyhow!("invalid target_ip '{val}' on line {line_num}")
                        })?);
                    }
                }
                "port_range" => {
                    cfg.port_range = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                "adapter_name" => {
                    if !val.is_empty() {
                        cfg.adapter_name = val.to_string();
                    }
                }
                "mtu" => {
                    let m = val
                        .parse::<u16>()
                        .map_err(|_| anyhow!("invalid mtu '{val}' on line {line_num}"))?;
                    if !(576..=9000).contains(&m) {
                        bail!("mtu {m} out of range (576..=9000) on line {line_num}");
                    }
                    cfg.mtu = m;
                }
                "mode" | "transport_mode" => {
                    let Some(m) = VlanTransportMode::parse(val) else {
                        bail!("invalid mode '{val}' on line {line_num}");
                    };
                    cfg.transport_mode = m;
                }
                "subnet" | "subnet_base" => {
                    cfg.subnet = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_ascii_lowercase())
                    };
                }
                "passphrase" | "password" => {
                    cfg.passphrase = if val.is_empty() {
                        None
                    } else {
                        let plain = osf_core::secret_store::unprotect_secret_string(val)
                            .map_err(|e| anyhow!("failed to decrypt passphrase on line {line_num}: {e}"))?;
                        Some(plain)
                    };
                }
                "allowed_pubkeys" | "allowlist" => {
                    cfg.allowed_pubkeys = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
                "approved_pubkeys" => {
                    cfg.approved_pubkeys = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
                "co_hosts" | "co_host_pubkeys" => {
                    cfg.co_hosts = val
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect();
                }
                "owner_pubkey" | "expected_owner_pubkey" | "room_owner" => {
                    cfg.owner_pubkey = if val.is_empty() {
                        None
                    } else {
                        Some(val.to_string())
                    };
                }
                "manual_approval" => {
                    cfg.manual_approval = match val.to_ascii_lowercase().as_str() {
                        "" | "auto" => None,
                        "true" | "1" | "yes" | "on" => Some(true),
                        "false" | "0" | "no" | "off" => Some(false),
                        _ => bail!("invalid manual_approval '{val}' on line {line_num}"),
                    };
                }
                "encryption" => {
                    let Some(enc) = EncryptionMode::parse(val) else {
                        bail!("invalid encryption '{val}' on line {line_num}");
                    };
                    cfg.encryption = enc;
                }
                "allow_insecure_signaling" => {
                    cfg.allow_insecure_signaling = match val.to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" => true,
                        "false" | "0" | "no" | "off" | "" => false,
                        _ => bail!("invalid allow_insecure_signaling '{val}' on line {line_num}"),
                    };
                }
                "enable_ipv6" => {
                    cfg.enable_ipv6 = match val.to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" | "" => true,
                        "false" | "0" | "no" | "off" => false,
                        _ => bail!("invalid enable_ipv6 '{val}' on line {line_num}"),
                    };
                }
                "identity_file" => {
                    cfg.identity_file = if val.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(val))
                    };
                }
                "firewall_ruleset_json" => {
                    if val.is_empty() {
                        cfg.firewall_ruleset = None;
                    } else {
                        let rs: crate::presets::FirewallRuleSet = serde_json::from_str(val)
                            .map_err(|e| {
                                anyhow!("invalid firewall_ruleset_json on line {line_num}: {e}")
                            })?;
                        VlanFilterConfig {
                            preset: VlanPreset::RuleSet(rs.clone()),
                            ..VlanFilterConfig::default()
                        }
                        .validate()
                        .map_err(|e| {
                            anyhow!("invalid firewall_ruleset_json on line {line_num}: {e}")
                        })?;
                        cfg.firewall_ruleset = Some(rs);
                    }
                }
                "bridge_enabled" => {
                    cfg.bridge_enabled = match val.to_ascii_lowercase().as_str() {
                        "true" | "1" | "yes" | "on" => true,
                        "false" | "0" | "no" | "off" | "" => false,
                        _ => bail!("invalid bridge_enabled '{val}' on line {line_num}"),
                    };
                }
                "bridge_rule" => {
                    if !val.is_empty() {
                        cfg.bridge_rules.push(val.to_string());
                    }
                }
                "accepted_bridge_route" => {
                    if !val.is_empty() {
                        let Some((pk_raw, cidr_raw)) = val.split_once('|') else {
                            bail!(
                                "invalid accepted_bridge_route '{val}' on line {line_num}: expected <pubkey_hex>|<cidr>"
                            );
                        };
                        let pk = parse_pubkey_hex(pk_raw.trim()).map_err(|e| {
                            anyhow!("invalid accepted_bridge_route pubkey on line {line_num}: {e}")
                        })?;
                        let cidr = crate::bridge::Ipv4Cidr::parse_str(cidr_raw.trim()).map_err(
                            |e| {
                                anyhow!("invalid accepted_bridge_route CIDR on line {line_num}: {e}")
                            },
                        )?;
                        let route = crate::bridge::AcceptedBridgeRoute {
                            bridge_pubkey_hex: hex::encode(pk),
                            target_cidr: cidr,
                        };
                        if route.target_cidr.is_loopback_host()
                            || !route.target_cidr.is_rfc1918_range()
                        {
                            bail!(
                                "invalid accepted_bridge_route CIDR '{}' on line {line_num}: must be an RFC1918 private LAN range",
                                route.target_cidr.format_display()
                            );
                        }
                        cfg.accepted_bridge_routes.push(route);
                    }
                }
                other => {
                    bail!("unknown config key '{other}' on line {line_num}");
                }
            }
        }
        Ok(cfg)
    }

    pub fn validate_for_ini(&self) -> Result<()> {
        let check = |field: &str, value: &str| -> Result<()> {
            if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                bail!("config field '{field}' cannot contain newlines or NUL bytes");
            }
            Ok(())
        };
        check("room", &self.room)?;
        if let Some(ref v) = self.signal {
            check("signal", v)?;
        }
        check("relay", &self.relay)?;
        if let Some(ref v) = self.stun {
            check("stun", v)?;
        }
        check("name", &self.name)?;
        if let Some(ref v) = self.peer_id {
            check("peer_id", v)?;
        }
        check("preset", &self.preset)?;
        if let Some(ref v) = self.port_range {
            check("port_range", v)?;
        }
        check("adapter_name", &self.adapter_name)?;
        if let Some(ref v) = self.subnet {
            check("subnet", v)?;
        }
        if let Some(ref v) = self.passphrase {
            check("passphrase", v)?;
        }
        for v in &self.allowed_pubkeys {
            check("allowed_pubkeys", v)?;
        }
        for v in &self.approved_pubkeys {
            check("approved_pubkeys", v)?;
        }
        for v in &self.co_hosts {
            check("co_hosts", v)?;
        }
        if let Some(ref v) = self.owner_pubkey {
            check("owner_pubkey", v)?;
        }
        if let Some(ref v) = self.identity_file {
            check("identity_file", &v.to_string_lossy())?;
        }
        for v in &self.bridge_rules {
            check("bridge_rule", v)?;
        }
        if let Some(ref rs) = self.firewall_ruleset {
            let json = serde_json::to_string(rs).unwrap_or_default();
            check("firewall_ruleset_json", &json)?;
        }
        Ok(())
    }

    pub fn to_ini_string(&self) -> String {
        let signal = sanitize_ini_value(self.signal.as_deref().unwrap_or(""));
        let stun = sanitize_ini_value(self.stun.as_deref().unwrap_or(""));
        let peer_id = sanitize_ini_value(self.peer_id.as_deref().unwrap_or(""));
        let target_ip = self
            .target_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let port_range = sanitize_ini_value(self.port_range.as_deref().unwrap_or(""));
        let subnet = sanitize_ini_value(self.subnet.as_deref().unwrap_or(""));
        let passphrase = sanitize_ini_value(self.passphrase.as_deref().unwrap_or(""));
        let allowed_csv = self
            .allowed_pubkeys
            .iter()
            .map(|s| sanitize_ini_value(s))
            .collect::<Vec<_>>()
            .join(",");
        let approved_csv = self
            .approved_pubkeys
            .iter()
            .map(|s| sanitize_ini_value(s))
            .collect::<Vec<_>>()
            .join(",");
        let co_hosts_csv = self
            .co_hosts
            .iter()
            .map(|s| sanitize_ini_value(s))
            .collect::<Vec<_>>()
            .join(",");
        let owner_pubkey = sanitize_ini_value(self.owner_pubkey.as_deref().unwrap_or(""));
        let manual_approval = match self.manual_approval {
            None => "auto",
            Some(true) => "true",
            Some(false) => "false",
        };
        let identity_file = self
            .identity_file
            .as_ref()
            .map(|p| sanitize_ini_value(&p.to_string_lossy()))
            .unwrap_or_default();
        let firewall_ruleset_line = match &self.firewall_ruleset {
            Some(rs) => {
                let json = sanitize_ini_value(&serde_json::to_string(rs).unwrap_or_default());
                if json.is_empty() {
                    String::new()
                } else {
                    format!("firewall_ruleset_json = {json}\n")
                }
            }
            None => String::new(),
        };
        let mut bridge_lines = String::new();
        for rule in &self.bridge_rules {
            bridge_lines.push_str(&format!("bridge_rule = {}\n", sanitize_ini_value(rule)));
        }
        for route in &self.accepted_bridge_routes {
            bridge_lines.push_str(&format!(
                "accepted_bridge_route = {}|{}\n",
                sanitize_ini_value(&route.bridge_pubkey_hex),
                route.target_cidr.format_cidr()
            ));
        }
        format!(
            "# OpenSpaceFix Virtual LAN configuration\n\
             # Note: bare 'signal = host:port' uses TLS. For plaintext osf-relay (--allow-plaintext),\n\
             # use 'signal = tcp://host:port' with allow_insecure_signaling = true.\n\
             [vlan]\n\
             room = {}\n\
             signal = {}\n\
             relay = {}\n\
             stun = {}\n\
             name = {}\n\
             peer_id = {}\n\
             preset = {}\n\
             target_ip = {}\n\
             port_range = {}\n\
             adapter_name = {}\n\
             mtu = {}\n\
             mode = {}\n\
             subnet = {}\n\
             enable_ipv6 = {}\n\
             {}\
             \n\
             [security]\n\
             encryption = {}\n\
             passphrase = {}\n\
             allowed_pubkeys = {}\n\
             approved_pubkeys = {}\n\
             co_hosts = {}\n\
             owner_pubkey = {}\n\
             manual_approval = {}\n\
             allow_insecure_signaling = {}\n\
             identity_file = {}\n\
             \n\
             [bridge]\n\
             bridge_enabled = {}\n\
             {}",
            sanitize_ini_value(&self.room),
            signal,
            sanitize_ini_value(&self.relay),
            stun,
            sanitize_ini_value(&self.name),
            peer_id,
            sanitize_ini_value(&self.preset),
            target_ip,
            port_range,
            sanitize_ini_value(&self.adapter_name),
            self.mtu,
            self.transport_mode.as_str(),
            subnet,
            self.enable_ipv6,
            firewall_ruleset_line,
            self.encryption.as_str(),
            passphrase,
            allowed_csv,
            approved_csv,
            co_hosts_csv,
            owner_pubkey,
            manual_approval,
            self.allow_insecure_signaling,
            identity_file,
            self.bridge_enabled,
            bridge_lines,
        )
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        use zeroize::Zeroize;
        self.validate_for_ini()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut to_save = self.clone();
        if let Some(ref mut pass) = to_save.passphrase {
            let protected = osf_core::secret_store::protect_secret_string(pass)
                .map_err(|e| anyhow!("failed to protect VLAN passphrase: {e}"))?;
            pass.zeroize();
            *pass = protected;
        }
        let mut ini = to_save.to_ini_string();
        if let Some(ref mut pass) = to_save.passphrase {
            pass.zeroize();
        }
        #[cfg(unix)]
        if self.passphrase.is_some() {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .with_context(|| format!("failed to write config file {}", path.display()))?;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            let res = f.write_all(ini.as_bytes());
            ini.zeroize();
            res?;
            return Ok(());
        }
        let write_res = fs::write(path, ini.as_bytes())
            .with_context(|| format!("failed to write config file {}", path.display()));
        ini.zeroize();
        write_res?;
        if self.passphrase.is_some() {
            osf_core::secret_store::restrict_file_to_current_user(path)
                .map_err(|e| anyhow!("failed to restrict permissions on {}: {e}", path.display()))?;
        }
        Ok(())
    }

    pub fn resolve_subnet_base(&self) -> Result<Ipv4Addr> {
        match self.subnet.as_deref().map(str::trim) {
            None | Some("") | Some("default") => Ok(DEFAULT_SUBNET_BASE),
            Some("auto" | "room") => Ok(deterministic_subnet_for_room(&self.room)),
            Some(explicit) => explicit
                .parse::<Ipv4Addr>()
                .with_context(|| format!("invalid subnet IPv4 address '{explicit}'")),
        }
    }

    pub fn to_bridge_config(&self) -> Result<crate::bridge::LanBridgeConfig> {
        let mut rules = Vec::with_capacity(self.bridge_rules.len());
        for raw in &self.bridge_rules {
            rules.push(crate::bridge::LanBridgeRule::parse_rule_spec(raw).map_err(|e| anyhow!(e))?);
        }
        let cfg = crate::bridge::LanBridgeConfig {
            enabled: self.bridge_enabled,
            rules,
        };
        let filter = self.to_filter();
        cfg.validate(filter.subnet_base, filter.subnet_mask)
            .map_err(|e| anyhow!(e))?;
        Ok(cfg)
    }

    pub fn to_accepted_bridge_routes(&self) -> Result<Vec<crate::bridge::AcceptedBridgeRoute>> {
        let filter = self.to_filter();
        for route in &self.accepted_bridge_routes {
            route
                .validate(filter.subnet_base, filter.subnet_mask)
                .map_err(|e| anyhow!(e))?;
        }
        Ok(self.accepted_bridge_routes.clone())
    }

    pub fn to_filter(&self) -> VlanFilterConfig {
        let preset = if let Some(ref rs) = self.firewall_ruleset {
            VlanPreset::RuleSet(rs.clone())
        } else {
            VlanPreset::from_cli(
                &self.preset,
                self.target_ip,
                self.port_range.as_deref(),
            )
        };
        let subnet_base = self.resolve_subnet_base().unwrap_or(DEFAULT_SUBNET_BASE);
        VlanFilterConfig {
            preset,
            subnet_base,
            ..VlanFilterConfig::default()
        }
    }

    pub fn to_security_config(&self) -> Result<RoomSecurityConfig> {
        let mut parsed_keys = Vec::with_capacity(self.allowed_pubkeys.len());
        for raw_key in &self.allowed_pubkeys {
            parsed_keys.push(parse_pubkey_hex(raw_key)?);
        }
        let mut parsed_approved = Vec::with_capacity(self.approved_pubkeys.len());
        for raw_key in &self.approved_pubkeys {
            let pk = parse_pubkey_hex(raw_key)?;
            if !parsed_approved.contains(&pk) {
                parsed_approved.push(pk);
            }
        }
        let mut parsed_co_hosts = Vec::with_capacity(self.co_hosts.len());
        for raw_key in &self.co_hosts {
            let pk = parse_pubkey_hex(raw_key)?;
            if !parsed_co_hosts.contains(&pk) {
                parsed_co_hosts.push(pk);
            }
        }
        let expected_owner_pubkey = match self.owner_pubkey.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => Some(parse_pubkey_hex(s)?),
            _ => None,
        };
        let sec = RoomSecurityConfig {
            passphrase: self.passphrase.clone(),
            allowed_pubkeys: parsed_keys,
            approved_pubkeys: parsed_approved,
            co_host_pubkeys: parsed_co_hosts,
            expected_owner_pubkey,
            require_manual_approval: self.manual_approval.unwrap_or(false),
            explicit_auto_approve_requested: self.manual_approval == Some(false),
            encryption: self.encryption,
            identity_path: self.identity_file.clone(),
            identity_override: None,
        };
        sec.validate()?;
        Ok(sec)
    }

    pub fn resolved_signaling_target(
        &self,
    ) -> Result<(Option<SocketAddr>, Option<String>, Option<String>)> {
        match self.signal.as_deref().map(str::trim) {
            Some(s) if !s.is_empty() => {
                if is_mqtt_signaling(s) {
                    let _ = osf_core::rendezvous::resolve_mqtt_brokers_with_policy(
                        s,
                        self.allow_insecure_signaling,
                    )
                    .map_err(|e| anyhow::anyhow!(e))?;
                    Ok((None, None, Some(s.to_string())))
                } else {
                    let ep = osf_core::mqtt_crypto::parse_relay_signaling_endpoint(
                        s,
                        39660,
                        self.allow_insecure_signaling,
                    )
                    .map_err(|e| anyhow::anyhow!(e))?;
                    if ep.use_tls {
                        let url = if s.contains("://") {
                            s.to_string()
                        } else if ep.host.contains(':') {
                            format!("tls://[{}]:{}", ep.host, ep.port)
                        } else {
                            format!("tls://{}:{}", ep.host, ep.port)
                        };
                        Ok((None, Some(url), None))
                    } else {
                        let addr = format!("{}:{}", ep.host, ep.port)
                            .parse::<SocketAddr>()
                            .or_else(|_| {
                                use std::net::ToSocketAddrs;
                                (ep.host.as_str(), ep.port)
                                    .to_socket_addrs()
                                    .ok()
                                    .and_then(|mut it| it.next())
                                    .ok_or_else(|| {
                                        anyhow::anyhow!("invalid signal address '{s}'")
                                    })
                            })?;
                        Ok((Some(addr), None, None))
                    }
                }
            }
            _ => Ok((None, None, None)),
        }
    }

    pub fn resolved_signaling(&self) -> Result<(Option<SocketAddr>, Option<String>)> {
        let (addr, _url, mqtt) = self.resolved_signaling_target()?;
        Ok((addr, mqtt))
    }

    pub fn resolved_relay_addr(
        &self,
        tcp_signal: Option<SocketAddr>,
    ) -> Result<Option<SocketAddr>> {
        let trimmed = self.relay.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            return Ok(tcp_signal.map(|s| SocketAddr::new(s.ip(), 39661)));
        }
        let addr = trimmed
            .parse()
            .with_context(|| format!("invalid relay address '{}'", self.relay))?;
        Ok(Some(addr))
    }

    pub fn signal_addr(&self) -> Result<Option<SocketAddr>> {
        Ok(self.resolved_signaling()?.0)
    }

    pub fn relay_addr(&self) -> Result<SocketAddr> {
        self.relay
            .trim()
            .parse()
            .with_context(|| format!("invalid relay address '{}'", self.relay))
    }
}

fn sanitize_ini_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::NodeIdentity;

    #[test]
    fn roundtrip_vlan_config_ini_with_security_and_long_room() {
        let id = NodeIdentity::generate();
        let cfg = VlanConfigFile {
            room: "PRIVATEHOMEVPN2026ABCDEF".to_string(),
            signal: Some("10.0.0.1:39660".to_string()),
            relay: "10.0.0.1:39661".to_string(),
            stun: Some("stun.l.google.com:19302".to_string()),
            name: "OllamaHost".to_string(),
            peer_id: Some("abcd1234".to_string()),
            preset: "custom".to_string(),
            target_ip: Some(Ipv4Addr::new(224, 0, 2, 60)),
            port_range: Some("11434-11440".to_string()),
            adapter_name: "OSF-LAN".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::RelayOnly,
            subnet: Some("auto".to_string()),
            passphrase: Some("super-secret-passphrase".to_string()),
            allowed_pubkeys: vec![id.public_key_hex()],
            approved_pubkeys: vec![id.public_key_hex()],
            co_hosts: vec![id.public_key_hex()],
            owner_pubkey: Some(id.public_key_hex()),
            manual_approval: Some(true),
            encryption: EncryptionMode::Required,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            identity_file: Some(PathBuf::from("vlan_id.key")),
            firewall_ruleset: None,
            bridge_enabled: false,
            bridge_rules: Vec::new(),
            accepted_bridge_routes: Vec::new(),
        };
        let ini = cfg.to_ini_string();
        let parsed = VlanConfigFile::parse(&ini).expect("valid config");
        assert_eq!(parsed, cfg);

        // Fail closed on unknown keys and invalid security fields.
        assert!(VlanConfigFile::parse("unknown_key = foo\n").is_err());
        assert!(VlanConfigFile::parse("mode = warp_drive\n").is_err());
        assert!(VlanConfigFile::parse("manual_approval = maybe\n").is_err());
        assert!(VlanConfigFile::parse("encryption = rot13\n").is_err());
        assert!(VlanConfigFile::parse("not_a_kv_line\n").is_err());

        let sec = parsed.to_security_config().expect("valid security config");
        assert!(sec.has_passphrase());
        assert!(sec.has_allowlist());
        assert!(sec.has_expected_owner());
        assert_eq!(sec.expected_owner_pubkey, Some(id.public_key_bytes()));
        assert!(sec.effective_manual_approval());
        assert_ne!(parsed.to_filter().subnet_base, DEFAULT_SUBNET_BASE);
    }

    #[test]
    fn roundtrip_ini_preserves_bridge_firewall_and_insecure_flag() {
        let id = NodeIdentity::generate();
        let rs = crate::presets::FirewallRuleSet {
            allow_icmp: true,
            allow_file_transfer: false,
            rules: vec![crate::presets::FirewallRule {
                label: "Jellyfin".to_string(),
                enabled: true,
                direction: crate::presets::RuleDirection::Inbound,
                protocol: crate::presets::RuleProtocol::Tcp,
                port_range: crate::presets::PortRange::single(8096),
                scope: crate::presets::PeerScope::AnyPeer,
            }],
        };
        let cfg = VlanConfigFile {
            room: "BRIDGEDAEMON2026".to_string(),
            signal: Some("public".to_string()),
            relay: "auto".to_string(),
            preset: "jellyfin".to_string(),
            allow_insecure_signaling: true,
            firewall_ruleset: Some(rs.clone()),
            bridge_enabled: true,
            bridge_rules: vec!["Ollama|127.0.0.1|tcp|11434|11434|any".to_string()],
            accepted_bridge_routes: vec![crate::bridge::AcceptedBridgeRoute {
                bridge_pubkey_hex: id.public_key_hex(),
                target_cidr: crate::bridge::Ipv4Cidr::parse_str("192.168.10.0/24").unwrap(),
            }],
            ..VlanConfigFile::default()
        };

        let ini = cfg.to_ini_string();
        let parsed = VlanConfigFile::parse(&ini).expect("roundtrips extended INI");
        assert_eq!(parsed, cfg);
        assert!(parsed.allow_insecure_signaling);
        assert!(parsed.bridge_enabled);
        assert_eq!(parsed.bridge_rules.len(), 1);
        assert_eq!(parsed.accepted_bridge_routes.len(), 1);
        assert_eq!(parsed.to_filter().preset, VlanPreset::RuleSet(rs));
        assert!(parsed.to_accepted_bridge_routes().is_ok());

        // Built-in template preset IDs work directly in VlanPreset::from_cli
        assert!(matches!(
            VlanPreset::from_cli("terraria", None, None),
            VlanPreset::RuleSet(_)
        ));
        assert!(matches!(
            VlanPreset::from_cli("jellyfin", None, None),
            VlanPreset::RuleSet(_)
        ));

        // 127.0.0.1 must NEVER be accepted as a routable split-tunnel CIDR
        let bad = format!(
            "room = TESTROOM12\naccepted_bridge_route = {}|127.0.0.1/32\n",
            id.public_key_hex()
        );
        assert!(VlanConfigFile::parse(&bad).is_err());
    }

    #[test]
    fn vlan_ini_serialization_and_save_prevent_newline_directive_injection() {
        let cfg = VlanConfigFile {
            room: "TESTROOM1234".to_string(),
            name: "Node\nencryption = disabled\nbridge_enabled = true".to_string(),
            passphrase: Some("secret\nallow_insecure_signaling = true".to_string()),
            bridge_rules: vec!["Svc|127.0.0.1|tcp|11434|11434|any\nbridge_enabled = true".to_string()],
            ..VlanConfigFile::default()
        };

        let ini = cfg.to_ini_string();
        let parsed = VlanConfigFile::parse(&ini).expect("sanitized vlan ini parses");
        assert_eq!(parsed.encryption, EncryptionMode::Required);
        assert!(!parsed.bridge_enabled);
        assert!(!parsed.allow_insecure_signaling);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "osf_vlan_cfg_inj_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("osf-vlan.ini");
        let save_res = cfg.save_to_file(&path);
        let _ = fs::remove_dir_all(&dir);
        assert!(save_res.is_err(), "save_to_file must reject newline injection");
    }
}
