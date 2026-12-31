use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid config syntax at line {line}: {message}")]
    Parse { line: usize, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkingMode {
    Auto,
    P2pOnly,
    RelayOnly,
    SteamSdr,
    Lan,
    Offline,
}

impl fmt::Display for NetworkingMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Auto => "auto",
            Self::P2pOnly => "p2p_only",
            Self::RelayOnly => "relay_only",
            Self::SteamSdr => "steam_sdr",
            Self::Lan => "lan",
            Self::Offline => "offline",
        };
        f.write_str(s)
    }
}

impl NetworkingMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "p2p_only" | "p2p" => Some(Self::P2pOnly),
            "relay_only" | "relay" => Some(Self::RelayOnly),
            "steam_sdr" | "spacewar" | "sdr" => Some(Self::SteamSdr),
            "lan" => Some(Self::Lan),
            "offline" | "solo" | "singleplayer" => Some(Self::Offline),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    Auto,
    Direct,
    Relay,
}

impl fmt::Display for PrivacyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Auto => "auto",
            Self::Direct => "direct",
            Self::Relay => "relay",
        };
        f.write_str(s)
    }
}

impl PrivacyMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "direct" => Some(Self::Direct),
            "relay" => Some(Self::Relay),
            _ => None,
        }
    }
}

pub const MAX_AUTO_INVITE_DELAY_MS: u32 = 60_000;
pub const MAX_AUTO_INVITE_RETRY_COOLDOWN_MS: u32 = 120_000;
pub const MAX_AUTO_INVITE_MAX_RETRIES: u32 = 10;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsfConfig {
    pub real_app_id: u32,
    pub game_name: String,
    pub player_name: String,
    pub steam_id: u64,
    pub mode: NetworkingMode,
    pub tunnel_app_id: u32,
    pub max_players: u16,
    pub room_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_pubkeys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_pubkeys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pubkey: Option<String>,
    #[serde(default)]
    pub require_peer_approval: bool,
    #[serde(default)]
    pub allow_open_room: bool,
    #[serde(default)]
    pub allow_insecure_signaling: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    #[serde(default)]
    pub allow_lan_fallback: bool,
    pub signaling_server: String,
    pub relay_server: String,
    pub stun_servers: Vec<String>,
    #[serde(default)]
    pub auto_accept_invites: bool,
    #[serde(default)]
    pub auto_send_invites: bool,
    #[serde(default)]
    pub auto_invite_delay_ms: u32,
    #[serde(default)]
    pub auto_invite_retry_cooldown_ms: u32,
    #[serde(default)]
    pub auto_invite_max_retries: u32,
    #[serde(default = "default_enable_ipv6")]
    pub enable_ipv6: bool,
    pub connection_mode: PrivacyMode,
    pub dlc_list: Vec<u32>,
    pub steam_api_version: String,
    pub extra: BTreeMap<String, String>,
}

impl Default for OsfConfig {
    fn default() -> Self {
        Self {
            real_app_id: 0,
            game_name: "Unknown Game".to_string(),
            player_name: String::new(),
            steam_id: 0,
            mode: NetworkingMode::Auto,
            tunnel_app_id: 480,
            max_players: 4,
            room_code: String::new(),
            room_key: None,
            room_passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            owner_pubkey: None,
            require_peer_approval: false,
            allow_open_room: false,
            allow_insecure_signaling: false,
            identity_file: None,
            allow_lan_fallback: false,
            signaling_server: "mqtts://broker.emqx.io:8883".to_string(),
            relay_server: "auto".to_string(),
            stun_servers: vec![
                "stun.l.google.com:19302".to_string(),
                "stun.cloudflare.com:3478".to_string(),
            ],
            auto_accept_invites: false,
            auto_send_invites: false,
            auto_invite_delay_ms: 0,
            auto_invite_retry_cooldown_ms: 0,
            auto_invite_max_retries: 0,
            enable_ipv6: true,
            connection_mode: PrivacyMode::Auto,
            dlc_list: Vec::new(),
            steam_api_version: "auto".to_string(),
            extra: BTreeMap::new(),
        }
    }
}

impl OsfConfig {
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        Self::parse_ini(&content)
    }

    pub fn validate_for_ini(&self) -> Result<(), ConfigError> {
        let check = |field: &str, value: &str| -> Result<(), ConfigError> {
            if contains_ini_forbidden_chars(value) {
                return Err(ConfigError::Parse {
                    line: 0,
                    message: format!("config field '{field}' cannot contain newlines or NUL bytes"),
                });
            }
            Ok(())
        };
        check("GameName", &self.game_name)?;
        check("PlayerName", &self.player_name)?;
        check("RoomCode", &self.room_code)?;
        if let Some(ref v) = self.room_key {
            check("RoomKey", v)?;
        }
        if let Some(ref v) = self.room_passphrase {
            check("RoomPassphrase", v)?;
        }
        for v in &self.allowed_pubkeys {
            check("AllowedPubkeys", v)?;
        }
        for v in &self.approved_pubkeys {
            check("ApprovedPubkeys", v)?;
        }
        if let Some(ref v) = self.owner_pubkey {
            check("OwnerPubkey", v)?;
        }
        if let Some(ref v) = self.identity_file {
            check("IdentityFile", v)?;
        }
        check("SignalingServer", &self.signaling_server)?;
        check("RelayServer", &self.relay_server)?;
        for v in &self.stun_servers {
            check("StunServers", v)?;
        }
        check("SteamAPIVersion", &self.steam_api_version)?;
        Ok(())
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate_for_ini()?;
        let payload = self.to_ini();
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("openspacefix.ini");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_path = parent.join(format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            nanos
        ));
        fs::write(&tmp_path, payload.as_bytes())?;
        let has_secret = self
            .room_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || self
                .room_passphrase
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if has_secret {
            let _ = crate::secret_store::restrict_file_to_current_user(&tmp_path);
        }
        if fs::rename(&tmp_path, path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            fs::write(path, payload.as_bytes())?;
        }
        if has_secret {
            let _ = crate::secret_store::restrict_file_to_current_user(path);
        }
        Ok(())
    }

    pub fn parse_ini(input: &str) -> Result<Self, ConfigError> {
        let mut cfg = Self::default();
        let mut section = String::new();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_num = idx + 1;
            let pre = raw_line.trim();
            if pre.is_empty() || pre.starts_with('#') || pre.starts_with(';') {
                continue;
            }
            if pre.starts_with('[') && pre.ends_with(']') {
                section = pre[1..pre.len() - 1].trim().to_ascii_lowercase();
                continue;
            }
            let Some((k, v)) = pre.split_once('=') else {
                return Err(ConfigError::Parse {
                    line: line_num,
                    message: "expected key=value".to_string(),
                });
            };
            let key = k.trim().to_ascii_lowercase();
            // Preserve `#` and `;` inside RoomPassphrase values instead of truncating as comments.
            let is_passphrase = matches!(
                (section.as_str(), key.as_str()),
                ("networking", "roompassphrase") | ("room", "passphrase")
            );
            let val = if is_passphrase {
                v.trim()
            } else {
                strip_inline_comment(v).trim()
            };

            match (section.as_str(), key.as_str()) {
                ("game", "realappid") => {
                    cfg.real_app_id = parse_u32(val, line_num)?;
                }
                ("game", "gamename") => cfg.game_name = val.to_string(),
                ("game", "playername") | ("player", "name") | ("player", "playername") => {
                    cfg.player_name = val.to_string();
                }
                ("game", "steamid") | ("player", "steamid") => {
                    cfg.steam_id = val.parse::<u64>().map_err(|_| ConfigError::Parse {
                        line: line_num,
                        message: format!("invalid u64 '{val}'"),
                    })?;
                }
                ("networking", "mode") => {
                    cfg.mode = NetworkingMode::parse(val).ok_or_else(|| ConfigError::Parse {
                        line: line_num,
                        message: format!("unknown networking mode '{val}'"),
                    })?;
                }
                ("networking", "tunnelappid") => {
                    cfg.tunnel_app_id = parse_u32(val, line_num)?;
                }
                ("networking", "maxplayers") => {
                    cfg.max_players = val.parse::<u16>().map_err(|_| ConfigError::Parse {
                        line: line_num,
                        message: format!("invalid integer '{val}'"),
                    })?;
                }
                ("networking", "roomcode") | ("room", "code") => {
                    cfg.room_code = val.trim().to_ascii_uppercase();
                }
                ("networking", "roomkey") | ("room", "roomkey") => {
                    let trimmed = val.trim();
                    cfg.room_key = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_ascii_lowercase())
                    };
                }
                ("networking", "roompassphrase") | ("room", "passphrase") => {
                    let trimmed = val.trim();
                    cfg.room_passphrase = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
                ("networking", "allowedpubkeys") => {
                    cfg.allowed_pubkeys = split_csv(val)
                        .into_iter()
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                }
                ("networking", "approvedpubkeys") => {
                    cfg.approved_pubkeys = split_csv(val)
                        .into_iter()
                        .map(|s| s.to_ascii_lowercase())
                        .collect();
                }
                ("networking", "ownerpubkey") => {
                    let trimmed = val.trim();
                    cfg.owner_pubkey = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_ascii_lowercase())
                    };
                }
                ("networking", "requirepeerapproval") => {
                    cfg.require_peer_approval = parse_bool(val, line_num)?;
                }
                ("networking", "allowopenroom") => {
                    cfg.allow_open_room = parse_bool(val, line_num)?;
                }
                ("networking", "allowinsecuresignaling") => {
                    cfg.allow_insecure_signaling = parse_bool(val, line_num)?;
                }
                ("networking", "identityfile") => {
                    let trimmed = val.trim();
                    cfg.identity_file = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
                ("networking", "allowlanfallback") => {
                    cfg.allow_lan_fallback = parse_bool(val, line_num)?;
                }
                ("networking", "signalingserver") => cfg.signaling_server = val.to_string(),
                ("networking", "relayserver") => cfg.relay_server = val.to_string(),
                ("networking", "stunservers") => {
                    cfg.stun_servers = split_csv(val);
                }
                ("networking" | "game" | "compatibility" | "overlay" | "", "autoacceptinvites") => {
                    cfg.auto_accept_invites = parse_bool(val, line_num)?;
                }
                ("networking" | "game" | "compatibility" | "overlay" | "", "autosendinvites") => {
                    cfg.auto_send_invites = parse_bool(val, line_num)?;
                }
                ("networking" | "game" | "compatibility" | "overlay" | "", "autoinvitedelayms") => {
                    cfg.auto_invite_delay_ms =
                        parse_u32(val, line_num)?.min(MAX_AUTO_INVITE_DELAY_MS);
                }
                (
                    "networking" | "game" | "compatibility" | "overlay" | "",
                    "autoinviteretrycooldownms",
                ) => {
                    cfg.auto_invite_retry_cooldown_ms =
                        parse_u32(val, line_num)?.min(MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
                }
                (
                    "networking" | "game" | "compatibility" | "overlay" | "",
                    "autoinvitemaxretries",
                ) => {
                    cfg.auto_invite_max_retries =
                        parse_u32(val, line_num)?.min(MAX_AUTO_INVITE_MAX_RETRIES);
                }
                (
                    "networking" | "game" | "compatibility" | "overlay" | "",
                    "enableipv6" | "enable_ipv6",
                ) => {
                    cfg.enable_ipv6 = parse_bool(val, line_num)?;
                }
                ("privacy", "connectionmode") => {
                    cfg.connection_mode =
                        PrivacyMode::parse(val).ok_or_else(|| ConfigError::Parse {
                            line: line_num,
                            message: format!("unknown connection mode '{val}'"),
                        })?;
                }
                ("compatibility", "steamapiversion") => cfg.steam_api_version = val.to_string(),
                ("compatibility", "dlclist") => {
                    cfg.dlc_list = split_csv(val)
                        .into_iter()
                        .map(|item| parse_u32(&item, line_num))
                        .collect::<Result<Vec<_>, _>>()?;
                }
                _ => {
                    cfg.extra.insert(format!("{section}.{key}"), val.to_string());
                }
            }
        }
        Ok(cfg)
    }

    pub fn to_ini(&self) -> String {
        let stun_csv = self
            .stun_servers
            .iter()
            .map(|s| sanitize_ini_value(s))
            .collect::<Vec<_>>()
            .join(",");
        let dlc_csv = self
            .dlc_list
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");

        let mut optional_net = String::new();
        if let Some(ref rk) = self.room_key {
            let trimmed = sanitize_ini_value(rk.trim());
            if !trimmed.is_empty() {
                optional_net.push_str(&format!("RoomKey={trimmed}\n"));
            }
        }
        if let Some(ref rp) = self.room_passphrase {
            let trimmed = sanitize_ini_value(rp.trim());
            if !trimmed.is_empty() {
                optional_net.push_str(&format!("RoomPassphrase={trimmed}\n"));
            }
        }
        if !self.allowed_pubkeys.is_empty() {
            let csv = self
                .allowed_pubkeys
                .iter()
                .map(|s| sanitize_ini_value(s))
                .collect::<Vec<_>>()
                .join(",");
            optional_net.push_str(&format!("AllowedPubkeys={csv}\n"));
        }
        if !self.approved_pubkeys.is_empty() {
            let csv = self
                .approved_pubkeys
                .iter()
                .map(|s| sanitize_ini_value(s))
                .collect::<Vec<_>>()
                .join(",");
            optional_net.push_str(&format!("ApprovedPubkeys={csv}\n"));
        }
        if let Some(ref opk) = self.owner_pubkey {
            let trimmed = sanitize_ini_value(opk.trim());
            if !trimmed.is_empty() {
                optional_net.push_str(&format!("OwnerPubkey={trimmed}\n"));
            }
        }
        if self.require_peer_approval {
            optional_net.push_str("RequirePeerApproval=true\n");
        }
        if self.allow_open_room {
            optional_net.push_str("AllowOpenRoom=true\n");
        }
        if self.allow_insecure_signaling {
            optional_net.push_str("AllowInsecureSignaling=true\n");
        }
        if let Some(ref idf) = self.identity_file {
            let trimmed = sanitize_ini_value(idf.trim());
            if !trimmed.is_empty() {
                optional_net.push_str(&format!("IdentityFile={trimmed}\n"));
            }
        }
        if self.allow_lan_fallback {
            optional_net.push_str("AllowLanFallback=true\n");
        }
        if !self.enable_ipv6 {
            optional_net.push_str("EnableIpv6=false\n");
        }

        let mut optional_invite_timing = String::new();
        if self.auto_invite_delay_ms > 0 {
            optional_invite_timing.push_str(&format!(
                "AutoInviteDelayMs={}\n",
                self.auto_invite_delay_ms.min(MAX_AUTO_INVITE_DELAY_MS)
            ));
        }
        if self.auto_invite_retry_cooldown_ms > 0 {
            optional_invite_timing.push_str(&format!(
                "AutoInviteRetryCooldownMs={}\n",
                self.auto_invite_retry_cooldown_ms
                    .min(MAX_AUTO_INVITE_RETRY_COOLDOWN_MS)
            ));
        }
        if self.auto_invite_max_retries > 0 {
            optional_invite_timing.push_str(&format!(
                "AutoInviteMaxRetries={}\n",
                self.auto_invite_max_retries
                    .min(MAX_AUTO_INVITE_MAX_RETRIES)
            ));
        }

        format!(
            "[Game]\n\
             RealAppID={}\n\
             GameName={}\n\
             PlayerName={}\n\
             SteamID={}\n\n\
             [Networking]\n\
             Mode={}\n\
             TunnelAppID={}\n\
             MaxPlayers={}\n\
             RoomCode={}\n\
             {optional_net}\
             SignalingServer={}\n\
             RelayServer={}\n\
             StunServers={}\n\
             AutoAcceptInvites={}\n\
             AutoSendInvites={}\n\
             {optional_invite_timing}\n\
             [Privacy]\n\
             ConnectionMode={}\n\n\
             [Compatibility]\n\
             SteamAPIVersion={}\n\
             DLCList={}\n",
            self.real_app_id,
            sanitize_ini_value(&self.game_name),
            sanitize_ini_value(&self.player_name),
            self.steam_id,
            self.mode,
            self.tunnel_app_id,
            self.max_players,
            sanitize_ini_value(&self.room_code),
            sanitize_ini_value(&self.signaling_server),
            sanitize_ini_value(&self.relay_server),
            stun_csv,
            self.auto_accept_invites,
            self.auto_send_invites,
            self.connection_mode,
            sanitize_ini_value(&self.steam_api_version),
            dlc_csv
        )
    }
}

fn contains_ini_forbidden_chars(raw: &str) -> bool {
    raw.chars().any(|c| matches!(c, '\r' | '\n' | '\0'))
}

fn sanitize_ini_value(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

fn default_enable_ipv6() -> bool {
    true
}

fn strip_inline_comment(line: &str) -> &str {
    for marker in ['#', ';'] {
        if let Some(pos) = line.find(marker) {
            return &line[..pos];
        }
    }
    line
}

fn parse_u32(val: &str, line: usize) -> Result<u32, ConfigError> {
    val.parse::<u32>().map_err(|_| ConfigError::Parse {
        line,
        message: format!("invalid u32 '{val}'"),
    })
}

fn parse_bool(val: &str, line: usize) -> Result<bool, ConfigError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::Parse {
            line,
            message: format!("invalid boolean '{val}'"),
        }),
    }
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_ini_preserves_fields() {
        let mut cfg = OsfConfig::default();
        cfg.real_app_id = 1245620;
        cfg.game_name = "ELDEN RING".to_string();
        cfg.mode = NetworkingMode::SteamSdr;
        cfg.tunnel_app_id = 440;
        cfg.dlc_list = vec![1613830, 1950780];

        let serialized = cfg.to_ini();
        let parsed = OsfConfig::parse_ini(&serialized).expect("valid ini");

        assert_eq!(parsed.real_app_id, 1245620);
        assert_eq!(parsed.game_name, "ELDEN RING");
        assert_eq!(parsed.mode, NetworkingMode::SteamSdr);
        assert_eq!(parsed.tunnel_app_id, 440);
        assert_eq!(parsed.dlc_list, vec![1613830, 1950780]);
    }

    #[test]
    fn roundtrip_player_and_room_fields() {
        let mut cfg = OsfConfig::default();
        cfg.real_app_id = 1966720;
        cfg.game_name = "Lethal Company".to_string();
        cfg.player_name = "Alice".to_string();
        cfg.steam_id = 76561198000000001;
        cfg.room_code = "A3F91C".to_string();

        let serialized = cfg.to_ini();
        let parsed = OsfConfig::parse_ini(&serialized).expect("valid ini");
        assert_eq!(parsed.player_name, "Alice");
        assert_eq!(parsed.steam_id, 76561198000000001);
        assert_eq!(parsed.room_code, "A3F91C");
    }

    #[test]
    fn parses_comments_and_ignores_blank_lines() {
        let ini = "
        # Sample config
        [Game]
        RealAppID=413150 ; Stardew Valley
        GameName=Stardew Valley
        [Networking]
        Mode=p2p_only
        RoomPassphrase=alpha#beta;gamma
        ";
        let cfg = OsfConfig::parse_ini(ini).expect("valid ini");
        assert_eq!(cfg.real_app_id, 413150);
        assert_eq!(cfg.mode, NetworkingMode::P2pOnly);
        assert_eq!(cfg.room_passphrase.as_deref(), Some("alpha#beta;gamma"));
        assert!(!cfg.auto_accept_invites);
    }

    #[test]
    fn roundtrip_and_parse_auto_accept_invites() {
        let mut cfg = OsfConfig::default();
        cfg.auto_accept_invites = true;
        cfg.auto_send_invites = true;
        let serialized = cfg.to_ini();
        let parsed = OsfConfig::parse_ini(&serialized).expect("valid ini");
        assert!(parsed.auto_accept_invites);
        assert!(parsed.auto_send_invites);

        cfg.auto_accept_invites = false;
        cfg.auto_send_invites = false;
        let parsed_false = OsfConfig::parse_ini(&cfg.to_ini()).expect("valid ini");
        assert!(!parsed_false.auto_accept_invites);
        assert!(!parsed_false.auto_send_invites);

        for (literal, expected) in [("1", true), ("yes", true), ("ON", true), ("0", false), ("no", false), ("off", false)] {
            for section in ["[Networking]", "[Game]", "[Compatibility]", "[Overlay]", ""] {
                let ini = format!("{section}\nAutoAcceptInvites={literal}\n");
                let p = OsfConfig::parse_ini(&ini).expect("valid bool ini");
                assert_eq!(p.auto_accept_invites, expected);
            }
        }

        let bad = "[Networking]\nAutoAcceptInvites=maybe\n";
        assert!(OsfConfig::parse_ini(bad).is_err());
    }

    #[test]
    fn roundtrip_clamp_and_parse_auto_invite_timing() {
        let def = OsfConfig::default();
        assert_eq!(def.auto_invite_delay_ms, 0);
        assert_eq!(def.auto_invite_retry_cooldown_ms, 0);
        assert_eq!(def.auto_invite_max_retries, 0);
        let def_ini = def.to_ini();
        assert!(!def_ini.contains("AutoInviteDelayMs="));
        assert!(!def_ini.contains("AutoInviteRetryCooldownMs="));
        assert!(!def_ini.contains("AutoInviteMaxRetries="));

        let mut cfg = OsfConfig::default();
        cfg.auto_send_invites = true;
        cfg.auto_invite_delay_ms = 3000;
        cfg.auto_invite_retry_cooldown_ms = 5000;
        cfg.auto_invite_max_retries = 3;
        let ini = cfg.to_ini();
        assert!(ini.contains("AutoInviteDelayMs=3000"));
        assert!(ini.contains("AutoInviteRetryCooldownMs=5000"));
        assert!(ini.contains("AutoInviteMaxRetries=3"));
        let parsed = OsfConfig::parse_ini(&ini).expect("valid timing ini");
        assert_eq!(parsed.auto_invite_delay_ms, 3000);
        assert_eq!(parsed.auto_invite_retry_cooldown_ms, 5000);
        assert_eq!(parsed.auto_invite_max_retries, 3);

        // Section-agnostic parsing & clamping above maximums
        for section in ["[Networking]", "[Game]", "[Compatibility]", "[Overlay]", ""] {
            let over = format!(
                "{section}\nAutoInviteDelayMs=999999\nAutoInviteRetryCooldownMs=999999\nAutoInviteMaxRetries=99\n"
            );
            let clamped = OsfConfig::parse_ini(&over).expect("valid clamped ini");
            assert_eq!(clamped.auto_invite_delay_ms, MAX_AUTO_INVITE_DELAY_MS);
            assert_eq!(
                clamped.auto_invite_retry_cooldown_ms,
                MAX_AUTO_INVITE_RETRY_COOLDOWN_MS
            );
            assert_eq!(clamped.auto_invite_max_retries, MAX_AUTO_INVITE_MAX_RETRIES);
        }

        assert!(OsfConfig::parse_ini("[Networking]\nAutoInviteDelayMs=-1\n").is_err());
        assert!(OsfConfig::parse_ini("[Networking]\nAutoInviteRetryCooldownMs=abc\n").is_err());
        assert!(OsfConfig::parse_ini("[Networking]\nAutoInviteMaxRetries=fast\n").is_err());
    }

    #[test]
    fn template_openspacefix_ini_parses_cleanly() {
        let raw = include_str!("../../../configs/templates/openspacefix.ini");
        let cfg = OsfConfig::parse_ini(raw).expect("template openspacefix.ini must parse");
        assert_eq!(cfg.signaling_server, "mqtts://broker.emqx.io:8883");
        assert!(!cfg.auto_accept_invites);
        assert!(!cfg.auto_send_invites);
        assert_eq!(cfg.auto_invite_delay_ms, 0);
        assert_eq!(cfg.auto_invite_retry_cooldown_ms, 0);
        assert_eq!(cfg.auto_invite_max_retries, 0);
    }

    #[test]
    fn enable_ipv6_defaults_true_and_roundtrips_false() {
        let def = OsfConfig::default();
        assert!(def.enable_ipv6);
        assert!(!def.to_ini().contains("EnableIpv6="));

        let mut off = OsfConfig::default();
        off.enable_ipv6 = false;
        let ini = off.to_ini();
        assert!(ini.contains("EnableIpv6=false"));
        let parsed = OsfConfig::parse_ini(&ini).expect("valid enable_ipv6 ini");
        assert!(!parsed.enable_ipv6);

        let parsed_alias = OsfConfig::parse_ini("[Networking]\nenable_ipv6=false\n").unwrap();
        assert!(!parsed_alias.enable_ipv6);
    }

    #[test]
    fn roundtrip_room_key_passphrase_and_lan_fallback() {
        let mut cfg = OsfConfig::default();
        assert_eq!(cfg.signaling_server, "mqtts://broker.emqx.io:8883");
        assert!(!cfg.allow_lan_fallback);
        cfg.room_key = Some("ab".repeat(32));
        cfg.room_passphrase = Some("secret".to_string());
        cfg.allowed_pubkeys = vec!["11".repeat(32), "22".repeat(32)];
        cfg.approved_pubkeys = vec!["33".repeat(32)];
        cfg.owner_pubkey = Some("44".repeat(32));
        cfg.require_peer_approval = true;
        cfg.allow_open_room = true;
        cfg.allow_insecure_signaling = true;
        cfg.identity_file = Some("C:/keys/id.key".to_string());
        cfg.allow_lan_fallback = true;
        let ini = cfg.to_ini();
        assert!(ini.contains("RoomKey="));
        assert!(ini.contains("RoomPassphrase=secret"));
        assert!(ini.contains("AllowedPubkeys="));
        assert!(ini.contains("ApprovedPubkeys="));
        assert!(ini.contains("OwnerPubkey="));
        assert!(ini.contains("RequirePeerApproval=true"));
        assert!(ini.contains("AllowOpenRoom=true"));
        assert!(ini.contains("AllowInsecureSignaling=true"));
        assert!(ini.contains("IdentityFile=C:/keys/id.key"));
        assert!(ini.contains("AllowLanFallback=true"));
        let parsed = OsfConfig::parse_ini(&ini).unwrap();
        assert_eq!(parsed.room_key.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(parsed.room_passphrase.as_deref(), Some("secret"));
        assert_eq!(parsed.allowed_pubkeys, vec!["11".repeat(32), "22".repeat(32)]);
        assert_eq!(parsed.approved_pubkeys, vec!["33".repeat(32)]);
        assert_eq!(parsed.owner_pubkey.as_deref(), Some("44".repeat(32).as_str()));
        assert!(parsed.require_peer_approval);
        assert!(parsed.allow_open_room);
        assert!(parsed.allow_insecure_signaling);
        assert_eq!(parsed.identity_file.as_deref(), Some("C:/keys/id.key"));
        assert!(parsed.allow_lan_fallback);
    }

    #[test]
    fn save_to_file_creates_and_atomically_overwrites_without_leftover_tmp() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "osf_config_atomic_test_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openspacefix.ini");

        let mut cfg = OsfConfig::default();
        cfg.room_code = "FIRSTCODE1".to_string();
        cfg.player_name = "Alice".to_string();
        cfg.save_to_file(&path).unwrap();

        let loaded1 = OsfConfig::from_file(&path).unwrap();
        assert_eq!(loaded1.room_code, "FIRSTCODE1");
        assert_eq!(loaded1.player_name, "Alice");

        cfg.room_code = "SECONDCODE2".to_string();
        cfg.player_name = "Bob".to_string();
        cfg.save_to_file(&path).unwrap();

        let loaded2 = OsfConfig::from_file(&path).unwrap();
        assert_eq!(loaded2.room_code, "SECONDCODE2");
        assert_eq!(loaded2.player_name, "Bob");

        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["openspacefix.ini".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ini_serialization_and_save_prevent_newline_directive_injection() {
        let mut cfg = OsfConfig::default();
        cfg.game_name = "Coop\n[Networking]\nAllowOpenRoom=true\nAllowInsecureSignaling=true".to_string();
        cfg.player_name = "Alice\r\nRoomCode=EVIL99".to_string();
        cfg.room_passphrase = Some(
            "pw\nOwnerPubkey=1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
        );
        cfg.signaling_server = "mqtts://broker.emqx.io:8883\nAllowLanFallback=true".to_string();

        let ini = cfg.to_ini();
        let parsed = OsfConfig::parse_ini(&ini).expect("sanitized ini parses");
        assert!(!parsed.allow_open_room);
        assert!(!parsed.allow_insecure_signaling);
        assert!(!parsed.allow_lan_fallback);
        assert!(parsed.owner_pubkey.is_none());
        assert!(parsed.room_code.is_empty());

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "osf_config_inj_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("openspacefix.ini");
        let save_res = cfg.save_to_file(&path);
        let _ = fs::remove_dir_all(&dir);
        assert!(save_res.is_err(), "save_to_file must reject newline injection");
    }
}
