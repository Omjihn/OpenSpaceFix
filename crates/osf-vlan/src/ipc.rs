//! Local IPC protocol and transports for unprivileged `osf-gui` / `openspacefix`
//! communication with the privileged `osf-vlan` service or `CAP_NET_ADMIN` helper.
//!
//! Security model:
//! - Over-the-wire IPC uses newline-delimited JSON bounded to `MAX_IPC_LINE_BYTES`.
//! - Never accepts an arbitrary filesystem `identity_path`; the unprivileged client
//!   reads its own key and passes the 32-byte Ed25519 seed in memory (`identity_seed_hex`),
//!   which the daemon zeroizes on drop.
//! - On Windows, the Named Pipe server sets an explicit protected SDDL
//!   (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`) and `reject_remote_clients(true)`.
//! - On disconnect / EOF, all sessions owned by that client connection are immediately
//!   stopped so TUN adapters and scoped firewall rules tear down automatically.

use crate::approval::{VlanControlCommand, VlanEvent};
use crate::crypto::{parse_pubkey_hex, EncryptionMode, NodeIdentity, RoomSecurityConfig};
use crate::device::{has_tun_privileges, is_allowed_ipc_vlan_subnet, is_safe_adapter_name};
use crate::engine::{
    run_vlan_session_with_channels, VlanSessionConfig, VlanStats, VlanStatsSnapshot,
    VlanTransportMode,
};
use crate::bridge::{AcceptedBridgeRoute, LanBridgeConfig};
use crate::presets::VlanFilterConfig;
use anyhow::{anyhow, bail, Context, Result};
use osf_core::rendezvous::normalize_room_code;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tracing::{debug, info, warn};
use zeroize::Zeroize;

pub const IPC_PROTOCOL_VERSION: u32 = 4;
pub const MAX_IPC_LINE_BYTES: usize = 256 * 1024;
pub const MAX_CONCURRENT_IPC_SESSIONS: usize = 16;
pub const MAX_CONCURRENT_IPC_CONNECTIONS: usize = 32;
pub const MAX_SESSIONS_PER_IPC_CONNECTION: usize = 4;
const IPC_OUT_CHANNEL_CAP: usize = 256;
pub const WINDOWS_PIPE_NAME: &str = r"\\.\pipe\OpenSpaceFix-VLAN-v1";
pub const LINUX_SYSTEM_SOCKET_PATH: &str = "/run/openspacefix/vlan.sock";

#[derive(Clone, Serialize, Deserialize)]
pub struct IpcSecurityConfig {
    pub passphrase: Option<String>,
    #[serde(default)]
    pub allowed_pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub approved_pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub co_host_pubkeys_hex: Vec<String>,
    #[serde(default)]
    pub expected_owner_pubkey_hex: Option<String>,
    #[serde(default)]
    pub require_manual_approval: bool,
    #[serde(default)]
    pub explicit_auto_approve_requested: bool,
    #[serde(default)]
    pub encryption: EncryptionMode,
    #[serde(default)]
    pub identity_seed_hex: Option<String>,
}

impl Drop for IpcSecurityConfig {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.passphrase {
            p.zeroize();
        }
        if let Some(ref mut s) = self.identity_seed_hex {
            s.zeroize();
        }
    }
}

impl std::fmt::Debug for IpcSecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcSecurityConfig")
            .field("has_passphrase", &self.passphrase.is_some())
            .field("allowed_pubkeys_count", &self.allowed_pubkeys_hex.len())
            .field("approved_pubkeys_count", &self.approved_pubkeys_hex.len())
            .field("co_host_pubkeys_count", &self.co_host_pubkeys_hex.len())
            .field("has_expected_owner", &self.expected_owner_pubkey_hex.is_some())
            .field("require_manual_approval", &self.require_manual_approval)
            .field("encryption", &self.encryption)
            .field("has_identity_seed", &self.identity_seed_hex.is_some())
            .finish()
    }
}

impl IpcSecurityConfig {
    pub fn from_room_security(
        sec: &RoomSecurityConfig,
        identity_override: Option<&NodeIdentity>,
    ) -> Self {
        let eff_identity = identity_override.or(sec.identity_override.as_ref());
        Self {
            passphrase: sec.passphrase.clone(),
            allowed_pubkeys_hex: sec.allowed_pubkeys.iter().map(hex::encode).collect(),
            approved_pubkeys_hex: sec.approved_pubkeys.iter().map(hex::encode).collect(),
            co_host_pubkeys_hex: sec.co_host_pubkeys.iter().map(hex::encode).collect(),
            expected_owner_pubkey_hex: sec.expected_owner_pubkey.as_ref().map(hex::encode),
            require_manual_approval: sec.require_manual_approval,
            explicit_auto_approve_requested: sec.explicit_auto_approve_requested,
            encryption: sec.encryption,
            identity_seed_hex: eff_identity.map(NodeIdentity::secret_seed_hex),
        }
    }

    pub fn to_room_security(&self) -> Result<RoomSecurityConfig> {
        let mut allowed_pubkeys = Vec::with_capacity(self.allowed_pubkeys_hex.len());
        for raw in &self.allowed_pubkeys_hex {
            allowed_pubkeys.push(parse_pubkey_hex(raw)?);
        }
        let mut approved_pubkeys = Vec::with_capacity(self.approved_pubkeys_hex.len());
        for raw in &self.approved_pubkeys_hex {
            let pk = parse_pubkey_hex(raw)?;
            if !approved_pubkeys.contains(&pk) {
                approved_pubkeys.push(pk);
            }
        }
        let mut co_host_pubkeys = Vec::with_capacity(self.co_host_pubkeys_hex.len());
        for raw in &self.co_host_pubkeys_hex {
            let pk = parse_pubkey_hex(raw)?;
            if !co_host_pubkeys.contains(&pk) {
                co_host_pubkeys.push(pk);
            }
        }
        let expected_owner_pubkey = match self.expected_owner_pubkey_hex.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(parse_pubkey_hex(raw)?),
            _ => None,
        };
        let identity_override = match self.identity_seed_hex.as_deref() {
            Some(raw) if !raw.trim().is_empty() => {
                let mut bytes = hex::decode(raw.trim())
                    .context("invalid identity_seed_hex in IPC security config")?;
                if bytes.len() != 32 {
                    bytes.zeroize();
                    bail!("identity_seed_hex must decode to exactly 32 bytes");
                }
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&bytes);
                bytes.zeroize();
                let id = NodeIdentity::from_secret_bytes(seed);
                seed.zeroize();
                Some(id)
            }
            // Never allow an IPC client to fall back to the privileged daemon's persistent key.
            _ => Some(NodeIdentity::generate()),
        };
        let sec = RoomSecurityConfig {
            passphrase: self.passphrase.clone(),
            allowed_pubkeys,
            approved_pubkeys,
            co_host_pubkeys,
            expected_owner_pubkey,
            require_manual_approval: self.require_manual_approval,
            explicit_auto_approve_requested: self.explicit_auto_approve_requested,
            encryption: self.encryption,
            identity_path: None,
            identity_override,
        };
        sec.validate()?;
        Ok(sec)
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcSessionStartConfig {
    pub room_code: String,
    pub signal_addr: Option<SocketAddr>,
    #[serde(default)]
    pub signal_url: Option<String>,
    pub mqtt_signal: Option<String>,
    pub relay_addr: Option<SocketAddr>,
    pub stun_server: Option<String>,
    pub player_name: String,
    pub peer_id_override: Option<String>,
    pub adapter_name: String,
    pub mtu: u16,
    pub transport_mode: VlanTransportMode,
    #[serde(default)]
    pub allow_insecure_signaling: bool,
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
    pub filter: VlanFilterConfig,
    #[serde(default)]
    pub bridge: LanBridgeConfig,
    #[serde(default)]
    pub accepted_bridge_routes: Vec<AcceptedBridgeRoute>,
    pub security: IpcSecurityConfig,
}

impl IpcSessionStartConfig {
    pub fn from_session(
        cfg: &VlanSessionConfig,
        filter: &VlanFilterConfig,
        identity_override: Option<&NodeIdentity>,
    ) -> Self {
        Self {
            room_code: cfg.room_code.clone(),
            signal_addr: cfg.signal_addr,
            signal_url: cfg.signal_url.clone(),
            mqtt_signal: cfg.mqtt_signal.clone(),
            relay_addr: cfg.relay_addr,
            stun_server: cfg.stun_server.clone(),
            player_name: cfg.player_name.clone(),
            peer_id_override: cfg.peer_id_override.clone(),
            adapter_name: cfg.adapter_name.clone(),
            mtu: cfg.mtu,
            transport_mode: cfg.transport_mode,
            allow_insecure_signaling: cfg.allow_insecure_signaling,
            enable_ipv6: cfg.enable_ipv6,
            filter: filter.clone(),
            bridge: cfg.bridge.clone(),
            accepted_bridge_routes: cfg.accepted_bridge_routes.clone(),
            security: IpcSecurityConfig::from_room_security(&cfg.security, identity_override),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcControlCommand {
    ApprovePeer {
        pubkey_hex: String,
        add_to_allowlist: bool,
    },
    RejectPeer {
        pubkey_hex: String,
    },
    SetCoHosts {
        co_hosts_hex: Vec<String>,
    },
}

impl IpcControlCommand {
    pub fn from_control(cmd: &VlanControlCommand) -> Option<Self> {
        match cmd {
            VlanControlCommand::ApprovePeer {
                pubkey,
                add_to_allowlist,
            } => Some(Self::ApprovePeer {
                pubkey_hex: hex::encode(pubkey),
                add_to_allowlist: *add_to_allowlist,
            }),
            VlanControlCommand::RejectPeer { pubkey } => Some(Self::RejectPeer {
                pubkey_hex: hex::encode(pubkey),
            }),
            VlanControlCommand::SetCoHosts { co_hosts } => Some(Self::SetCoHosts {
                co_hosts_hex: co_hosts.iter().map(hex::encode).collect(),
            }),
            VlanControlCommand::UpdateFilter(_)
            | VlanControlCommand::UpdateBridge(_)
            | VlanControlCommand::UpdateAcceptedBridgeRoutes(_) => None,
        }
    }

    pub fn into_control(self) -> Result<VlanControlCommand> {
        match self {
            Self::ApprovePeer {
                pubkey_hex,
                add_to_allowlist,
            } => Ok(VlanControlCommand::ApprovePeer {
                pubkey: parse_pubkey_hex(&pubkey_hex)?,
                add_to_allowlist,
            }),
            Self::RejectPeer { pubkey_hex } => Ok(VlanControlCommand::RejectPeer {
                pubkey: parse_pubkey_hex(&pubkey_hex)?,
            }),
            Self::SetCoHosts { co_hosts_hex } => {
                let mut co_hosts = Vec::with_capacity(co_hosts_hex.len());
                for raw in co_hosts_hex {
                    let pk = parse_pubkey_hex(&raw)?;
                    if !co_hosts.contains(&pk) {
                        co_hosts.push(pk);
                    }
                }
                Ok(VlanControlCommand::SetCoHosts { co_hosts })
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    StartSession {
        session_id: String,
        config: IpcSessionStartConfig,
    },
    StopSession {
        session_id: String,
    },
    UpdateFilter {
        session_id: String,
        filter: VlanFilterConfig,
    },
    UpdateBridge {
        session_id: String,
        bridge: LanBridgeConfig,
    },
    UpdateAcceptedBridgeRoutes {
        session_id: String,
        routes: Vec<AcceptedBridgeRoute>,
    },
    Control {
        session_id: String,
        command: IpcControlCommand,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IpcMessage {
    Pong {
        protocol_version: u32,
        app_version: String,
        pid: u32,
        active_sessions: usize,
        elevated: bool,
    },
    SessionStarted {
        session_id: String,
    },
    Stats {
        session_id: String,
        snapshot: VlanStatsSnapshot,
    },
    Event {
        session_id: String,
        event: VlanEvent,
    },
    SessionStopped {
        session_id: String,
        error: Option<String>,
    },
    Error {
        session_id: Option<String>,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcPongInfo {
    pub protocol_version: u32,
    pub app_version: String,
    pub pid: u32,
    pub active_sessions: usize,
    pub elevated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlanIpcEndpoint {
    #[cfg(target_os = "windows")]
    NamedPipe(String),
    #[cfg(unix)]
    UnixSocket(PathBuf),
    StdioHelper(PathBuf),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IpcServerPolicy {
    /// When false (default), unprivileged IPC callers cannot install OS-wide RFC1918 split-tunnel routes.
    pub allow_split_tunnel_routes: bool,
}

pub(crate) fn is_allowed_ipc_remote_ip(ip: std::net::IpAddr) -> bool {
    // Allow loopback (127.0.0.1 / ::1) for local self-hosted relays,
    // while blocking unspecified, multicast, broadcast, and link-local addresses
    // (including IPv4-mapped IPv6 forms like ::ffff:169.254.169.254).
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_unspecified()
                && !v4.is_multicast()
                && !v4.is_link_local()
                && !v4.is_broadcast()
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_allowed_ipc_remote_ip(std::net::IpAddr::V4(v4));
            }
            if v6.is_loopback() {
                return true;
            }
            osf_core::diagnostics::is_valid_p2p_ipv6(v6)
        }
    }
}

fn is_allowed_ipc_remote_addr(addr: SocketAddr) -> bool {
    is_allowed_ipc_remote_ip(addr.ip())
}

fn validate_ipc_endpoint_str(raw: &str, label: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("public")
        || trimmed.eq_ignore_ascii_case("auto")
    {
        return Ok(());
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['?', '/'])
        .next()
        .unwrap_or(without_scheme)
        .trim();
    let host_str = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')
            .map(|(h, _)| h)
            .ok_or_else(|| anyhow!("invalid IPv6 {label} '{trimmed}'"))?
    } else if authority.matches(':').count() == 1 {
        authority.split(':').next().unwrap_or(authority)
    } else {
        authority
    };
    if host_str.is_empty() {
        bail!("invalid {label} '{trimmed}': missing host");
    }
    if let Ok(ip) = host_str.parse::<std::net::IpAddr>() {
        if !is_allowed_ipc_remote_ip(ip) {
            bail!("invalid {label} '{trimmed}': link-local, multicast, broadcast, and unspecified addresses are forbidden over IPC");
        }
    }
    // Also reject any literal IP returned by DNS resolution so link-local/metadata SSRF is blocked.
    if let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host_str, 443u16)) {
        for sa in addrs {
            if !is_allowed_ipc_remote_ip(sa.ip()) {
                bail!("invalid {label} '{trimmed}': resolved to forbidden address {}", sa.ip());
            }
        }
    }
    Ok(())
}

pub fn validate_ipc_session_config(
    cfg: &IpcSessionStartConfig,
) -> Result<(VlanSessionConfig, VlanFilterConfig)> {
    validate_ipc_session_config_with_policy(cfg, IpcServerPolicy::default())
}

pub fn validate_ipc_session_config_with_policy(
    cfg: &IpcSessionStartConfig,
    policy: IpcServerPolicy,
) -> Result<(VlanSessionConfig, VlanFilterConfig)> {
    let room_code = normalize_room_code(&cfg.room_code).map_err(|e| anyhow!(e))?;
    if !is_safe_adapter_name(&cfg.adapter_name)
        || !cfg
            .adapter_name
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("OSF-"))
    {
        bail!(
            "invalid adapter_name '{}': must start with 'OSF-' and contain only ASCII alphanumeric, '-' or '_'",
            cfg.adapter_name
        );
    }
    if let Some(sig) = cfg.signal_addr {
        if !is_allowed_ipc_remote_addr(sig) {
            bail!("invalid signal_addr '{sig}': link-local, multicast, and unspecified addresses are forbidden over IPC");
        }
    }
    if let Some(relay) = cfg.relay_addr {
        if !is_allowed_ipc_remote_addr(relay) {
            bail!("invalid relay_addr '{relay}': link-local, multicast, and unspecified addresses are forbidden over IPC");
        }
    }
    if let Some(ref url) = cfg.signal_url {
        validate_ipc_endpoint_str(url, "signal_url")?;
    }
    if let Some(ref mqtt) = cfg.mqtt_signal {
        validate_ipc_endpoint_str(mqtt, "mqtt_signal")?;
    }
    if let Some(ref stun) = cfg.stun_server {
        validate_ipc_endpoint_str(stun, "stun_server")?;
    }
    if !(576..=9000).contains(&cfg.mtu) {
        bail!("invalid mtu {}: must be in 576..=9000", cfg.mtu);
    }
    if !is_allowed_ipc_vlan_subnet(cfg.filter.subnet_base, cfg.filter.subnet_mask, &room_code) {
        bail!(
            "invalid virtual subnet {}/{}: must be 10.66.0.0/24 or the room's deterministic subnet",
            cfg.filter.subnet_base,
            cfg.filter.subnet_mask
        );
    }
    cfg.filter
        .validate()
        .map_err(|e| anyhow!("invalid VLAN filter: {e}"))?;
    cfg.bridge
        .validate(cfg.filter.subnet_base, cfg.filter.subnet_mask)
        .map_err(|e| anyhow!("invalid LAN bridge config: {e}"))?;
    if cfg.accepted_bridge_routes.len() > crate::bridge::MAX_BRIDGE_RULES {
        bail!(
            "too many accepted bridge routes ({} > max {})",
            cfg.accepted_bridge_routes.len(),
            crate::bridge::MAX_BRIDGE_RULES
        );
    }
    if !policy.allow_split_tunnel_routes && !cfg.accepted_bridge_routes.is_empty() {
        bail!(
            "OS-wide split-tunnel route installation over unprivileged IPC is disabled by default; use mapped virtual ports or start the service with --allow-ipc-split-tunnel"
        );
    }
    for r in &cfg.accepted_bridge_routes {
        r.validate(cfg.filter.subnet_base, cfg.filter.subnet_mask)
            .map_err(|e| anyhow!("invalid accepted bridge route: {e}"))?;
    }
    let security = cfg.security.to_room_security()?;
    if security.encryption == EncryptionMode::Disabled && cfg.mqtt_signal.is_some() {
        bail!("EncryptionMode::Disabled is forbidden with MQTT signaling over IPC");
    }
    let player_name = if cfg.player_name.trim().is_empty() {
        "Player".to_string()
    } else {
        cfg.player_name.trim().chars().take(64).collect()
    };
    let session_cfg = VlanSessionConfig {
        room_code,
        signal_addr: cfg.signal_addr,
        signal_url: cfg.signal_url.clone(),
        mqtt_signal: cfg.mqtt_signal.clone(),
        relay_addr: cfg.relay_addr,
        stun_server: cfg.stun_server.clone(),
        player_name,
        peer_id_override: cfg.peer_id_override.clone(),
        adapter_name: cfg.adapter_name.clone(),
        mtu: cfg.mtu,
        transport_mode: cfg.transport_mode,
        allow_insecure_signaling: cfg.allow_insecure_signaling,
        enable_ipv6: cfg.enable_ipv6,
        security,
        bridge: cfg.bridge.clone(),
        accepted_bridge_routes: cfg.accepted_bridge_routes.clone(),
        enforce_ipc_remote_ip_policy: true,
    };
    Ok((session_cfg, cfg.filter.clone()))
}

pub(crate) async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            let s = String::from_utf8(buf).context("IPC message is not valid UTF-8")?;
            return Ok(Some(s));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > max_bytes {
                bail!("IPC line exceeds maximum size ({max_bytes} bytes)");
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            let s = String::from_utf8(buf).context("IPC message is not valid UTF-8")?;
            return Ok(Some(s));
        }
        if buf.len() + available.len() > max_bytes {
            bail!("IPC line exceeds maximum size ({max_bytes} bytes)");
        }
        buf.extend_from_slice(available);
        let len = available.len();
        reader.consume(len);
    }
}

async fn write_ipc_json<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<()> {
    let mut line = serde_json::to_string(msg)?;
    line.push('\n');
    let res = writer.write_all(line.as_bytes()).await;
    line.zeroize();
    res?;
    writer.flush().await?;
    Ok(())
}

struct ActiveConnSession {
    adapter_name: String,
    stop: Arc<AtomicBool>,
    ctrl_tx: UnboundedSender<VlanControlCommand>,
    filter: Arc<RwLock<VlanFilterConfig>>,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone, Default)]
pub struct SharedIpcServerState {
    pub active_sessions: Arc<AtomicUsize>,
    pub active_adapters: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

struct AdapterReservationGuard {
    key: String,
    registry: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

impl Drop for AdapterReservationGuard {
    fn drop(&mut self) {
        let mut guard = self
            .registry
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.key);
    }
}

/// Runs the server side of a local IPC connection over any async reader/writer pair.
///
/// Extracted over generic streams so the exact same validation, session lifecycle,
/// stats pushing, and disconnect cleanup logic is used by Named Pipes, Unix sockets,
/// `--ipc-stdio`, and in-memory duplex tests.
pub async fn serve_ipc_connection<R, W>(
    reader: R,
    writer: W,
    shutdown: Arc<AtomicBool>,
    global_active_sessions: Arc<AtomicUsize>,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_ipc_connection_with_policy(
        reader,
        writer,
        shutdown,
        global_active_sessions,
        IpcServerPolicy::default(),
    )
    .await
}

pub async fn serve_ipc_connection_with_policy<R, W>(
    reader: R,
    writer: W,
    shutdown: Arc<AtomicBool>,
    global_active_sessions: Arc<AtomicUsize>,
    policy: IpcServerPolicy,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let shared = SharedIpcServerState {
        active_sessions: global_active_sessions,
        active_adapters: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
    };
    serve_ipc_connection_with_shared_state(reader, writer, shutdown, shared, policy).await
}

pub async fn serve_ipc_connection_with_shared_state<R, W>(
    reader: R,
    writer: W,
    shutdown: Arc<AtomicBool>,
    shared: SharedIpcServerState,
    policy: IpcServerPolicy,
) -> Result<()>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let shared_adapters = Arc::clone(&shared.active_adapters);
    let global_active_sessions = shared.active_sessions;
    let mut buf_reader = BufReader::new(reader);
    let (out_tx, mut out_rx) = mpsc::channel::<IpcMessage>(IPC_OUT_CHANNEL_CAP);
    let (writer_err_tx, mut writer_err_rx) = tokio::sync::oneshot::channel::<()>();

    let writer_task = tokio::spawn(async move {
        let mut w = writer;
        while let Some(msg) = out_rx.recv().await {
            if write_ipc_json(&mut w, &msg).await.is_err() {
                let _ = writer_err_tx.send(());
                break;
            }
        }
    });

    let mut sessions: HashMap<String, ActiveConnSession> = HashMap::new();
    let (done_tx, mut done_rx) = mpsc::channel::<String>(MAX_CONCURRENT_IPC_SESSIONS.max(16));
    let mut shutdown_poll = tokio::time::interval(Duration::from_millis(200));

    loop {
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        tokio::select! {
            _ = shutdown_poll.tick() => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
            }
            _ = &mut writer_err_rx => {
                break;
            }
            Some(finished_id) = done_rx.recv() => {
                if let Some(sess) = sessions.remove(&finished_id) {
                    let _ = sess.handle.await;
                }
            }
            line_res = read_bounded_line(&mut buf_reader, MAX_IPC_LINE_BYTES) => {
                match line_res {
                    Ok(None) => break,
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let req: IpcRequest = match serde_json::from_str(trimmed) {
                            Ok(r) => r,
                            Err(e) => {
                                let _ = out_tx.try_send(IpcMessage::Error {
                                    session_id: None,
                                    message: format!("invalid IPC request: {e}"),
                                });
                                continue;
                            }
                        };
                        match req {
                            IpcRequest::Ping => {
                                let _ = out_tx.try_send(IpcMessage::Pong {
                                    protocol_version: IPC_PROTOCOL_VERSION,
                                    app_version: env!("CARGO_PKG_VERSION").to_string(),
                                    pid: std::process::id(),
                                    active_sessions: global_active_sessions.load(Ordering::Relaxed),
                                    elevated: has_tun_privileges(),
                                });
                            }
                            IpcRequest::StartSession { session_id, config } => {
                                if session_id.trim().is_empty() || session_id.len() > 64 {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "invalid session_id".to_string(),
                                    });
                                    continue;
                                }
                                if sessions.contains_key(&session_id) {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "session_id already active on this connection".to_string(),
                                    });
                                    continue;
                                }
                                if sessions.len() >= MAX_SESSIONS_PER_IPC_CONNECTION {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: format!("maximum sessions per IPC connection ({MAX_SESSIONS_PER_IPC_CONNECTION}) reached"),
                                    });
                                    continue;
                                }
                                let (session_cfg, initial_filter) = match validate_ipc_session_config_with_policy(&config, policy) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!("{e:#}"),
                                        });
                                        continue;
                                    }
                                };
                                // Prevent overlapping opens on the same virtual adapter name.
                                // If an older session with this adapter is currently stopping,
                                // wait briefly (up to 2s) for its teardown to complete.
                                if !session_cfg.adapter_name.is_empty() {
                                    let conflict = sessions
                                        .iter()
                                        .find(|(_, s)| {
                                            s.adapter_name
                                                .eq_ignore_ascii_case(&session_cfg.adapter_name)
                                        })
                                        .map(|(k, s)| (k.clone(), s.stop.load(Ordering::Relaxed)));
                                    if let Some((conflict_id, is_stopping)) = conflict {
                                        if !is_stopping {
                                            let _ = out_tx.try_send(IpcMessage::Error {
                                                session_id: Some(session_id),
                                                message: format!(
                                                    "adapter '{}' is already in use by active session '{conflict_id}'",
                                                    session_cfg.adapter_name
                                                ),
                                            });
                                            continue;
                                        }
                                        let deadline = tokio::time::Instant::now()
                                            + Duration::from_secs(2);
                                        while sessions.contains_key(&conflict_id) {
                                            let rem = deadline
                                                .saturating_duration_since(tokio::time::Instant::now());
                                            if rem.is_zero() {
                                                break;
                                            }
                                            match tokio::time::timeout(rem, done_rx.recv()).await {
                                                Ok(Some(finished_id)) => {
                                                    if let Some(done_sess) =
                                                        sessions.remove(&finished_id)
                                                    {
                                                        let _ = done_sess.handle.await;
                                                    }
                                                }
                                                _ => break,
                                            }
                                        }
                                        if sessions.contains_key(&conflict_id) {
                                            let _ = out_tx.try_send(IpcMessage::Error {
                                                session_id: Some(session_id),
                                                message: format!(
                                                    "adapter '{}' is still shutting down from session '{conflict_id}'",
                                                    session_cfg.adapter_name
                                                ),
                                            });
                                            continue;
                                        }
                                    }
                                }
                                let reserved = loop {
                                    let cur = global_active_sessions.load(Ordering::Acquire);
                                    if cur >= MAX_CONCURRENT_IPC_SESSIONS {
                                        break false;
                                    }
                                    if global_active_sessions
                                        .compare_exchange_weak(
                                            cur,
                                            cur + 1,
                                            Ordering::AcqRel,
                                            Ordering::Acquire,
                                        )
                                        .is_ok()
                                    {
                                        break true;
                                    }
                                };
                                if !reserved {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: format!("maximum concurrent VLAN sessions ({MAX_CONCURRENT_IPC_SESSIONS}) reached"),
                                    });
                                    continue;
                                }

                                let adapter_guard = if !session_cfg.adapter_name.is_empty() {
                                    let key = session_cfg.adapter_name.to_ascii_lowercase();
                                    let inserted = shared_adapters
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .insert(key.clone());
                                    if !inserted {
                                        global_active_sessions.fetch_sub(1, Ordering::AcqRel);
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!(
                                                "adapter '{}' is already in use by another active IPC session",
                                                session_cfg.adapter_name
                                            ),
                                        });
                                        continue;
                                    }
                                    Some(AdapterReservationGuard {
                                        key,
                                        registry: Arc::clone(&shared_adapters),
                                    })
                                } else {
                                    None
                                };

                                let stop = Arc::new(AtomicBool::new(false));
                                let stats = Arc::new(VlanStats::default());
                                let filter = Arc::new(RwLock::new(initial_filter));
                                let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
                                let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();

                                let _ = out_tx.send(IpcMessage::SessionStarted {
                                    session_id: session_id.clone(),
                                }).await;

                                let sid_run = session_id.clone();
                                let out_tx_run = out_tx.clone();
                                let stop_run = Arc::clone(&stop);
                                let stats_run = Arc::clone(&stats);
                                let filter_run = Arc::clone(&filter);
                                let global_cnt = Arc::clone(&global_active_sessions);
                                let done_tx_run = done_tx.clone();

                                let adapter_name_stored = session_cfg.adapter_name.clone();
                                let handle = tokio::spawn(async move {
                                    let out_ev = out_tx_run.clone();
                                    let sid_ev = sid_run.clone();
                                    let ev_task = tokio::spawn(async move {
                                        while let Some(event) = ev_rx.recv().await {
                                            if out_ev
                                                .send(IpcMessage::Event {
                                                    session_id: sid_ev.clone(),
                                                    event,
                                                })
                                                .await
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                    });

                                    let out_stats = out_tx_run.clone();
                                    let sid_stats = sid_run.clone();
                                    let stats_poll_ref = Arc::clone(&stats_run);
                                    let stop_stats = Arc::clone(&stop_run);
                                    let stats_task = tokio::spawn(async move {
                                        let mut tick = tokio::time::interval(Duration::from_millis(400));
                                        loop {
                                            tick.tick().await;
                                            let snap = stats_poll_ref.snapshot();
                                            let _ = out_stats.try_send(IpcMessage::Stats {
                                                session_id: sid_stats.clone(),
                                                snapshot: snap,
                                            });
                                            if stop_stats.load(Ordering::Relaxed) {
                                                break;
                                            }
                                        }
                                    });

                                    let run_res = run_vlan_session_with_channels(
                                        session_cfg,
                                        filter_run,
                                        Arc::clone(&stop_run),
                                        Arc::clone(&stats_run),
                                        Some(ctrl_rx),
                                        Some(ev_tx),
                                    )
                                    .await;

                                    stop_run.store(true, Ordering::Relaxed);
                                    stats_task.abort();
                                    let _ = ev_task.await;
                                    // Release adapter reservation only after TUN & firewall guards have dropped,
                                    // and before emitting SessionStopped so immediate retries never collide.
                                    drop(adapter_guard);

                                    let final_snap = stats_run.snapshot();
                                    let _ = out_tx_run.try_send(IpcMessage::Stats {
                                        session_id: sid_run.clone(),
                                        snapshot: final_snap,
                                    });
                                    let error = run_res.err().map(|e| format!("{e:#}"));
                                    let _ = out_tx_run
                                        .send(IpcMessage::SessionStopped {
                                            session_id: sid_run.clone(),
                                            error,
                                        })
                                        .await;

                                    global_cnt.fetch_sub(1, Ordering::Relaxed);
                                    let _ = done_tx_run.send(sid_run).await;
                                });

                                sessions.insert(
                                    session_id,
                                    ActiveConnSession {
                                        adapter_name: adapter_name_stored,
                                        stop,
                                        ctrl_tx,
                                        filter,
                                        handle,
                                    },
                                );
                            }
                            IpcRequest::StopSession { session_id } => {
                                if let Some(sess) = sessions.get(&session_id) {
                                    sess.stop.store(true, Ordering::Relaxed);
                                } else {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "unknown session_id".to_string(),
                                    });
                                }
                            }
                            IpcRequest::UpdateFilter { session_id, filter } => {
                                if let Some(sess) = sessions.get(&session_id) {
                                    let subnet_unchanged = {
                                        let cur = sess.filter.read().unwrap();
                                        filter.subnet_base == cur.subnet_base
                                            && filter.subnet_mask == cur.subnet_mask
                                    };
                                    if !subnet_unchanged {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: "subnet change is forbidden in UpdateFilter".to_string(),
                                        });
                                        continue;
                                    }
                                    if let Err(e) = filter.validate() {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!("invalid VLAN filter: {e}"),
                                        });
                                        continue;
                                    }
                                    *sess.filter.write().unwrap() = filter.clone();
                                    let _ = sess.ctrl_tx.send(VlanControlCommand::UpdateFilter(filter));
                                } else {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "unknown session_id".to_string(),
                                    });
                                }
                            }
                            IpcRequest::UpdateBridge { session_id, bridge } => {
                                if let Some(sess) = sessions.get(&session_id) {
                                    let (base, mask) = {
                                        let cur = sess.filter.read().unwrap();
                                        (cur.subnet_base, cur.subnet_mask)
                                    };
                                    if let Err(e) = bridge.validate(base, mask) {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!("invalid LAN bridge config: {e}"),
                                        });
                                        continue;
                                    }
                                    let _ = sess.ctrl_tx.send(VlanControlCommand::UpdateBridge(bridge));
                                } else {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "unknown session_id".to_string(),
                                    });
                                }
                            }
                            IpcRequest::UpdateAcceptedBridgeRoutes { session_id, routes } => {
                                if let Some(sess) = sessions.get(&session_id) {
                                    if routes.len() > crate::bridge::MAX_BRIDGE_RULES {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!(
                                                "too many accepted bridge routes ({} > max {})",
                                                routes.len(),
                                                crate::bridge::MAX_BRIDGE_RULES
                                            ),
                                        });
                                        continue;
                                    }
                                    if !policy.allow_split_tunnel_routes && !routes.is_empty() {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: "OS-wide split-tunnel route installation over unprivileged IPC is disabled by default; use mapped virtual ports or start the service with --allow-ipc-split-tunnel".to_string(),
                                        });
                                        continue;
                                    }
                                    let (base, mask) = {
                                        let cur = sess.filter.read().unwrap();
                                        (cur.subnet_base, cur.subnet_mask)
                                    };
                                    let mut invalid = None;
                                    for r in &routes {
                                        if let Err(e) = r.validate(base, mask) {
                                            invalid = Some(e);
                                            break;
                                        }
                                    }
                                    if let Some(e) = invalid {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!("invalid accepted bridge route: {e}"),
                                        });
                                        continue;
                                    }
                                    let _ = sess.ctrl_tx.send(
                                        VlanControlCommand::UpdateAcceptedBridgeRoutes(routes),
                                    );
                                } else {
                                    let _ = out_tx.try_send(IpcMessage::Error {
                                        session_id: Some(session_id),
                                        message: "unknown session_id".to_string(),
                                    });
                                }
                            }
                            IpcRequest::Control { session_id, command } => {
                                match command.into_control() {
                                    Ok(ctrl) => {
                                        if let Some(sess) = sessions.get(&session_id) {
                                            let _ = sess.ctrl_tx.send(ctrl);
                                        } else {
                                            let _ = out_tx.try_send(IpcMessage::Error {
                                                session_id: Some(session_id),
                                                message: "unknown session_id".to_string(),
                                            });
                                        }
                                    }
                                    Err(e) => {
                                        let _ = out_tx.try_send(IpcMessage::Error {
                                            session_id: Some(session_id),
                                            message: format!("invalid control command: {e:#}"),
                                        });
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = out_tx.try_send(IpcMessage::Error {
                            session_id: None,
                            message: format!("IPC read error: {e:#}"),
                        });
                        break;
                    }
                }
            }
        }
    }

    // Stop all sessions belonging to this connection so TUN & firewall rules clean up immediately.
    for (_, sess) in &sessions {
        sess.stop.store(true, Ordering::Relaxed);
    }
    for (_, sess) in sessions {
        let _ = tokio::time::timeout(Duration::from_secs(5), sess.handle).await;
    }

    drop(out_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), writer_task).await;
    Ok(())
}

/// Runs newline-JSON IPC over stdin/stdout (used by unprivileged GUI spawning `osf-vlan --ipc-stdio`).
pub async fn run_stdio_ipc_server(shutdown: Arc<AtomicBool>) -> Result<()> {
    run_stdio_ipc_server_with_policy(shutdown, IpcServerPolicy::default()).await
}

pub async fn run_stdio_ipc_server_with_policy(
    shutdown: Arc<AtomicBool>,
    policy: IpcServerPolicy,
) -> Result<()> {
    let shared_state = SharedIpcServerState::default();
    serve_ipc_connection_with_shared_state(
        tokio::io::stdin(),
        tokio::io::stdout(),
        shutdown,
        shared_state,
        policy,
    )
    .await
}

#[cfg(unix)]
pub async fn run_unix_socket_server(
    socket_path: &std::path::Path,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    run_unix_socket_server_with_policy(socket_path, shutdown, IpcServerPolicy::default()).await
}

#[cfg(unix)]
pub async fn run_unix_socket_server_with_policy(
    socket_path: &std::path::Path,
    shutdown: Arc<AtomicBool>,
    policy: IpcServerPolicy,
) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750));
        }
    }
    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)
        .with_context(|| format!("failed to bind IPC Unix socket {}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660))
        .with_context(|| format!("failed to chmod 0660 {}", socket_path.display()))?;
    let sock_meta = std::fs::metadata(socket_path)?;
    let daemon_uid = sock_meta.uid();
    let allowed_gid = sock_meta.gid();
    info!("osf-vlan IPC Unix socket listening at {} (0660, gid={allowed_gid})", socket_path.display());

    let shared_state = SharedIpcServerState::default();
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IPC_CONNECTIONS));
    let mut poll = tokio::time::interval(Duration::from_millis(200));

    while !shutdown.load(Ordering::Relaxed) {
        tokio::select! {
            _ = poll.tick() => {}
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let authorized = match stream.peer_cred() {
                            Ok(cred) => {
                                cred.uid() == 0
                                    || cred.uid() == daemon_uid
                                    || cred.gid() == allowed_gid
                            }
                            Err(_) => false,
                        };
                        if !authorized {
                            warn!("Rejected unauthorized Unix IPC peer");
                            drop(stream);
                            continue;
                        }
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            warn!("IPC connection limit ({MAX_CONCURRENT_IPC_CONNECTIONS}) reached; rejecting client");
                            drop(stream);
                            continue;
                        };
                        let (r, w) = stream.into_split();
                        let sd = Arc::clone(&shutdown);
                        let shared = shared_state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = serve_ipc_connection_with_shared_state(r, w, sd, shared, policy).await;
                        });
                    }
                    Err(e) => {
                        warn!("Unix socket accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    for _ in 0..25 {
        if shared_state.active_sessions.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

#[cfg(target_os = "windows")]
struct SecurityDescriptorGuard {
    sd: *mut std::ffi::c_void,
}

#[cfg(target_os = "windows")]
unsafe impl Send for SecurityDescriptorGuard {}
#[cfg(target_os = "windows")]
unsafe impl Sync for SecurityDescriptorGuard {}

#[cfg(target_os = "windows")]
impl SecurityDescriptorGuard {
    /// Builds a Windows Security Descriptor from an SDDL string and frees it on `Drop`.
    fn from_sddl(sddl: &str) -> Result<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        let wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { sd })
    }
}

#[cfg(target_os = "windows")]
impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.sd as _);
            }
            self.sd = std::ptr::null_mut();
        }
    }
}

#[cfg(target_os = "windows")]
fn create_protected_named_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
    sd_guard: Option<&SecurityDescriptorGuard>,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    if let Some(sd) = sd_guard {
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.sd,
            bInheritHandle: 0,
        };
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                &mut sa as *mut SECURITY_ATTRIBUTES as *mut std::ffi::c_void,
            )
        }
    } else {
        opts.create(pipe_name)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IdleShutdownConfig {
    pub startup_grace: Duration,
    pub post_activity_idle: Duration,
}

#[cfg(target_os = "windows")]
struct ActiveConnGuard(Arc<AtomicUsize>);

#[cfg(target_os = "windows")]
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Protected DACL for the Windows Named Pipe:
/// - `SY` (SYSTEM) & `BA` (Builtin Administrators): Generic All (`GA`)
/// - `IU` (Interactive logged-on users): `0x0012019B` (`FILE_READ_DATA | FILE_WRITE_DATA |
///   FILE_READ_EA | FILE_WRITE_EA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES |
///   READ_CONTROL | SYNCHRONIZE`). We MUST NOT use `GRGW` here because `GENERIC_WRITE`
///   maps to `FILE_CREATE_PIPE_INSTANCE` (`0x0004`), which would let any interactive user
///   squat additional instances of the pipe.
#[cfg(target_os = "windows")]
pub(crate) const WINDOWS_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;IU)";

/// Returns `true` strictly for LocalSystem (`S-1-5-18`) and Builtin Administrators (`S-1-5-32-544`).
#[cfg(any(target_os = "windows", test))]
pub(crate) fn is_trusted_windows_pipe_owner_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    trimmed.eq_ignore_ascii_case("S-1-5-18") || trimmed.eq_ignore_ascii_case("S-1-5-32-544")
}

#[cfg(target_os = "windows")]
fn named_pipe_owner_sid_string(
    client: &tokio::net::windows::named_pipe::NamedPipeClient,
) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    struct LocalPtrGuard(*mut std::ffi::c_void);
    impl Drop for LocalPtrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let rc = unsafe {
        GetSecurityInfo(
            client.as_raw_handle() as _,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    let _sd_guard = LocalPtrGuard(sd);
    if rc != 0 {
        bail!("GetSecurityInfo failed on named pipe (win32 error {rc})");
    }
    if owner_sid.is_null() {
        bail!("named pipe security descriptor returned null owner SID");
    }

    let mut sid_w: windows_sys::core::PWSTR = std::ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_w) };
    let _sid_guard = LocalPtrGuard(sid_w as *mut std::ffi::c_void);
    if ok == 0 || sid_w.is_null() {
        bail!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let mut len = 0usize;
    unsafe {
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(sid_w, len);
        Ok(String::from_utf16_lossy(slice))
    }
}

#[cfg(target_os = "windows")]
fn verify_named_pipe_server_is_trusted(
    client: &tokio::net::windows::named_pipe::NamedPipeClient,
    pipe_name: &str,
) -> Result<()> {
    if !pipe_name.eq_ignore_ascii_case(WINDOWS_PIPE_NAME) {
        return Ok(());
    }
    let owner_sid = named_pipe_owner_sid_string(client).map_err(|e| {
        anyhow!(
            "refusing to trust named pipe '{pipe_name}' (failed to verify server owner SID — possible local pipe squatting): {e:#}"
        )
    })?;
    if !is_trusted_windows_pipe_owner_sid(&owner_sid) {
        bail!(
            "refusing to connect to named pipe '{pipe_name}': untrusted server owner SID '{owner_sid}' (expected SYSTEM or Administrators; possible local pipe squatting)"
        );
    }
    Ok(())
}

/// Runs the Windows Named Pipe IPC server (`\\.\pipe\OpenSpaceFix-VLAN-v1`) with protected SDDL
/// (`SYSTEM` + `Administrators` full, `Interactive Users` RW without `FILE_CREATE_PIPE_INSTANCE`,
/// remote clients rejected).
///
/// When `idle_shutdown` is `Some`, the server automatically stops once no IPC connections or
/// VLAN sessions remain active past `startup_grace` / `post_activity_idle`.
#[cfg(target_os = "windows")]
pub async fn run_windows_named_pipe_server(
    pipe_name: &str,
    shutdown: Arc<AtomicBool>,
    idle_shutdown: Option<IdleShutdownConfig>,
) -> Result<()> {
    run_windows_named_pipe_server_with_policy(
        pipe_name,
        shutdown,
        idle_shutdown,
        IpcServerPolicy::default(),
    )
    .await
}

#[cfg(target_os = "windows")]
pub async fn run_windows_named_pipe_server_with_policy(
    pipe_name: &str,
    shutdown: Arc<AtomicBool>,
    idle_shutdown: Option<IdleShutdownConfig>,
    policy: IpcServerPolicy,
) -> Result<()> {
    run_windows_named_pipe_server_with_sddl(
        pipe_name,
        shutdown,
        idle_shutdown,
        policy,
        Some(WINDOWS_PIPE_SDDL),
    )
    .await
}

#[cfg(target_os = "windows")]
pub(crate) async fn run_windows_named_pipe_server_with_sddl(
    pipe_name: &str,
    shutdown: Arc<AtomicBool>,
    idle_shutdown: Option<IdleShutdownConfig>,
    policy: IpcServerPolicy,
    sddl: Option<&str>,
) -> Result<()> {
    let sd_guard = match sddl {
        Some(s) => Some(SecurityDescriptorGuard::from_sddl(s)?),
        None => None,
    };
    let mut server = create_protected_named_pipe_instance(pipe_name, true, sd_guard.as_ref())
        .with_context(|| format!("failed to create named pipe {pipe_name}"))?;
    info!("osf-vlan IPC Named Pipe listening at {pipe_name}");

    let shared_state = SharedIpcServerState::default();
    let active_connections = Arc::new(AtomicUsize::new(0));
    let mut had_activity = false;
    let mut idle_since: Option<tokio::time::Instant> = Some(tokio::time::Instant::now());
    let mut poll = tokio::time::interval(Duration::from_millis(200));

    while !shutdown.load(Ordering::Relaxed) {
        tokio::select! {
            _ = poll.tick() => {
                if active_connections.load(Ordering::Relaxed) > 0
                    || shared_state.active_sessions.load(Ordering::Relaxed) > 0
                {
                    idle_since = None;
                } else if let Some(cfg) = idle_shutdown {
                    let since = *idle_since.get_or_insert_with(tokio::time::Instant::now);
                    let limit = if had_activity {
                        cfg.post_activity_idle
                    } else {
                        cfg.startup_grace
                    };
                    if since.elapsed() >= limit {
                        info!("osf-vlan service idle with no active sessions; stopping cleanly");
                        break;
                    }
                }
            }
            res = server.connect() => {
                match res {
                    Ok(()) => {
                        had_activity = true;
                        idle_since = None;
                        let connected = server;
                        // Create the next pipe instance immediately before spawning the client handler
                        // so concurrent rooms never hit permanent ERROR_PIPE_BUSY.
                        server = match create_protected_named_pipe_instance(pipe_name, false, sd_guard.as_ref()) {
                            Ok(next) => next,
                            Err(e) => {
                                warn!("Failed to create next named pipe instance: {e}");
                                let (r, w) = tokio::io::split(connected);
                                let sd = Arc::clone(&shutdown);
                                let shared = shared_state.clone();
                                active_connections.fetch_add(1, Ordering::Relaxed);
                                let conn_guard = ActiveConnGuard(Arc::clone(&active_connections));
                                tokio::spawn(async move {
                                    let _guard = conn_guard;
                                    let _ = serve_ipc_connection_with_shared_state(r, w, sd, shared, policy).await;
                                });
                                break;
                            }
                        };
                        let (r, w) = tokio::io::split(connected);
                        let sd = Arc::clone(&shutdown);
                        let shared = shared_state.clone();
                        if active_connections.load(Ordering::Acquire) >= MAX_CONCURRENT_IPC_CONNECTIONS {
                            warn!("Named pipe connection limit ({MAX_CONCURRENT_IPC_CONNECTIONS}) reached; dropping client");
                            drop((r, w));
                            continue;
                        }
                        active_connections.fetch_add(1, Ordering::Relaxed);
                        let conn_guard = ActiveConnGuard(Arc::clone(&active_connections));
                        tokio::spawn(async move {
                            let _guard = conn_guard;
                            let _ = serve_ipc_connection_with_shared_state(r, w, sd, shared, policy).await;
                        });
                    }
                    Err(e) => {
                        warn!("Named pipe accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    for _ in 0..25 {
        if shared_state.active_sessions.load(Ordering::Relaxed) == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
async fn open_named_pipe_client(
    pipe_name: &str,
) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;

    for attempt in 0..12 {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 11 => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

#[cfg(target_os = "windows")]
async fn open_named_pipe_client_or_wake(
    pipe_name: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    match open_named_pipe_client(pipe_name).await {
        Ok(client) => {
            verify_named_pipe_server_is_trusted(&client, pipe_name)?;
            Ok(client)
        }
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && pipe_name.eq_ignore_ascii_case(WINDOWS_PIPE_NAME) =>
        {
            info!("Waking on-demand Windows service '{}'", crate::service::WINDOWS_SERVICE_NAME);
            tokio::task::spawn_blocking(crate::service::wake_windows_service_unprivileged)
                .await
                .map_err(|je| anyhow!("service wake task panicked: {je}"))??;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
            loop {
                match open_named_pipe_client(pipe_name).await {
                    Ok(client) => {
                        verify_named_pipe_server_is_trusted(&client, pipe_name)?;
                        return Ok(client);
                    }
                    Err(err) if tokio::time::Instant::now() < deadline => {
                        if err.kind() == std::io::ErrorKind::NotFound || err.raw_os_error() == Some(231) {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                        return Err(err)
                            .with_context(|| format!("failed to connect to osf-vlan service ({pipe_name})"));
                    }
                    Err(err) => {
                        return Err(err).with_context(|| {
                            format!("timed out waiting for osf-vlan service ({pipe_name})")
                        });
                    }
                }
            }
        }
        Err(e) => Err(e)
            .with_context(|| format!("failed to connect to osf-vlan service ({pipe_name})")),
    }
}

pub async fn ping_ipc_endpoint(
    endpoint: &VlanIpcEndpoint,
    timeout: Duration,
) -> Result<IpcPongInfo> {
    tokio::time::timeout(timeout, async move {
        match endpoint {
            #[cfg(target_os = "windows")]
            VlanIpcEndpoint::NamedPipe(pipe_name) => {
                let client = open_named_pipe_client(pipe_name)
                    .await
                    .with_context(|| format!("failed to connect to named pipe {pipe_name}"))?;
                verify_named_pipe_server_is_trusted(&client, pipe_name)?;
                let (r, w) = tokio::io::split(client);
                ping_over_streams(r, w).await
            }
            #[cfg(unix)]
            VlanIpcEndpoint::UnixSocket(path) => {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .with_context(|| format!("failed to connect to socket {}", path.display()))?;
                let (r, w) = stream.into_split();
                ping_over_streams(r, w).await
            }
            VlanIpcEndpoint::StdioHelper(bin_path) => {
                let mut child_cmd = tokio::process::Command::new(bin_path);
                child_cmd
                    .arg("--ipc-stdio")
                    .env_clear();
                for var in ["HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "RUST_LOG", "SystemRoot", "APPDATA"] {
                    if let Some(val) = std::env::var_os(var) {
                        child_cmd.env(var, val);
                    }
                }
                let mut child = child_cmd
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true)
                    .spawn()
                    .with_context(|| format!("failed to spawn {}", bin_path.display()))?;
                let stdout = child.stdout.take().ok_or_else(|| anyhow!("missing helper stdout"))?;
                let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing helper stdin"))?;
                let res = ping_over_streams(stdout, stdin).await;
                let _ = child.kill().await;
                res
            }
        }
    })
    .await
    .map_err(|_| anyhow!("IPC ping timed out"))?
}

async fn ping_over_streams<R, W>(reader: R, mut writer: W) -> Result<IpcPongInfo>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    write_ipc_json(&mut writer, &IpcRequest::Ping).await?;
    let mut br = BufReader::new(reader);
    let line = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
        .await?
        .ok_or_else(|| anyhow!("IPC closed before Pong response"))?;
    let msg: IpcMessage = serde_json::from_str(line.trim())?;
    match msg {
        IpcMessage::Pong {
            protocol_version,
            app_version,
            pid,
            active_sessions,
            elevated,
        } => Ok(IpcPongInfo {
            protocol_version,
            app_version,
            pid,
            active_sessions,
            elevated,
        }),
        IpcMessage::Error { message, .. } => Err(anyhow!("IPC error: {message}")),
        other => Err(anyhow!("unexpected IPC response to Ping: {other:?}")),
    }
}

/// Runs a live Virtual LAN session over IPC with the exact same `stop` / `stats` /
/// `ctrl_rx` / `event_tx` contract as `run_vlan_session_with_channels`.
pub async fn run_vlan_session_via_ipc(
    endpoint: VlanIpcEndpoint,
    session_id: String,
    start_cfg: IpcSessionStartConfig,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
) -> Result<()> {
    stats.clear_session_endpoints();
    stats.running.store(true, Ordering::Relaxed);
    *stats.last_error.lock().unwrap() = None;

    let res = match endpoint {
        #[cfg(target_os = "windows")]
        VlanIpcEndpoint::NamedPipe(pipe_name) => {
            let client = open_named_pipe_client_or_wake(&pipe_name).await?;
            let (r, w) = tokio::io::split(client);
            run_ipc_client_loop(r, w, session_id, start_cfg, stop, Arc::clone(&stats), ctrl_rx, event_tx).await
        }
        #[cfg(unix)]
        VlanIpcEndpoint::UnixSocket(path) => {
            let stream = tokio::net::UnixStream::connect(&path)
                .await
                .with_context(|| format!("failed to connect to osf-vlan socket {}", path.display()))?;
            let (r, w) = stream.into_split();
            run_ipc_client_loop(r, w, session_id, start_cfg, stop, Arc::clone(&stats), ctrl_rx, event_tx).await
        }
        VlanIpcEndpoint::StdioHelper(bin_path) => {
            let mut cmd = tokio::process::Command::new(&bin_path);
            cmd.arg("--ipc-stdio").env_clear();
            for var in ["HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "RUST_LOG", "SystemRoot", "APPDATA"] {
                if let Some(val) = std::env::var_os(var) {
                    cmd.env(var, val);
                }
            }
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .kill_on_drop(true);
            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed to spawn helper {}", bin_path.display()))?;
            let stdout = child.stdout.take().ok_or_else(|| anyhow!("missing helper stdout"))?;
            let stdin = child.stdin.take().ok_or_else(|| anyhow!("missing helper stdin"))?;
            let loop_res = run_ipc_client_loop(
                stdout,
                stdin,
                session_id,
                start_cfg,
                stop,
                Arc::clone(&stats),
                ctrl_rx,
                event_tx,
            )
            .await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            let _ = child.kill().await;
            loop_res
        }
    };

    if let Err(ref err) = res {
        *stats.last_error.lock().unwrap() = Some(format!("{err:#}"));
    }
    stats.clear_session_endpoints();
    stats.signaling_connected.store(false, Ordering::Relaxed);
    stats.has_relay.store(false, Ordering::Relaxed);
    stats.running.store(false, Ordering::Relaxed);
    res
}

#[allow(clippy::too_many_arguments)]
async fn run_ipc_client_loop<R, W>(
    reader: R,
    mut writer: W,
    session_id: String,
    start_cfg: IpcSessionStartConfig,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    mut ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut br = BufReader::new(reader);

    write_ipc_json(&mut writer, &IpcRequest::Ping).await?;
    let ping_line = tokio::time::timeout(
        Duration::from_secs(3),
        read_bounded_line(&mut br, MAX_IPC_LINE_BYTES),
    )
    .await
    .map_err(|_| anyhow!("IPC version handshake timed out"))??
    .ok_or_else(|| anyhow!("IPC server closed connection during version handshake"))?;
    let ping_msg: IpcMessage = serde_json::from_str(ping_line.trim())
        .context("failed to parse IPC Ping response")?;
    match ping_msg {
        IpcMessage::Pong {
            protocol_version,
            app_version,
            ..
        } => {
            if protocol_version != IPC_PROTOCOL_VERSION {
                bail!(
                    "Installed osf-vlan service (v{app_version}, IPC v{protocol_version}) is outdated; client requires IPC v{IPC_PROTOCOL_VERSION}. Update the service in CONFIG -> [UPDATE SERVICE...]."
                );
            }
        }
        IpcMessage::Error { message, .. } => bail!("IPC error: {message}"),
        other => bail!("unexpected IPC response during handshake: {other:?}"),
    }

    write_ipc_json(
        &mut writer,
        &IpcRequest::StartSession {
            session_id: session_id.clone(),
            config: start_cfg,
        },
    )
    .await?;

    let mut stop_tick = tokio::time::interval(Duration::from_millis(150));
    let mut stop_sent = false;
    let mut stop_deadline: Option<tokio::time::Instant> = None;

    loop {
        if stop.load(Ordering::Relaxed) && !stop_sent {
            stop_sent = true;
            stop_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(3));
            let _ = write_ipc_json(
                &mut writer,
                &IpcRequest::StopSession {
                    session_id: session_id.clone(),
                },
            )
            .await;
        }
        if let Some(dl) = stop_deadline {
            if tokio::time::Instant::now() >= dl {
                debug!("IPC StopSession timed out; closing client stream");
                return Ok(());
            }
        }

        tokio::select! {
            _ = stop_tick.tick() => {}
            cmd_opt = async {
                match ctrl_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<VlanControlCommand>>().await,
                }
            } => {
                match cmd_opt {
                    Some(VlanControlCommand::UpdateFilter(filter)) => {
                        let _ = write_ipc_json(
                            &mut writer,
                            &IpcRequest::UpdateFilter {
                                session_id: session_id.clone(),
                                filter,
                            },
                        ).await;
                    }
                    Some(VlanControlCommand::UpdateBridge(bridge)) => {
                        let _ = write_ipc_json(
                            &mut writer,
                            &IpcRequest::UpdateBridge {
                                session_id: session_id.clone(),
                                bridge,
                            },
                        )
                        .await;
                    }
                    Some(VlanControlCommand::UpdateAcceptedBridgeRoutes(routes)) => {
                        let _ = write_ipc_json(
                            &mut writer,
                            &IpcRequest::UpdateAcceptedBridgeRoutes {
                                session_id: session_id.clone(),
                                routes,
                            },
                        )
                        .await;
                    }
                    Some(cmd) => {
                        if let Some(ipc_cmd) = IpcControlCommand::from_control(&cmd) {
                            let _ = write_ipc_json(
                                &mut writer,
                                &IpcRequest::Control {
                                    session_id: session_id.clone(),
                                    command: ipc_cmd,
                                },
                            ).await;
                        }
                    }
                    None => {
                        ctrl_rx = None;
                    }
                }
            }
            line_res = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES) => {
                match line_res? {
                    None => {
                        if stop_sent || stop.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                        bail!("IPC connection to osf-vlan service closed unexpectedly");
                    }
                    Some(line) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let msg: IpcMessage = serde_json::from_str(trimmed)
                            .context("invalid JSON message from osf-vlan service")?;
                        match msg {
                            IpcMessage::SessionStarted { .. } => {}
                            IpcMessage::Stats { session_id: sid, snapshot } if sid == session_id => {
                                stats.apply_snapshot(snapshot);
                            }
                            IpcMessage::Event { session_id: sid, event } if sid == session_id => {
                                if let Some(ref tx) = event_tx {
                                    let _ = tx.send(event);
                                }
                            }
                            IpcMessage::SessionStopped { session_id: sid, error } if sid == session_id => {
                                if let Some(err) = error {
                                    if !stop_sent && !stop.load(Ordering::Relaxed) {
                                        bail!("{err}");
                                    }
                                }
                                return Ok(());
                            }
                            IpcMessage::Error { session_id: sid, message }
                                if sid.is_none() || sid.as_deref() == Some(session_id.as_str()) =>
                            {
                                bail!("{message}");
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presets::VlanPreset;
    use std::net::Ipv4Addr;

    #[test]
    fn ipc_security_config_roundtrips_seed_in_memory_without_identity_path() {
        let id = NodeIdentity::generate();
        let peer_id = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            passphrase: Some("secret-vault".to_string()),
            allowed_pubkeys: vec![id.public_key_bytes()],
            approved_pubkeys: vec![peer_id.public_key_bytes()],
            co_host_pubkeys: vec![id.public_key_bytes()],
            expected_owner_pubkey: Some(id.public_key_bytes()),
            require_manual_approval: true,
            explicit_auto_approve_requested: false,
            encryption: EncryptionMode::Required,
            identity_path: Some(PathBuf::from("/should/not/be/sent")),
            identity_override: None,
        };
        let ipc_sec = IpcSecurityConfig::from_room_security(&sec, Some(&id));
        let json = serde_json::to_string(&ipc_sec).unwrap();
        assert!(!json.contains("identity_path"));
        assert!(json.contains("identity_seed_hex"));

        let decoded: IpcSecurityConfig = serde_json::from_str(&json).unwrap();
        let restored = decoded.to_room_security().unwrap();
        assert!(restored.identity_path.is_none());
        assert_eq!(restored.approved_pubkeys, vec![peer_id.public_key_bytes()]);
        let restored_id = restored.identity_override.expect("has identity_override");
        assert_eq!(restored_id.public_key_bytes(), id.public_key_bytes());

        let approve_cmd = IpcControlCommand::from_control(&VlanControlCommand::ApprovePeer {
            pubkey: peer_id.public_key_bytes(),
            add_to_allowlist: true,
        })
        .unwrap();
        let approve_json = serde_json::to_string(&approve_cmd).unwrap();
        let approve_back: IpcControlCommand = serde_json::from_str(&approve_json).unwrap();
        match approve_back.into_control().unwrap() {
            VlanControlCommand::ApprovePeer {
                pubkey,
                add_to_allowlist,
            } => {
                assert_eq!(pubkey, peer_id.public_key_bytes());
                assert!(add_to_allowlist);
            }
            other => panic!("unexpected control command: {other:?}"),
        }

        let reject_cmd = IpcControlCommand::from_control(&VlanControlCommand::RejectPeer {
            pubkey: peer_id.public_key_bytes(),
        })
        .unwrap();
        let reject_json = serde_json::to_string(&reject_cmd).unwrap();
        let reject_back: IpcControlCommand = serde_json::from_str(&reject_json).unwrap();
        match reject_back.into_control().unwrap() {
            VlanControlCommand::RejectPeer { pubkey } => {
                assert_eq!(pubkey, peer_id.public_key_bytes());
            }
            other => panic!("unexpected control command: {other:?}"),
        }
    }

    #[test]
    fn validate_ipc_session_config_rejects_unsafe_adapter_and_non_private_subnet() {
        let base = IpcSessionStartConfig {
            room_code: "A3F91C".to_string(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: Some("public".to_string()),
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-VLAN".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        assert!(validate_ipc_session_config(&base).is_ok());

        let mut bad_adapter = base.clone();
        bad_adapter.adapter_name = "OSF';calc".to_string();
        assert!(validate_ipc_session_config(&bad_adapter).is_err());

        let mut bad_subnet = base.clone();
        bad_subnet.filter.subnet_base = Ipv4Addr::new(127, 0, 0, 0);
        assert!(validate_ipc_session_config(&bad_subnet).is_err());

        let mut bad_mtu = base;
        bad_mtu.mtu = 128;
        assert!(validate_ipc_session_config(&bad_mtu).is_err());
    }

    #[tokio::test]
    async fn ipc_duplex_ping_and_validation_rejection_roundtrip() {
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server_stream);
        let (cr, cw) = tokio::io::split(client_stream);
        let shutdown = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));

        let srv = tokio::spawn(serve_ipc_connection(sr, sw, Arc::clone(&shutdown), active));

        let mut cw = cw;
        let mut br = BufReader::new(cr);
        write_ipc_json(&mut cw, &IpcRequest::Ping).await.unwrap();
        let line = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let msg: IpcMessage = serde_json::from_str(&line).unwrap();
        match msg {
            IpcMessage::Pong {
                protocol_version, ..
            } => assert_eq!(protocol_version, IPC_PROTOCOL_VERSION),
            other => panic!("expected Pong, got {other:?}"),
        }

        // Send a malicious StartSession with unsafe adapter name and verify daemon rejects it
        let bad_cfg = IpcSessionStartConfig {
            room_code: "A3F91C".to_string(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: None,
            relay_addr: None,
            stun_server: None,
            player_name: "Mallory".to_string(),
            peer_id_override: None,
            adapter_name: "OSF;rm -rf /".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::with_preset(VlanPreset::GeneralLan),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        write_ipc_json(
            &mut cw,
            &IpcRequest::StartSession {
                session_id: "s1".to_string(),
                config: bad_cfg,
            },
        )
        .await
        .unwrap();
        let err_line = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let err_msg: IpcMessage = serde_json::from_str(&err_line).unwrap();
        assert!(matches!(err_msg, IpcMessage::Error { .. }));

        // Oversized line check
        let huge = format!("{{\"type\":\"ping\",\"pad\":\"{}\"}}\n", "a".repeat(MAX_IPC_LINE_BYTES + 10));
        let _ = cw.write_all(huge.as_bytes()).await;
        let _ = cw.flush().await;

        shutdown.store(true, Ordering::Relaxed);
        drop(cw);
        drop(br);
        let _ = srv.await;
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_named_pipe_sddl_and_ping_roundtrip() {
        let pipe_name = format!(
            r"\\.\pipe\OpenSpaceFix-VLAN-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let srv_pipe = pipe_name.clone();
        let srv_sd = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            run_windows_named_pipe_server(&srv_pipe, srv_sd, None)
                .await
                .unwrap();
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let pong = ping_ipc_endpoint(
            &VlanIpcEndpoint::NamedPipe(pipe_name),
            Duration::from_secs(2),
        )
        .await
        .expect("unprivileged named pipe ping succeeds");
        assert_eq!(pong.protocol_version, IPC_PROTOCOL_VERSION);
        assert_eq!(pong.pid, std::process::id());

        shutdown.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn windows_named_pipe_idle_auto_shutdown() {
        let pipe_name = format!(
            r"\\.\pipe\OpenSpaceFix-VLAN-idle-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let srv_pipe = pipe_name.clone();
        let srv_sd = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            run_windows_named_pipe_server_with_sddl(
                &srv_pipe,
                srv_sd,
                Some(IdleShutdownConfig {
                    startup_grace: Duration::from_secs(5),
                    post_activity_idle: Duration::from_millis(200),
                }),
                IpcServerPolicy::default(),
                None,
            )
            .await
            .unwrap();
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let after_ping = std::time::Instant::now();
        let pong = ping_ipc_endpoint(
            &VlanIpcEndpoint::NamedPipe(pipe_name),
            Duration::from_secs(2),
        )
        .await
        .expect("named pipe responds before idle timeout");
        assert_eq!(pong.protocol_version, IPC_PROTOCOL_VERSION);

        tokio::time::timeout(Duration::from_secs(3), srv)
            .await
            .expect("pipe server auto-stopped after idle timeout")
            .unwrap();
        assert!(
            after_ping.elapsed() >= Duration::from_millis(150),
            "pipe server exited prematurely instead of waiting for post_activity_idle"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_sddl_and_ping_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "osf_vlan_ipc_test_{}_{}.sock",
            std::process::id(),
            rand::random::<u32>()
        ));
        let shutdown = Arc::new(AtomicBool::new(false));
        let srv_path = sock_path.clone();
        let srv_sd = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            run_unix_socket_server(&srv_path, srv_sd).await.unwrap();
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let pong = ping_ipc_endpoint(
            &VlanIpcEndpoint::UnixSocket(sock_path.clone()),
            Duration::from_secs(2),
        )
        .await
        .expect("unix socket ping succeeds");
        assert_eq!(pong.protocol_version, IPC_PROTOCOL_VERSION);

        shutdown.store(true, Ordering::Relaxed);
        let _ = srv.await;
        let _ = std::fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn client_loop_rejects_outdated_ipc_protocol_version() {
        let (client_stream, server_stream) = tokio::io::duplex(4096);
        let (cr, cw) = tokio::io::split(client_stream);
        let (sr, mut sw) = tokio::io::split(server_stream);

        let srv = tokio::spawn(async move {
            let mut br = BufReader::new(sr);
            let mut line = String::new();
            let n = br.read_line(&mut line).await.unwrap();
            assert!(n > 0);
            let req: IpcRequest = serde_json::from_str(line.trim()).unwrap();
            assert!(matches!(req, IpcRequest::Ping));
            write_ipc_json(
                &mut sw,
                &IpcMessage::Pong {
                    protocol_version: 1,
                    app_version: "0.1.0-old".to_string(),
                    pid: 4242,
                    active_sessions: 0,
                    elevated: true,
                },
            )
            .await
            .unwrap();
        });

        let start_cfg = IpcSessionStartConfig {
            room_code: "A3F91C".to_string(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: Some("public".to_string()),
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-VLAN".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stats = Arc::new(VlanStats::default());
        let err = run_ipc_client_loop(
            cr,
            cw,
            "sess-1".to_string(),
            start_cfg,
            stop,
            stats,
            None,
            None,
        )
        .await
        .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("outdated"), "unexpected err: {msg}");
        assert!(msg.contains("IPC v1"), "unexpected err: {msg}");
        assert!(msg.contains("[UPDATE SERVICE...]"), "unexpected err: {msg}");
        srv.await.unwrap();
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_pipe_sddl_parses_and_excludes_create_pipe_instance() {
        assert!(!WINDOWS_PIPE_SDDL.contains("GRGW"));
        assert!(!WINDOWS_PIPE_SDDL.contains("GW;;;IU"));
        assert!(WINDOWS_PIPE_SDDL.contains("(A;;0x0012019b;;;IU)"));
        let _guard = SecurityDescriptorGuard::from_sddl(WINDOWS_PIPE_SDDL)
            .expect("WINDOWS_PIPE_SDDL must parse cleanly");
    }

    #[tokio::test]
    async fn read_bounded_line_rejects_oversized_input() {
        let oversized = format!("{}\n", "x".repeat(64));
        let mut cursor = BufReader::new(std::io::Cursor::new(oversized.into_bytes()));
        let err = read_bounded_line(&mut cursor, 32).await.unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"));

        let ok_data = b"{\"ok\":true}\n".to_vec();
        let mut cursor = BufReader::new(std::io::Cursor::new(ok_data));
        let line = read_bounded_line(&mut cursor, 32).await.unwrap().unwrap();
        assert_eq!(line, "{\"ok\":true}");
    }

    #[test]
    fn ipc_validation_enforces_osf_prefix_and_remote_addr_policy() {
        let mut cfg = IpcSessionStartConfig {
            room_code: "A3F91C".to_string(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: Some("public".to_string()),
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "Ethernet0".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        assert!(validate_ipc_session_config(&cfg).is_err());
        cfg.adapter_name = "OSF-Test".to_string();
        assert!(validate_ipc_session_config(&cfg).is_ok());

        assert!(is_allowed_ipc_remote_addr("127.0.0.1:4000".parse().unwrap()));
        assert!(is_allowed_ipc_remote_addr("[::1]:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("169.254.169.254:80".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("0.0.0.0:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("224.0.0.1:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[fe80::1]:4000".parse().unwrap()));
        // IPv4-mapped IPv6 forms must enforce the same IPv4 block rules.
        assert!(!is_allowed_ipc_remote_addr("[::ffff:169.254.169.254]:80".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[::ffff:0.0.0.0]:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[::ffff:255.255.255.255]:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[::ffff:224.0.0.1]:4000".parse().unwrap()));
        assert!(is_allowed_ipc_remote_addr("[::ffff:127.0.0.1]:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[64:ff9b::a9fe:a9fe]:80".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[64:ff9b:1::7f00:1]:80".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[2002:a9fe:a9fe::1]:80".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[2001:0::1]:4000".parse().unwrap()));
        assert!(!is_allowed_ipc_remote_addr("[2001:db8::1]:4000".parse().unwrap()));
        assert!(is_allowed_ipc_remote_addr("[2606:4700::1]:443".parse().unwrap()));
        assert!(is_allowed_ipc_remote_addr("[fd00::1]:4000".parse().unwrap()));

        // Accepted split-tunnel routes are disabled by default over IPC and capped when opted in.
        let mut route_cfg = cfg.clone();
        route_cfg.accepted_bridge_routes = vec![crate::bridge::AcceptedBridgeRoute {
            bridge_pubkey_hex: hex::encode([0x11u8; 32]),
            target_cidr: crate::bridge::Ipv4Cidr::parse_str("192.168.10.0/24").unwrap(),
        }];
        assert!(validate_ipc_session_config(&route_cfg).is_err());
        assert!(validate_ipc_session_config_with_policy(
            &route_cfg,
            IpcServerPolicy {
                allow_split_tunnel_routes: true,
            }
        )
        .is_ok());
        route_cfg.accepted_bridge_routes = (0..=crate::bridge::MAX_BRIDGE_RULES)
            .map(|i| crate::bridge::AcceptedBridgeRoute {
                bridge_pubkey_hex: hex::encode([0x11u8; 32]),
                target_cidr: crate::bridge::Ipv4Cidr::parse_str(&format!("192.168.{i}.0/24"))
                    .unwrap(),
            })
            .collect();
        assert!(validate_ipc_session_config_with_policy(
            &route_cfg,
            IpcServerPolicy {
                allow_split_tunnel_routes: true,
            }
        )
        .is_err());

        // Omitting identity_seed_hex must generate a fresh ephemeral identity (not None).
        let mut sec = IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None);
        sec.identity_seed_hex = None;
        let r1 = sec.to_room_security().unwrap();
        let r2 = sec.to_room_security().unwrap();
        let id1 = r1.identity_override.expect("ephemeral identity 1");
        let id2 = r2.identity_override.expect("ephemeral identity 2");
        assert_ne!(id1.public_key_bytes(), id2.public_key_bytes());
    }

    #[test]
    fn validate_ipc_session_config_restricts_subnets_urls_and_adapter_len() {
        let mut cfg = IpcSessionStartConfig {
            room_code: "IPCSUBNET2026".to_string(),
            signal_addr: None,
            signal_url: Some("tcp://169.254.169.254:80?insecure=1".to_string()),
            mqtt_signal: None,
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-Test".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        // Link-local SSRF URL rejected
        assert!(validate_ipc_session_config(&cfg).is_err());

        // Arbitrary corporate RFC1918 /24 rejected
        cfg.signal_url = None;
        cfg.filter.subnet_base = std::net::Ipv4Addr::new(192, 168, 1, 0);
        assert!(validate_ipc_session_config(&cfg).is_err());
        cfg.filter.subnet_base = std::net::Ipv4Addr::new(10, 0, 0, 0);
        assert!(validate_ipc_session_config(&cfg).is_err());

        // Default 10.66.0.0/24 and deterministic room subnet accepted
        cfg.filter.subnet_base = crate::transport::DEFAULT_SUBNET_BASE;
        assert!(validate_ipc_session_config(&cfg).is_ok());
        cfg.filter.subnet_base = crate::transport::deterministic_subnet_for_room("IPCSUBNET2026");
        assert!(validate_ipc_session_config(&cfg).is_ok());

        // Overlong adapter name rejected
        cfg.adapter_name = format!("OSF-{}", "A".repeat(40));
        assert!(validate_ipc_session_config(&cfg).is_err());
    }

    #[test]
    fn validate_ipc_session_config_validates_firewall_ruleset() {
        use crate::presets::{
            BuiltinFirewallTemplate, FirewallRule, FirewallRuleSet, PeerScope, PortRange,
            RuleDirection, RuleProtocol, MAX_FIREWALL_RULES,
        };
        let mut cfg = IpcSessionStartConfig {
            room_code: "IPCRULES2026".to_string(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: Some("public".to_string()),
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-Test".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::with_preset(VlanPreset::RuleSet(
                BuiltinFirewallTemplate::Ollama.to_rule_set(),
            )),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        assert!(validate_ipc_session_config(&cfg).is_ok());

        // Invalid port 0 rejected
        cfg.filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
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
        assert!(validate_ipc_session_config(&cfg).is_err());

        // External VirtualIp rejected
        cfg.filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
            rules: vec![FirewallRule {
                label: "ext".to_string(),
                enabled: true,
                direction: RuleDirection::Both,
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(8080),
                scope: PeerScope::VirtualIp {
                    ip: std::net::Ipv4Addr::new(8, 8, 8, 8),
                },
            }],
            ..Default::default()
        }));
        assert!(validate_ipc_session_config(&cfg).is_err());

        // Too many rules rejected
        cfg.filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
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
        assert!(validate_ipc_session_config(&cfg).is_err());
    }

    #[tokio::test]
    async fn serve_ipc_update_filter_accepts_valid_ruleset_and_rejects_invalid() {
        use crate::presets::{
            BuiltinFirewallTemplate, FirewallRule, FirewallRuleSet, PeerScope, PortRange,
            RuleDirection, RuleProtocol,
        };
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (sr, sw) = tokio::io::split(server_stream);
        let (cr, mut cw) = tokio::io::split(client_stream);
        let shutdown = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(serve_ipc_connection(sr, sw, shutdown.clone(), active));

        let mut br = BufReader::new(cr);
        // Start a session that exits immediately when StopSession is sent
        // by using a nonexistent loopback signaling port (fails fast, never hits the public Internet).
        let start_cfg = IpcSessionStartConfig {
            room_code: "IPCLIVE2026".to_string(),
            signal_addr: Some("127.0.0.1:1".parse().unwrap()),
            signal_url: None,
            mqtt_signal: None,
            relay_addr: None,
            stun_server: None,
            player_name: "Alice".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-Test".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig::from_room_security(&RoomSecurityConfig::default(), None),
        };
        write_ipc_json(
            &mut cw,
            &IpcRequest::StartSession {
                session_id: "s1".to_string(),
                config: start_cfg,
            },
        )
        .await
        .unwrap();
        let started = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let started_msg: IpcMessage = serde_json::from_str(&started).unwrap();
        assert!(matches!(started_msg, IpcMessage::SessionStarted { .. }));

        // Invalid UpdateFilter (port 0) must return IpcMessage::Error
        let bad_filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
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
        write_ipc_json(
            &mut cw,
            &IpcRequest::UpdateFilter {
                session_id: "s1".to_string(),
                filter: bad_filter,
            },
        )
        .await
        .unwrap();
        let mut saw_error = false;
        let mut session_stopped = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_bounded_line(&mut br, MAX_IPC_LINE_BYTES),
            )
            .await
            .expect("timed out waiting for invalid UpdateFilter error")
            .unwrap()
            .unwrap();
            let msg: IpcMessage = serde_json::from_str(&line).unwrap();
            match msg {
                IpcMessage::Error { message, .. } => {
                    assert!(
                        message.contains("invalid VLAN filter"),
                        "unexpected err: {message}"
                    );
                    saw_error = true;
                    break;
                }
                IpcMessage::SessionStopped { .. } => {
                    // Session already exited before UpdateFilter was processed; test validation directly.
                    session_stopped = true;
                    assert!(VlanFilterConfig::with_preset(VlanPreset::RuleSet(FirewallRuleSet {
                        rules: vec![FirewallRule {
                            label: "bad".to_string(),
                            enabled: true,
                            direction: RuleDirection::Both,
                            protocol: RuleProtocol::Tcp,
                            port_range: PortRange::single(0),
                            scope: PeerScope::AnyPeer,
                        }],
                        ..Default::default()
                    }))
                    .validate()
                    .is_err());
                    saw_error = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_error, "expected IpcMessage::Error for invalid UpdateFilter");

        // Valid UpdateFilter should be accepted without error
        let good_filter = VlanFilterConfig::with_preset(VlanPreset::RuleSet(
            BuiltinFirewallTemplate::Jellyfin.to_rule_set(),
        ));
        if session_stopped {
            assert!(good_filter.validate().is_ok());
        } else {
            write_ipc_json(
                &mut cw,
                &IpcRequest::UpdateFilter {
                    session_id: "s1".to_string(),
                    filter: good_filter.clone(),
                },
            )
            .await
            .unwrap();
            write_ipc_json(&mut cw, &IpcRequest::Ping).await.unwrap();
            let mut saw_pong = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while tokio::time::Instant::now() < deadline {
                let line = tokio::time::timeout(
                    Duration::from_secs(2),
                    read_bounded_line(&mut br, MAX_IPC_LINE_BYTES),
                )
                .await
                .expect("timed out waiting for Pong")
                .unwrap()
                .unwrap();
                let msg: IpcMessage = serde_json::from_str(&line).unwrap();
                match msg {
                    IpcMessage::SessionStopped { .. } => {
                        session_stopped = true;
                        assert!(good_filter.validate().is_ok());
                    }
                    IpcMessage::Error { message, .. } => {
                        if session_stopped && message == "unknown session_id" {
                            // Valid fallback: session exited right before UpdateFilter arrived.
                        } else {
                            panic!("unexpected error for valid UpdateFilter: {message}");
                        }
                    }
                    IpcMessage::Pong { .. } => {
                        saw_pong = true;
                        break;
                    }
                    _ => {}
                }
            }
            assert!(saw_pong, "expected Pong after valid UpdateFilter");
        }

        // Invalid UpdateBridge (127.0.0.1 without virtual_port) must return IpcMessage::Error
        let bad_bridge = LanBridgeConfig {
            enabled: true,
            rules: vec![crate::bridge::LanBridgeRule {
                label: "bad".to_string(),
                enabled: true,
                target_cidr: crate::bridge::Ipv4Cidr::host(std::net::Ipv4Addr::LOCALHOST),
                protocol: crate::presets::RuleProtocol::Tcp,
                port_range: crate::presets::PortRange::single(11434),
                virtual_port: None,
                allowed_peer: crate::bridge::BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        assert!(bad_bridge
            .validate(
                crate::transport::DEFAULT_SUBNET_BASE,
                std::net::Ipv4Addr::new(255, 255, 255, 0)
            )
            .is_err());

        // Invalid accepted route (127.0.0.1) must fail validation
        assert!(AcceptedBridgeRoute {
            bridge_pubkey_hex: crate::crypto::NodeIdentity::generate().public_key_hex(),
            target_cidr: crate::bridge::Ipv4Cidr::host(std::net::Ipv4Addr::LOCALHOST),
        }
        .validate(
            crate::transport::DEFAULT_SUBNET_BASE,
            std::net::Ipv4Addr::new(255, 255, 255, 0)
        )
        .is_err());

        shutdown.store(true, Ordering::Relaxed);
        drop(cw);
        drop(br);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    }

    #[tokio::test]
    async fn unknown_session_id_returns_ipc_error() {
        let (cr, sw) = tokio::io::duplex(16 * 1024);
        let (sr, mut cw) = tokio::io::duplex(16 * 1024);
        let shutdown = Arc::new(AtomicBool::new(false));
        let global_active = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(serve_ipc_connection(
            sr,
            sw,
            Arc::clone(&shutdown),
            global_active,
        ));
        let mut br = BufReader::new(cr);

        write_ipc_json(
            &mut cw,
            &IpcRequest::StopSession {
                session_id: "ghost_1".to_string(),
            },
        )
        .await
        .unwrap();
        let line = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let msg: IpcMessage = serde_json::from_str(&line).unwrap();
        assert!(
            matches!(msg, IpcMessage::Error { ref session_id, ref message } if session_id.as_deref() == Some("ghost_1") && message.contains("unknown session_id")),
            "expected unknown session_id error, got: {msg:?}"
        );

        shutdown.store(true, Ordering::Relaxed);
        drop(cw);
        drop(br);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    }

    #[tokio::test]
    async fn duplicate_active_adapter_name_is_rejected() {
        let (cr, sw) = tokio::io::duplex(64 * 1024);
        let (sr, mut cw) = tokio::io::duplex(64 * 1024);
        let shutdown = Arc::new(AtomicBool::new(false));
        let global_active = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(serve_ipc_connection(
            sr,
            sw,
            Arc::clone(&shutdown),
            global_active,
        ));
        let mut br = BufReader::new(cr);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sig_addr = listener.local_addr().unwrap();
        let _keepalive_srv = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                conns.push(sock);
            }
        });

        let make_cfg = |room: &str| IpcSessionStartConfig {
            room_code: room.to_string(),
            signal_addr: Some(sig_addr),
            signal_url: None,
            mqtt_signal: None,
            relay_addr: None,
            stun_server: None,
            player_name: "Test".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-DUPTEST".to_string(),
            mtu: 1340,
            transport_mode: crate::VlanTransportMode::Auto,
            allow_insecure_signaling: true,
            enable_ipv6: false,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig {
                passphrase: Some("pw-dup-test".to_string()),
                allowed_pubkeys_hex: Vec::new(),
                approved_pubkeys_hex: Vec::new(),
                co_host_pubkeys_hex: Vec::new(),
                expected_owner_pubkey_hex: None,
                require_manual_approval: false,
                explicit_auto_approve_requested: true,
                encryption: crate::crypto::EncryptionMode::Required,
                identity_seed_hex: None,
            },
        };

        write_ipc_json(
            &mut cw,
            &IpcRequest::StartSession {
                session_id: "s_first".to_string(),
                config: make_cfg("DUPROOM1"),
            },
        )
        .await
        .unwrap();
        let line1 = read_bounded_line(&mut br, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let m1: IpcMessage = serde_json::from_str(&line1).unwrap();
        assert!(matches!(m1, IpcMessage::SessionStarted { .. }), "got {m1:?}");

        write_ipc_json(
            &mut cw,
            &IpcRequest::StartSession {
                session_id: "s_second".to_string(),
                config: make_cfg("DUPROOM2"),
            },
        )
        .await
        .unwrap();

        let mut saw_dup_err = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_bounded_line(&mut br, MAX_IPC_LINE_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let msg: IpcMessage = serde_json::from_str(&line).unwrap();
            if let IpcMessage::Error {
                session_id: Some(ref sid),
                ref message,
            } = msg
            {
                if sid == "s_second" && message.contains("already in use") {
                    saw_dup_err = true;
                    break;
                }
            }
        }
        assert!(saw_dup_err, "expected duplicate adapter_name error");

        shutdown.store(true, Ordering::Relaxed);
        drop(cw);
        drop(br);
        let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    }

    #[tokio::test]
    async fn cross_connection_duplicate_adapter_name_is_rejected() {
        let shared = SharedIpcServerState::default();
        let shutdown = Arc::new(AtomicBool::new(false));

        let (cr1, sw1) = tokio::io::duplex(64 * 1024);
        let (sr1, mut cw1) = tokio::io::duplex(64 * 1024);
        let srv1 = tokio::spawn(serve_ipc_connection_with_shared_state(
            sr1,
            sw1,
            Arc::clone(&shutdown),
            shared.clone(),
            IpcServerPolicy::default(),
        ));
        let mut br1 = BufReader::new(cr1);

        let (cr2, sw2) = tokio::io::duplex(64 * 1024);
        let (sr2, mut cw2) = tokio::io::duplex(64 * 1024);
        let srv2 = tokio::spawn(serve_ipc_connection_with_shared_state(
            sr2,
            sw2,
            Arc::clone(&shutdown),
            shared.clone(),
            IpcServerPolicy::default(),
        ));
        let mut br2 = BufReader::new(cr2);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sig_addr = listener.local_addr().unwrap();
        let _keepalive_srv = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                conns.push(sock);
            }
        });

        let make_cfg = |room: &str, adapter: &str| IpcSessionStartConfig {
            room_code: room.to_string(),
            signal_addr: Some(sig_addr),
            signal_url: None,
            mqtt_signal: None,
            relay_addr: None,
            stun_server: None,
            player_name: "Test".to_string(),
            peer_id_override: None,
            adapter_name: adapter.to_string(),
            mtu: 1340,
            transport_mode: crate::VlanTransportMode::Auto,
            allow_insecure_signaling: true,
            enable_ipv6: false,
            filter: VlanFilterConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            security: IpcSecurityConfig {
                passphrase: Some("pw-cross-dup-test".to_string()),
                allowed_pubkeys_hex: Vec::new(),
                approved_pubkeys_hex: Vec::new(),
                co_host_pubkeys_hex: Vec::new(),
                expected_owner_pubkey_hex: None,
                require_manual_approval: false,
                explicit_auto_approve_requested: true,
                encryption: crate::crypto::EncryptionMode::Required,
                identity_seed_hex: None,
            },
        };

        // Connection 1 starts s1 on OSF-CROSSDUP
        write_ipc_json(
            &mut cw1,
            &IpcRequest::StartSession {
                session_id: "s1".to_string(),
                config: make_cfg("XDUPROOM1", "OSF-CROSSDUP"),
            },
        )
        .await
        .unwrap();
        let line1 = read_bounded_line(&mut br1, MAX_IPC_LINE_BYTES)
            .await
            .unwrap()
            .unwrap();
        let m1: IpcMessage = serde_json::from_str(&line1).unwrap();
        assert!(matches!(m1, IpcMessage::SessionStarted { .. }), "got {m1:?}");

        // Connection 2 attempts case-insensitive collision on osf-crossdup
        write_ipc_json(
            &mut cw2,
            &IpcRequest::StartSession {
                session_id: "s2".to_string(),
                config: make_cfg("XDUPROOM2", "osf-crossdup"),
            },
        )
        .await
        .unwrap();
        let mut saw_dup_err = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_bounded_line(&mut br2, MAX_IPC_LINE_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let msg: IpcMessage = serde_json::from_str(&line).unwrap();
            if let IpcMessage::Error {
                session_id: Some(ref sid),
                ref message,
            } = msg
            {
                if sid == "s2" && message.contains("already in use") {
                    saw_dup_err = true;
                    break;
                }
            }
        }
        assert!(saw_dup_err, "expected cross-connection duplicate adapter_name error");

        // Stop s1 and wait for SessionStopped
        write_ipc_json(
            &mut cw1,
            &IpcRequest::StopSession {
                session_id: "s1".to_string(),
            },
        )
        .await
        .unwrap();
        let mut saw_stopped = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(9);
        while tokio::time::Instant::now() < deadline {
            let line = tokio::time::timeout(
                Duration::from_secs(7),
                read_bounded_line(&mut br1, MAX_IPC_LINE_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let msg: IpcMessage = serde_json::from_str(&line).unwrap();
            if matches!(msg, IpcMessage::SessionStopped { ref session_id, .. } if session_id == "s1")
            {
                saw_stopped = true;
                break;
            }
        }
        assert!(saw_stopped, "expected SessionStopped for s1");

        // Connection 2 retries OSF-CROSSDUP and must succeed after release
        write_ipc_json(
            &mut cw2,
            &IpcRequest::StartSession {
                session_id: "s2_retry".to_string(),
                config: make_cfg("XDUPROOM2", "OSF-CROSSDUP"),
            },
        )
        .await
        .unwrap();
        let mut saw_started = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            let line = tokio::time::timeout(
                Duration::from_secs(2),
                read_bounded_line(&mut br2, MAX_IPC_LINE_BYTES),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let msg: IpcMessage = serde_json::from_str(&line).unwrap();
            if matches!(msg, IpcMessage::SessionStarted { ref session_id } if session_id == "s2_retry")
            {
                saw_started = true;
                break;
            }
        }
        assert!(saw_started, "expected s2_retry SessionStarted after s1 stopped");

        shutdown.store(true, Ordering::Relaxed);
        drop((cw1, br1, cw2, br2));
        let _ = tokio::time::timeout(Duration::from_secs(3), srv1).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), srv2).await;
    }

    #[test]
    fn windows_pipe_owner_sid_allowlist_accepts_only_system_and_admins() {
        assert!(is_trusted_windows_pipe_owner_sid("S-1-5-18"));
        assert!(is_trusted_windows_pipe_owner_sid("s-1-5-18"));
        assert!(is_trusted_windows_pipe_owner_sid("S-1-5-32-544"));
        assert!(is_trusted_windows_pipe_owner_sid(" S-1-5-32-544 "));
        assert!(!is_trusted_windows_pipe_owner_sid("S-1-5-11"));
        assert!(!is_trusted_windows_pipe_owner_sid("S-1-5-32-545"));
        assert!(!is_trusted_windows_pipe_owner_sid("S-1-5-21-1000-2000-3000-1001"));
        assert!(!is_trusted_windows_pipe_owner_sid(""));
    }

    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn unprivileged_named_pipe_squatter_is_rejected_by_owner_sid_verification() {
        let pipe_name = format!(
            r"\\.\pipe\OpenSpaceFix-VLAN-squat-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        );
        let shutdown = Arc::new(AtomicBool::new(false));
        let srv_pipe = pipe_name.clone();
        let srv_sd = Arc::clone(&shutdown);
        let srv = tokio::spawn(async move {
            run_windows_named_pipe_server(&srv_pipe, srv_sd, None)
                .await
                .unwrap();
        });

        tokio::time::sleep(Duration::from_millis(80)).await;
        let client = open_named_pipe_client(&pipe_name)
            .await
            .expect("client connects to test named pipe");
        let owner_sid =
            named_pipe_owner_sid_string(&client).expect("queries server owner SID unprivileged");
        assert!(
            owner_sid.starts_with("S-1-"),
            "unexpected owner SID format: {owner_sid}"
        );
        if !has_tun_privileges() {
            let err = verify_named_pipe_server_is_trusted(&client, WINDOWS_PIPE_NAME)
                .expect_err("unprivileged squatter pipe must be rejected");
            let msg = format!("{err:#}");
            assert!(
                msg.contains("possible local pipe squatting"),
                "unexpected error message: {msg}"
            );
        }

        drop(client);
        shutdown.store(true, Ordering::Relaxed);
        let _ = srv.await;
    }
}
