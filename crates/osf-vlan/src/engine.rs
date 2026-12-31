//! Live asynchronous Virtual TUN/TAP LAN session engine with end-to-end
//! `ChaCha20-Poly1305` encryption (`OSFE`), Noise-style mutual authentication,
//! mandatory host peer approval, STUN NAT-punching (`OSFPv2`), and automatic
//! `osf-relay` fallback.

use crate::approval::{
    ApprovedPeerInfo, CoordinatorActions, OutboundSignal, PendingPeerInfo, RoomAccessCoordinator,
    VlanControlCommand, VlanEvent,
};
use crate::bridge::{AcceptedBridgeRoute, AdvertisedBridgeRoute, LanBridgeConfig};
use crate::bridge_proxy::BridgeProxyHandle;
use crate::crypto::{
    parse_pubkey_hex, sign_relay_owner_auth, EncryptionMode, NodeIdentity, RoomSecurityConfig,
    OSFE_MAGIC,
};
use crate::device::{
    install_windows_firewall_rule, open_sync_tun, SplitTunnelRouteManager, TunConfig,
};
use crate::mqtt_signal::{
    connect_mqtt_signaling_with_policy, MqttSignalIncoming, MqttSignalReader, MqttSignalWriter,
};
use crate::packet::{
    build_ipv4_udp_packet, parse_ipv4, rewrite_ipv4_dst_ip, PacketAction,
    TransportProto, MINECRAFT_MCAST_IP, MINECRAFT_MCAST_PORT,
};
use crate::presets::{
    OutboundFlowTable, PortRange, VlanFilterConfig, VlanPreset, OSF_FILE_TRANSFER_PORT,
};
use crate::transport::{
    decode_incoming_osfv, encode_relay_keepalive, encode_relay_osfv, encode_relay_payload,
    unwrap_incoming_vlan_datagram, virtual_ip_for_peer_in_subnet, OsfpPunch, OsfvFrame, PeerTable,
    PunchKind,
};
use crate::userspace_net::{UserspaceNetHandle, UserspaceNetStack, UserspacePacketPort};
use anyhow::{anyhow, Context, Result};
use osf_core::diagnostics::{build_stun_binding_request, parse_stun_binding_response};
use osf_core::rendezvous::normalize_room_code;
use rand::RngCore;
use serde_json::Value;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{lookup_host, TcpStream, UdpSocket};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tracing::{debug, info, warn};
use tun_rs::{InterruptEvent, SyncDevice};

const MAX_BROADCAST_PER_SEC: u32 = 120;
const DIRECT_PEER_TIMEOUT: Duration = Duration::from_secs(25);
const MQTT_RX_LIVENESS_TIMEOUT: Duration = Duration::from_secs(30);
const STUN_RECHECK_COOLDOWN: Duration = Duration::from_secs(30);

type PendingStunSlot = Arc<Mutex<Option<([u8; 12], oneshot::Sender<SocketAddr>)>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VlanTransportMode {
    #[default]
    Auto,
    P2pOnly,
    RelayOnly,
}

impl VlanTransportMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "p2p_only" | "p2p" => Some(Self::P2pOnly),
            "relay_only" | "relay" => Some(Self::RelayOnly),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::P2pOnly => "p2p_only",
            Self::RelayOnly => "relay_only",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VlanSessionConfig {
    pub room_code: String,
    pub signal_addr: Option<SocketAddr>,
    pub signal_url: Option<String>,
    pub mqtt_signal: Option<String>,
    pub relay_addr: Option<SocketAddr>,
    pub stun_server: Option<String>,
    pub player_name: String,
    pub peer_id_override: Option<String>,
    pub adapter_name: String,
    pub mtu: u16,
    pub transport_mode: VlanTransportMode,
    pub allow_insecure_signaling: bool,
    pub enable_ipv6: bool,
    pub security: RoomSecurityConfig,
    pub bridge: LanBridgeConfig,
    pub accepted_bridge_routes: Vec<AcceptedBridgeRoute>,
    /// Enforces IPC remote-IP SSRF checks (blocking link-local/unspecified/multicast/broadcast)
    /// at connect time as well as validation time to eliminate DNS rebinding TOCTOU.
    pub enforce_ipc_remote_ip_policy: bool,
}

impl Default for VlanSessionConfig {
    fn default() -> Self {
        Self {
            room_code: String::new(),
            signal_addr: None,
            signal_url: None,
            mqtt_signal: None,
            relay_addr: Some("127.0.0.1:39661".parse().unwrap()),
            stun_server: Some("stun.l.google.com:19302".to_string()),
            player_name: "Player".to_string(),
            peer_id_override: None,
            adapter_name: "OSF-VLAN".to_string(),
            mtu: 1340,
            transport_mode: VlanTransportMode::Auto,
            allow_insecure_signaling: false,
            enable_ipv6: true,
            security: RoomSecurityConfig::default(),
            bridge: LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            enforce_ipc_remote_ip_policy: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct VlanStats {
    pub running: AtomicBool,
    pub userspace_only: AtomicBool,
    pub signaling_connected: AtomicBool,
    pub has_relay: AtomicBool,
    pub is_host: AtomicBool,
    pub is_co_host: AtomicBool,
    pub can_approve: AtomicBool,
    pub manual_approval_required: AtomicBool,
    pub encrypted: AtomicBool,
    pub transport_mode: Mutex<VlanTransportMode>,
    pub tx_packets: AtomicU64,
    pub direct_tx_packets: AtomicU64,
    pub relay_tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub dropped_packets: AtomicU64,
    pub auth_failures: AtomicU64,
    pub direct_peers: AtomicU64,
    pub total_peers: AtomicU64,
    pub local_ip: Mutex<Option<Ipv4Addr>>,
    pub host_ip: Mutex<Option<Ipv4Addr>>,
    pub peer_id: Mutex<Option<String>>,
    pub public_addr: Mutex<Option<SocketAddr>>,
    pub local_pubkey_hex: Mutex<Option<String>>,
    pub local_fingerprint: Mutex<Option<String>>,
    pub expected_owner_hex: Mutex<Option<String>>,
    pub ownership_verified: AtomicBool,
    pub ownership_mismatch: Mutex<Option<String>>,
    pub observed_owner_hex: Mutex<Option<String>>,
    pub pending_peers: Mutex<Vec<PendingPeerInfo>>,
    pub approved_peers: Mutex<Vec<ApprovedPeerInfo>>,
    pub advertised_bridge_routes: Mutex<Vec<AdvertisedBridgeRoute>>,
    pub bridge_active_conns: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

impl VlanStats {
    pub fn snapshot(&self) -> VlanStatsSnapshot {
        VlanStatsSnapshot {
            running: self.running.load(Ordering::Relaxed),
            userspace_only: self.userspace_only.load(Ordering::Relaxed),
            signaling_connected: self.signaling_connected.load(Ordering::Relaxed),
            has_relay: self.has_relay.load(Ordering::Relaxed),
            is_host: self.is_host.load(Ordering::Relaxed),
            is_co_host: self.is_co_host.load(Ordering::Relaxed),
            can_approve: self.can_approve.load(Ordering::Relaxed),
            manual_approval_required: self.manual_approval_required.load(Ordering::Relaxed),
            encrypted: self.encrypted.load(Ordering::Relaxed),
            transport_mode: *self.transport_mode.lock().unwrap(),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            direct_tx_packets: self.direct_tx_packets.load(Ordering::Relaxed),
            relay_tx_packets: self.relay_tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            direct_peers: self.direct_peers.load(Ordering::Relaxed),
            total_peers: self.total_peers.load(Ordering::Relaxed),
            local_ip: *self.local_ip.lock().unwrap(),
            host_ip: *self.host_ip.lock().unwrap(),
            peer_id: self.peer_id.lock().unwrap().clone(),
            public_addr: *self.public_addr.lock().unwrap(),
            local_pubkey_hex: self.local_pubkey_hex.lock().unwrap().clone(),
            local_fingerprint: self.local_fingerprint.lock().unwrap().clone(),
            expected_owner_hex: self.expected_owner_hex.lock().unwrap().clone(),
            ownership_verified: self.ownership_verified.load(Ordering::Relaxed),
            ownership_mismatch: self.ownership_mismatch.lock().unwrap().clone(),
            observed_owner_hex: self.observed_owner_hex.lock().unwrap().clone(),
            pending_peers: self.pending_peers.lock().unwrap().clone(),
            approved_peers: self.approved_peers.lock().unwrap().clone(),
            advertised_bridge_routes: self.advertised_bridge_routes.lock().unwrap().clone(),
            bridge_active_conns: self.bridge_active_conns.load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }

    pub fn apply_snapshot(&self, snap: VlanStatsSnapshot) {
        self.running.store(snap.running, Ordering::Relaxed);
        self.userspace_only
            .store(snap.userspace_only, Ordering::Relaxed);
        self.signaling_connected
            .store(snap.signaling_connected, Ordering::Relaxed);
        self.has_relay.store(snap.has_relay, Ordering::Relaxed);
        self.is_host.store(snap.is_host, Ordering::Relaxed);
        self.is_co_host.store(snap.is_co_host, Ordering::Relaxed);
        self.can_approve.store(snap.can_approve, Ordering::Relaxed);
        self.manual_approval_required
            .store(snap.manual_approval_required, Ordering::Relaxed);
        self.encrypted.store(snap.encrypted, Ordering::Relaxed);
        *self.transport_mode.lock().unwrap() = snap.transport_mode;
        self.tx_packets.store(snap.tx_packets, Ordering::Relaxed);
        self.direct_tx_packets
            .store(snap.direct_tx_packets, Ordering::Relaxed);
        self.relay_tx_packets
            .store(snap.relay_tx_packets, Ordering::Relaxed);
        self.rx_packets.store(snap.rx_packets, Ordering::Relaxed);
        self.tx_bytes.store(snap.tx_bytes, Ordering::Relaxed);
        self.rx_bytes.store(snap.rx_bytes, Ordering::Relaxed);
        self.dropped_packets
            .store(snap.dropped_packets, Ordering::Relaxed);
        self.auth_failures
            .store(snap.auth_failures, Ordering::Relaxed);
        self.direct_peers.store(snap.direct_peers, Ordering::Relaxed);
        self.total_peers.store(snap.total_peers, Ordering::Relaxed);
        *self.local_ip.lock().unwrap() = snap.local_ip;
        *self.host_ip.lock().unwrap() = snap.host_ip;
        *self.peer_id.lock().unwrap() = snap.peer_id;
        *self.public_addr.lock().unwrap() = snap.public_addr;
        *self.local_pubkey_hex.lock().unwrap() = snap.local_pubkey_hex;
        *self.local_fingerprint.lock().unwrap() = snap.local_fingerprint;
        *self.expected_owner_hex.lock().unwrap() = snap.expected_owner_hex;
        self.ownership_verified
            .store(snap.ownership_verified, Ordering::Relaxed);
        *self.ownership_mismatch.lock().unwrap() = snap.ownership_mismatch;
        *self.observed_owner_hex.lock().unwrap() = snap.observed_owner_hex;
        *self.pending_peers.lock().unwrap() = snap.pending_peers;
        *self.approved_peers.lock().unwrap() = snap.approved_peers;
        *self.advertised_bridge_routes.lock().unwrap() = snap.advertised_bridge_routes;
        self.bridge_active_conns
            .store(snap.bridge_active_conns, Ordering::Relaxed);
        *self.last_error.lock().unwrap() = snap.last_error;
    }

    /// Clears transient per-session IP/peer state so a subsequent session (e.g. switching
    /// between NO-TUN File Share and SERVICE IPC Virtual LAN) never observes stale IPs or peers
    /// before the new session publishes its own snapshot.
    pub fn clear_session_endpoints(&self) {
        *self.local_ip.lock().unwrap() = None;
        *self.host_ip.lock().unwrap() = None;
        *self.peer_id.lock().unwrap() = None;
        *self.public_addr.lock().unwrap() = None;
        self.direct_peers.store(0, Ordering::Relaxed);
        self.total_peers.store(0, Ordering::Relaxed);
        self.pending_peers.lock().unwrap().clear();
        self.approved_peers.lock().unwrap().clear();
        self.advertised_bridge_routes.lock().unwrap().clear();
        self.bridge_active_conns.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct VlanStatsSnapshot {
    pub running: bool,
    #[serde(default)]
    pub userspace_only: bool,
    pub signaling_connected: bool,
    pub has_relay: bool,
    pub is_host: bool,
    pub is_co_host: bool,
    pub can_approve: bool,
    pub manual_approval_required: bool,
    pub encrypted: bool,
    pub transport_mode: VlanTransportMode,
    pub tx_packets: u64,
    pub direct_tx_packets: u64,
    pub relay_tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub dropped_packets: u64,
    pub auth_failures: u64,
    pub direct_peers: u64,
    pub total_peers: u64,
    pub local_ip: Option<Ipv4Addr>,
    #[serde(default)]
    pub host_ip: Option<Ipv4Addr>,
    pub peer_id: Option<String>,
    pub public_addr: Option<SocketAddr>,
    pub local_pubkey_hex: Option<String>,
    pub local_fingerprint: Option<String>,
    pub expected_owner_hex: Option<String>,
    pub ownership_verified: bool,
    pub ownership_mismatch: Option<String>,
    pub observed_owner_hex: Option<String>,
    pub pending_peers: Vec<PendingPeerInfo>,
    pub approved_peers: Vec<ApprovedPeerInfo>,
    #[serde(default)]
    pub advertised_bridge_routes: Vec<AdvertisedBridgeRoute>,
    #[serde(default)]
    pub bridge_active_conns: u64,
    pub last_error: Option<String>,
}

struct BroadcastRateLimiter {
    window_start: Instant,
    count: u32,
}

impl BroadcastRateLimiter {
    fn new() -> Self {
        Self {
            window_start: Instant::now(),
            count: 0,
        }
    }

    fn allow(&mut self) -> bool {
        if self.window_start.elapsed() >= Duration::from_secs(1) {
            self.window_start = Instant::now();
            self.count = 0;
        }
        if self.count >= MAX_BROADCAST_PER_SEC {
            return false;
        }
        self.count += 1;
        true
    }
}

type BoxedSignalRead = Box<dyn AsyncRead + Unpin + Send>;
type BoxedSignalWrite = Box<dyn AsyncWrite + Unpin + Send>;

struct SignalingJoinOutcome {
    peer_id: String,
    udp_token: Option<[u8; 16]>,
    existing_peers: Vec<String>,
    is_host: bool,
    host_peer_id: Option<String>,
    reader: BufReader<BoxedSignalRead>,
    writer: BoxedSignalWrite,
    remote_addr: SocketAddr,
}

const MAX_SIGNAL_LINE_BYTES: usize = 256 * 1024;

#[allow(clippy::too_many_arguments)]
async fn connect_signaling_url(
    raw_url: &str,
    room_code: &str,
    player_name: &str,
    identity: &NodeIdentity,
    expected_owner_pubkey: Option<[u8; 32]>,
    co_host_pubkeys: &[[u8; 32]],
    allow_insecure_signaling: bool,
    enforce_ipc_remote_ip_policy: bool,
    stats: &VlanStats,
    event_tx: &Option<UnboundedSender<VlanEvent>>,
) -> Result<SignalingJoinOutcome> {
    let ep = osf_core::mqtt_crypto::parse_relay_signaling_endpoint(
        raw_url,
        39660,
        allow_insecure_signaling,
    )
    .map_err(|e| anyhow!("invalid signaling URL '{raw_url}': {e}"))?;
    let resolved: Vec<SocketAddr> = lookup_host((ep.host.as_str(), ep.port))
        .await
        .with_context(|| {
            format!(
                "failed to resolve signaling server {}://{}:{}",
                if ep.use_tls { "tls" } else { "tcp" },
                ep.host,
                ep.port
            )
        })?
        .collect();
    if resolved.is_empty() {
        return Err(anyhow!(
            "signaling server {}://{}:{} resolved to no addresses",
            if ep.use_tls { "tls" } else { "tcp" },
            ep.host,
            ep.port
        ));
    }
    if enforce_ipc_remote_ip_policy {
        for sa in &resolved {
            if !crate::ipc::is_allowed_ipc_remote_ip(sa.ip()) {
                return Err(anyhow!(
                    "signaling server '{}' resolved to forbidden address {}",
                    raw_url,
                    sa.ip()
                ));
            }
        }
    }
    let mut connected_tcp = None;
    let mut last_conn_err = None;
    for candidate in resolved {
        match TcpStream::connect(candidate).await {
            Ok(sock) => {
                connected_tcp = Some(sock);
                break;
            }
            Err(e) => last_conn_err = Some(e),
        }
    }
    let tcp = match connected_tcp {
        Some(sock) => sock,
        None => {
            let err = last_conn_err
                .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "unreachable"));
            return Err(err).with_context(|| {
                format!(
                    "failed to connect to signaling server {}://{}:{}",
                    if ep.use_tls { "tls" } else { "tcp" },
                    ep.host,
                    ep.port
                )
            });
        }
    };
    let remote_addr = tcp.peer_addr().context("failed to read signaling peer_addr")?;
    if enforce_ipc_remote_ip_policy && !crate::ipc::is_allowed_ipc_remote_ip(remote_addr.ip()) {
        return Err(anyhow!(
            "connected signaling peer address {} is forbidden by IPC policy",
            remote_addr.ip()
        ));
    }
    osf_core::mqtt_crypto::verify_resolved_addr_security(&ep, remote_addr)
        .map_err(|e| anyhow!(e))?;

    let (read_half, write_half): (BoxedSignalRead, BoxedSignalWrite) = if ep.use_tls {
        let tls_cfg = osf_core::mqtt_crypto::build_rustls_client_config(ep.pin_sha256)
            .map_err(|e| anyhow!("failed to build TLS config for signaling: {e}"))?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|e| anyhow!("invalid TLS server name '{}': {e}", ep.host))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .with_context(|| {
                format!(
                    "TLS handshake failed with signaling server {}:{} (if this osf-relay runs with --allow-plaintext, use tcp://{}:{})",
                    ep.host, ep.port, ep.host, ep.port
                )
            })?;
        let (r, w) = tokio::io::split(tls_stream);
        (Box::new(r), Box::new(w))
    } else {
        let (r, w) = tcp.into_split();
        (Box::new(r), Box::new(w))
    };

    connect_signaling_stream(
        read_half,
        write_half,
        remote_addr,
        room_code,
        player_name,
        identity,
        expected_owner_pubkey,
        co_host_pubkeys,
        stats,
        event_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_signaling(
    signal_addr: SocketAddr,
    room_code: &str,
    player_name: &str,
    identity: &NodeIdentity,
    expected_owner_pubkey: Option<[u8; 32]>,
    co_host_pubkeys: &[[u8; 32]],
    allow_insecure_signaling: bool,
    enforce_ipc_remote_ip_policy: bool,
    stats: &VlanStats,
    event_tx: &Option<UnboundedSender<VlanEvent>>,
) -> Result<SignalingJoinOutcome> {
    if enforce_ipc_remote_ip_policy && !crate::ipc::is_allowed_ipc_remote_ip(signal_addr.ip()) {
        return Err(anyhow!(
            "signaling address '{}' is forbidden by IPC policy",
            signal_addr
        ));
    }
    if !allow_insecure_signaling && !signal_addr.ip().is_loopback() {
        return Err(anyhow!(
            "plaintext signaling to non-loopback address '{signal_addr}' is blocked; use tls:// or set allow_insecure_signaling"
        ));
    }
    let stream = TcpStream::connect(signal_addr)
        .await
        .with_context(|| format!("failed to connect to signaling server tcp://{signal_addr}"))?;
    let (read_half, write_half) = stream.into_split();
    connect_signaling_stream(
        Box::new(read_half),
        Box::new(write_half),
        signal_addr,
        room_code,
        player_name,
        identity,
        expected_owner_pubkey,
        co_host_pubkeys,
        stats,
        event_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_signaling_stream(
    read_half: BoxedSignalRead,
    mut write_half: BoxedSignalWrite,
    remote_addr: SocketAddr,
    room_code: &str,
    player_name: &str,
    identity: &NodeIdentity,
    expected_owner_pubkey: Option<[u8; 32]>,
    co_host_pubkeys: &[[u8; 32]],
    stats: &VlanStats,
    event_tx: &Option<UnboundedSender<VlanEvent>>,
) -> Result<SignalingJoinOutcome> {
    let mut reader = BufReader::new(read_half);

    // Request a connection challenge nonce so the relay can cryptographically verify
    // our Ed25519 identity when claiming/reclaiming/joining an owner-bound Permanent Room.
    let mut auth_sig: Option<String> = None;
    write_half
        .write_all(b"{\"type\":\"request_challenge\"}\n")
        .await?;
    let chal_line = tokio::time::timeout(
        Duration::from_secs(5),
        crate::ipc::read_bounded_line(&mut reader, MAX_SIGNAL_LINE_BYTES),
    )
    .await
    .context("signaling challenge timed out")??
    .ok_or_else(|| anyhow!("signaling server closed connection"))?;
    let sent_co_hosts: Option<Vec<String>> = expected_owner_pubkey.and_then(|expected_pk| {
        if identity.public_key_bytes() == expected_pk && !co_host_pubkeys.is_empty() {
            Some(co_host_pubkeys.iter().map(hex::encode).collect())
        } else {
            None
        }
    });
    if let Ok(chal_val) = serde_json::from_str::<Value>(chal_line.trim()) {
        if chal_val.get("type").and_then(Value::as_str) == Some("challenge") {
            if let (Some(pid), Some(nonce)) = (
                chal_val.get("peer_id").and_then(Value::as_str),
                chal_val.get("nonce").and_then(Value::as_str),
            ) {
                auth_sig = sign_relay_owner_auth(
                    "join_or_create_room",
                    room_code,
                    pid,
                    nonce,
                    sent_co_hosts.as_deref(),
                    identity,
                )
                .ok();
            }
        } else {
            warn!("Signaling relay did not return challenge; proceeding without signed relay auth");
        }
    }

    let pubkey_hex = identity.public_key_hex();
    let mut join_map = serde_json::Map::new();
    join_map.insert("type".into(), Value::String("join_or_create_room".into()));
    join_map.insert("code".into(), Value::String(room_code.to_string()));
    join_map.insert("steam_id".into(), Value::from(0u64));
    join_map.insert("name".into(), Value::String(player_name.to_string()));
    join_map.insert("app_id".into(), Value::from(0u32));
    join_map.insert("pubkey_hex".into(), Value::String(pubkey_hex));
    if let Some(sig) = auth_sig {
        join_map.insert("auth_sig".into(), Value::String(sig));
    }
    if let Some(expected_pk) = expected_owner_pubkey {
        let expected_hex = hex::encode(expected_pk);
        join_map.insert(
            "expected_owner_pubkey".into(),
            Value::String(expected_hex.clone()),
        );
        if identity.public_key_bytes() == expected_pk {
            join_map.insert("owner_pubkey".into(), Value::String(expected_hex));
            if let Some(co_hosts) = sent_co_hosts {
                join_map.insert(
                    "co_hosts".into(),
                    Value::Array(co_hosts.into_iter().map(Value::String).collect()),
                );
            }
        }
    }
    let join_msg = Value::Object(join_map);
    let mut line = serde_json::to_string(&join_msg)?;
    line.push('\n');
    write_half.write_all(line.as_bytes()).await?;

    let resp_line = tokio::time::timeout(
        Duration::from_secs(5),
        crate::ipc::read_bounded_line(&mut reader, MAX_SIGNAL_LINE_BYTES),
    )
    .await
    .context("signaling join timed out")??
    .ok_or_else(|| anyhow!("signaling server closed connection"))?;

    let val: Value = serde_json::from_str(resp_line.trim())?;
    if val.get("type").and_then(Value::as_str) == Some("error") {
        let msg = val
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("signaling join error");
        if val.get("code").and_then(Value::as_str) == Some("ownership_mismatch") {
            let expected_owner_hex = expected_owner_pubkey.map(hex::encode).unwrap_or_default();
            let observed_pubkey_hex = val
                .get("owner_pubkey")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            *stats.ownership_mismatch.lock().unwrap() = Some(msg.to_string());
            *stats.observed_owner_hex.lock().unwrap() = observed_pubkey_hex.clone();
            stats.auth_failures.fetch_add(1, Ordering::Relaxed);
            if let Some(ref tx) = event_tx {
                let _ = tx.send(VlanEvent::OwnershipMismatch {
                    expected_owner_hex,
                    observed_pubkey_hex,
                    observed_peer_id: None,
                    reason: msg.to_string(),
                });
            }
            return Err(anyhow!("Room ownership mismatch: {msg}"));
        }
        return Err(anyhow!("signaling server rejected room join: {msg}"));
    }

    if let (Some(expected_pk), Some(raw_bound)) = (
        expected_owner_pubkey,
        val.get("owner_pubkey").and_then(Value::as_str),
    ) {
        let bound_matches = parse_pubkey_hex(raw_bound).is_ok_and(|pk| pk == expected_pk);
        if !bound_matches {
            let reason = "relay reported a different bound owner_pubkey for this room".to_string();
            let expected_owner_hex = hex::encode(expected_pk);
            let observed_pubkey_hex = Some(raw_bound.to_string());
            *stats.ownership_mismatch.lock().unwrap() = Some(reason.clone());
            *stats.observed_owner_hex.lock().unwrap() = observed_pubkey_hex.clone();
            stats.auth_failures.fetch_add(1, Ordering::Relaxed);
            if let Some(ref tx) = event_tx {
                let _ = tx.send(VlanEvent::OwnershipMismatch {
                    expected_owner_hex,
                    observed_pubkey_hex,
                    observed_peer_id: None,
                    reason: reason.clone(),
                });
            }
            return Err(anyhow!("Room ownership mismatch: {reason}"));
        }
    }

    let peer_id = val
        .get("peer_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("unexpected signaling response: {}", resp_line.trim()))?
        .to_string();

    let udp_token = val
        .get("udp_token")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h.trim()).ok())
        .and_then(|b| <[u8; 16]>::try_from(b).ok());

    let existing_peers: Vec<String> = val
        .get("existing_peers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default();

    let is_host = val
        .get("is_host")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| existing_peers.is_empty());
    let host_peer_id = val
        .get("host_peer_id")
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .or_else(|| if is_host { Some(peer_id.clone()) } else { None });

    if is_host && !co_host_pubkeys.is_empty() {
        let co_hosts: Vec<String> = co_host_pubkeys.iter().map(hex::encode).collect();
        let co_msg = serde_json::json!({
            "type": "set_co_hosts",
            "co_hosts": co_hosts,
        });
        if let Ok(mut co_line) = serde_json::to_string(&co_msg) {
            co_line.push('\n');
            let _ = write_half.write_all(co_line.as_bytes()).await;
        }
    }

    Ok(SignalingJoinOutcome {
        peer_id,
        udp_token,
        existing_peers,
        is_host,
        host_peer_id,
        reader,
        writer: write_half,
        remote_addr,
    })
}

async fn discover_stun_endpoint(
    udp: &Arc<std::net::UdpSocket>,
    stun_server: &str,
    enforce_ipc_remote_ip_policy: bool,
) -> Option<SocketAddr> {
    let remote = lookup_host(stun_server)
        .await
        .ok()?
        .find(|a| {
            a.is_ipv4()
                && (!enforce_ipc_remote_ip_policy || crate::ipc::is_allowed_ipc_remote_ip(a.ip()))
        })?;
    let udp = Arc::clone(udp);
    tokio::task::spawn_blocking(move || {
        let mut tx_id = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut tx_id);
        let req = build_stun_binding_request(tx_id);
        udp.send_to(&req, remote).ok()?;

        let mut buf = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            match udp.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if src != remote {
                        continue;
                    }
                    if let Ok(mapped) = parse_stun_binding_response(&buf[..len], tx_id) {
                        return Some(mapped);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) || e.raw_os_error() == Some(10054) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn detect_lan_endpoint(local_port: u16, reference_addr: SocketAddr) -> Option<SocketAddr> {
    let target = if reference_addr.is_ipv6() || reference_addr.ip().is_loopback() {
        "1.1.1.1:80".parse::<SocketAddr>().ok()?
    } else {
        reference_addr
    };
    let probe = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    probe.connect(target).await.ok()?;
    let ip = probe.local_addr().ok()?.ip();
    if let IpAddr::V4(v4) = ip {
        if !v4.is_unspecified() && !v4.is_loopback() {
            return Some(SocketAddr::new(IpAddr::V4(v4), local_port));
        }
    }
    None
}

async fn probe_stun_in_band(
    sock: &Arc<std::net::UdpSocket>,
    pending_stun: &PendingStunSlot,
    stun_server: &str,
    want_v6: bool,
    enforce_ipc_remote_ip_policy: bool,
) -> Option<SocketAddr> {
    let remote = tokio::time::timeout(Duration::from_secs(2), lookup_host(stun_server))
        .await
        .ok()?
        .ok()?
        .find(|a| {
            a.is_ipv6() == want_v6
                && (!enforce_ipc_remote_ip_policy || crate::ipc::is_allowed_ipc_remote_ip(a.ip()))
        })?;
    let mut tx_id = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut tx_id);
    let (tx, rx) = oneshot::channel();
    {
        *pending_stun.lock().unwrap() = Some((tx_id, tx));
    }
    let req = build_stun_binding_request(tx_id);
    if sock.send_to(&req, remote).is_err() {
        let mut slot = pending_stun.lock().unwrap();
        if slot.as_ref().is_some_and(|(id, _)| *id == tx_id) {
            *slot = None;
        }
        return None;
    }
    let res = tokio::time::timeout(Duration::from_millis(1500), rx)
        .await
        .ok()
        .and_then(|r| r.ok());
    if res.is_none() {
        let mut slot = pending_stun.lock().unwrap();
        if slot.as_ref().is_some_and(|(id, _)| *id == tx_id) {
            *slot = None;
        }
    }
    res
}

async fn discover_live_network_endpoints(
    udp_v4: &Arc<std::net::UdpSocket>,
    pending_stun_v4: &PendingStunSlot,
    local_port: u16,
    udp_v6: Option<&Arc<std::net::UdpSocket>>,
    pending_stun_v6: &PendingStunSlot,
    local_v6_port: Option<u16>,
    stun_server: Option<&str>,
    lan_probe_ref: SocketAddr,
    transport_mode: VlanTransportMode,
    enforce_ipc_remote_ip_policy: bool,
) -> (Option<SocketAddr>, Option<SocketAddr>, Vec<SocketAddr>) {
    if transport_mode == VlanTransportMode::RelayOnly {
        return (None, None, Vec::new());
    }
    let lan = detect_lan_endpoint(local_port, lan_probe_ref).await;
    let stun = match stun_server.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => {
            probe_stun_in_band(
                udp_v4,
                pending_stun_v4,
                s,
                false,
                enforce_ipc_remote_ip_policy,
            )
            .await
        }
        None => None,
    };
    let mut extra_v6 = Vec::new();
    if let (Some(v6_sock), Some(v6_port)) = (udp_v6, local_v6_port) {
        if let Some(s) = stun_server.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(sv6) = probe_stun_in_band(
                v6_sock,
                pending_stun_v6,
                s,
                true,
                enforce_ipc_remote_ip_policy,
            )
            .await
            {
                extra_v6.push(sv6);
            }
        }
        if let Some(lv6) = detect_global_ipv6_endpoint(v6_port).await {
            if !extra_v6.contains(&lv6) {
                extra_v6.push(lv6);
            }
        }
    }
    (stun, lan, extra_v6)
}

fn is_split_tunnel_bridge_dst(
    userspace_only: bool,
    is_bcast_frame: bool,
    has_bridge_proxy: bool,
    filter: &VlanFilterConfig,
    dst_ip: Ipv4Addr,
) -> bool {
    !userspace_only
        && !is_bcast_frame
        && has_bridge_proxy
        && !filter.is_in_subnet(dst_ip)
        && !dst_ip.is_multicast()
        && dst_ip != Ipv4Addr::BROADCAST
}

fn sync_split_tunnel_routes_if_any(
    is_userspace_only: bool,
    enc_mode: EncryptionMode,
    accepted_bridge_routes: &RwLock<Vec<AcceptedBridgeRoute>>,
    coordinator: &RwLock<RoomAccessCoordinator>,
    route_manager: &mut SplitTunnelRouteManager,
) {
    if is_userspace_only || enc_mode != EncryptionMode::Required {
        return;
    }
    let accepted = accepted_bridge_routes.read().unwrap();
    if accepted.is_empty() && route_manager.installed_count() == 0 {
        return;
    }
    let desired = coordinator
        .read()
        .unwrap()
        .active_accepted_bridge_cidrs(&accepted);
    drop(accepted);
    route_manager.sync_routes(&desired);
}

fn is_minecraft_lan_announcement(payload: &[u8]) -> bool {
    payload.len() >= 16
        && payload.len() <= 1200
        && payload.windows(6).any(|w| w == b"[MOTD]")
        && payload.windows(4).any(|w| w == b"[AD]")
}

fn bind_minecraft_mcast_listener(local_lan_ip: Option<Ipv4Addr>) -> Option<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    let _ = sock.set_reuse_address(true);

    #[cfg(unix)]
    let mcast_iface = {
        let _ = sock.set_reuse_port(true);
        let bind_addr = SocketAddrV4::new(MINECRAFT_MCAST_IP, MINECRAFT_MCAST_PORT);
        if let Err(err) = sock.bind(&SockAddr::from(bind_addr)) {
            debug!("Minecraft LAN multicast listener bind failed: {err}");
            return None;
        }
        local_lan_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)
    };

    #[cfg(not(unix))]
    let mcast_iface = {
        // Bind strictly to the physical LAN IP so we never steal unicast <virtual_ip>:4445
        // packets delivered into the Wintun adapter for Minecraft's MulticastSocket(4445).
        let lan_ip = local_lan_ip?;
        let bind_addr = SocketAddrV4::new(lan_ip, MINECRAFT_MCAST_PORT);
        if let Err(err) = sock.bind(&SockAddr::from(bind_addr)) {
            debug!("Minecraft LAN multicast listener bind on {bind_addr} failed: {err}");
            return None;
        }
        lan_ip
    };

    if let Err(err) = sock.join_multicast_v4(&MINECRAFT_MCAST_IP, &mcast_iface) {
        if mcast_iface != Ipv4Addr::UNSPECIFIED {
            if let Err(err2) = sock.join_multicast_v4(&MINECRAFT_MCAST_IP, &Ipv4Addr::UNSPECIFIED) {
                debug!("Minecraft LAN multicast join failed: {err} / {err2}");
                return None;
            }
        } else {
            debug!("Minecraft LAN multicast join failed: {err}");
            return None;
        }
    }
    if sock.set_nonblocking(true).is_err() {
        return None;
    }
    let std_sock: std::net::UdpSocket = sock.into();
    match UdpSocket::from_std(std_sock) {
        Ok(udp) => {
            info!(
                "Minecraft LAN multicast bridge active ({MINECRAFT_MCAST_IP}:{MINECRAFT_MCAST_PORT} via {mcast_iface})"
            );
            Some(udp)
        }
        Err(err) => {
            debug!("Minecraft LAN multicast tokio socket conversion failed: {err}");
            None
        }
    }
}

#[derive(Clone)]
struct DualUdp {
    v4: Arc<std::net::UdpSocket>,
    v6: Option<Arc<std::net::UdpSocket>>,
}

impl DualUdp {
    fn send_to(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<usize> {
        match addr {
            SocketAddr::V4(_) => self.v4.send_to(buf, addr),
            SocketAddr::V6(_) => match self.v6.as_ref() {
                Some(s) => s.send_to(buf, addr),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "IPv6 UDP socket unavailable",
                )),
            },
        }
    }
}

async fn discover_stun_endpoint_v6(
    udp6: &Arc<std::net::UdpSocket>,
    stun_server: &str,
    enforce_ipc_remote_ip_policy: bool,
) -> Option<SocketAddr> {
    let remote = lookup_host(stun_server)
        .await
        .ok()?
        .find(|a| {
            a.is_ipv6()
                && (!enforce_ipc_remote_ip_policy || crate::ipc::is_allowed_ipc_remote_ip(a.ip()))
        })?;
    let udp6 = Arc::clone(udp6);
    tokio::task::spawn_blocking(move || {
        let mut tx_id = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut tx_id);
        let req = build_stun_binding_request(tx_id);
        udp6.send_to(&req, remote).ok()?;

        let mut buf = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            match udp6.recv_from(&mut buf) {
                Ok((len, src)) => {
                    if src != remote {
                        continue;
                    }
                    if let Ok(mapped) = parse_stun_binding_response(&buf[..len], tx_id) {
                        if mapped.is_ipv6() && crate::transport::is_valid_peer_candidate(mapped) {
                            return Some(mapped);
                        }
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) || e.raw_os_error() == Some(10054) =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

async fn detect_global_ipv6_endpoint(local_v6_port: u16) -> Option<SocketAddr> {
    let probe = UdpSocket::bind("[::]:0").await.ok()?;
    let target: SocketAddr = "[2606:4700:4700::1111]:80".parse().ok()?;
    probe.connect(target).await.ok()?;
    let ip = probe.local_addr().ok()?.ip();
    if let IpAddr::V6(v6) = ip {
        if osf_core::diagnostics::is_global_unicast_ipv6(v6) {
            return Some(SocketAddr::new(IpAddr::V6(v6), local_v6_port));
        }
    }
    None
}

fn bind_tuned_std_udp_socket_v6() -> Option<std::net::UdpSocket> {
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).ok()?;
    sock.set_only_v6(true).ok()?;
    if sock.set_recv_buffer_size(4 * 1024 * 1024).is_err() {
        let _ = sock.set_recv_buffer_size(1024 * 1024);
    }
    if sock.set_send_buffer_size(4 * 1024 * 1024).is_err() {
        let _ = sock.set_send_buffer_size(1024 * 1024);
    }
    let bind_addr: SocketAddr = "[::]:0".parse().ok()?;
    sock.bind(&SockAddr::from(bind_addr)).ok()?;
    let std_sock: std::net::UdpSocket = sock.into();
    std_sock
        .set_read_timeout(Some(Duration::from_millis(200)))
        .ok()?;
    Some(std_sock)
}

fn bind_tuned_std_udp_socket() -> Result<std::net::UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    if sock.set_recv_buffer_size(4 * 1024 * 1024).is_err() {
        let _ = sock.set_recv_buffer_size(1024 * 1024);
    }
    if sock.set_send_buffer_size(4 * 1024 * 1024).is_err() {
        let _ = sock.set_send_buffer_size(1024 * 1024);
    }
    let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
    sock.bind(&SockAddr::from(bind_addr))?;
    let std_sock: std::net::UdpSocket = sock.into();
    std_sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    Ok(std_sock)
}

#[allow(clippy::too_many_arguments)]
fn send_broadcast_ipv4(
    pkt: &[u8],
    coordinator: &RoomAccessCoordinator,
    peer_table: &PeerTable,
    udp: &DualUdp,
    room_code: &str,
    peer_id: &str,
    relay_addr: Option<SocketAddr>,
    udp_token: Option<&[u8; 16]>,
    relay_tx_seq: &AtomicU64,
    transport_mode: VlanTransportMode,
    stats: &VlanStats,
) {
    let n = pkt.len() as u64;
    match coordinator.encryption_mode() {
        EncryptionMode::Required => {
            // Prefer pairwise unicast fan-out so every approved peer authenticates the
            // sender cryptographically and no peer can spoof another peer's broadcast.
            let session_peers = coordinator.approved_session_peer_ids();
            if !session_peers.is_empty() {
                let mut sent_any = false;
                let mut sent_direct = false;
                let mut sent_relay = false;
                let mut frame_buf = Vec::with_capacity(pkt.len() + 64);
                for target_pid in session_peers {
                    frame_buf.clear();
                    if coordinator
                        .seal_unicast_into(&target_pid, pkt, &mut frame_buf)
                        .is_err()
                    {
                        continue;
                    }
                    let direct_opt = if transport_mode == VlanTransportMode::RelayOnly {
                        None
                    } else {
                        peer_table.direct_addr_for_peer(&target_pid)
                    };
                    if let Some(addr) = direct_opt {
                        if udp.send_to(&frame_buf, addr).is_ok() {
                            sent_any = true;
                            sent_direct = true;
                        }
                    } else if transport_mode == VlanTransportMode::P2pOnly {
                        continue;
                    } else if let (Some(relay_addr), Some(tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(relay_pkt) =
                            encode_relay_payload(room_code, peer_id, tok, seq, &frame_buf)
                        {
                            if udp.send_to(&relay_pkt, relay_addr).is_ok() {
                                sent_any = true;
                                sent_relay = true;
                            }
                        }
                    }
                }
                if sent_any {
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                    if sent_direct {
                        stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    if sent_relay {
                        stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
            let Ok(osfe_frame) = coordinator.seal_broadcast(pkt) else {
                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                return;
            };
            match transport_mode {
                VlanTransportMode::P2pOnly => {
                    let direct_addrs = peer_table.all_direct_available_targets();
                    let mut sent_any = false;
                    for addr in direct_addrs {
                        if udp.send_to(&osfe_frame, addr).is_ok() {
                            sent_any = true;
                        }
                    }
                    if sent_any {
                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
                VlanTransportMode::RelayOnly => {
                    if let (Some(relay_addr), Some(tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(relay_pkt) =
                            encode_relay_payload(room_code, peer_id, tok, seq, &osfe_frame)
                        {
                            match udp.send_to(&relay_pkt, relay_addr) {
                                Ok(_) => {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                                }
                                Err(err) => warn!("UDP relay send error: {err}"),
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
                VlanTransportMode::Auto => {
                    if let Some(direct_addrs) = peer_table.all_direct_broadcast_targets() {
                        let mut sent_any = false;
                        for addr in direct_addrs {
                            if udp.send_to(&osfe_frame, addr).is_ok() {
                                sent_any = true;
                            }
                        }
                        if sent_any {
                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                        }
                    } else if let (Some(relay_addr), Some(tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(relay_pkt) =
                            encode_relay_payload(room_code, peer_id, tok, seq, &osfe_frame)
                        {
                            match udp.send_to(&relay_pkt, relay_addr) {
                                Ok(_) => {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                                }
                                Err(err) => warn!("UDP relay send error: {err}"),
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        EncryptionMode::Disabled => match transport_mode {
            VlanTransportMode::P2pOnly => {
                let direct_addrs = peer_table.all_direct_available_targets();
                let frame = OsfvFrame { payload: pkt }.encode();
                let mut sent_any = false;
                for addr in direct_addrs {
                    if udp.send_to(&frame, addr).is_ok() {
                        sent_any = true;
                    }
                }
                if sent_any {
                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                    stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                    stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                } else {
                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
            VlanTransportMode::RelayOnly => {
                if let (Some(relay_addr), Some(tok)) = (relay_addr, udp_token) {
                    let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                    if let Some(frame) = encode_relay_osfv(room_code, peer_id, tok, seq, pkt) {
                        match udp.send_to(&frame, relay_addr) {
                            Ok(_) => {
                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                            }
                            Err(err) => warn!("UDP relay send error: {err}"),
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
            VlanTransportMode::Auto => {
                if let Some(direct_addrs) = peer_table.all_direct_broadcast_targets() {
                    let frame = OsfvFrame { payload: pkt }.encode();
                    let mut sent_any = false;
                    for addr in direct_addrs {
                        if udp.send_to(&frame, addr).is_ok() {
                            sent_any = true;
                        }
                    }
                    if sent_any {
                        stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                        stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                    }
                } else if let (Some(relay_addr), Some(tok)) = (relay_addr, udp_token) {
                    let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                    if let Some(frame) = encode_relay_osfv(room_code, peer_id, tok, seq, pkt) {
                        match udp.send_to(&frame, relay_addr) {
                            Ok(_) => {
                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.tx_bytes.fetch_add(n, Ordering::Relaxed);
                            }
                            Err(err) => warn!("UDP relay send error: {err}"),
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
        },
    }
}

enum SignalReader {
    Tcp(BufReader<BoxedSignalRead>),
    Mqtt(MqttSignalReader),
}

enum SignalWriter {
    Tcp(BoxedSignalWrite),
    Mqtt(MqttSignalWriter),
}

enum SignalInbound {
    TcpLine(String),
    Mqtt(MqttSignalIncoming),
    Closed,
}

async fn read_next_signal(
    reader: &mut Option<SignalReader>,
    line_buf: &mut String,
) -> SignalInbound {
    match reader.as_mut() {
        Some(SignalReader::Tcp(r)) => {
            line_buf.clear();
            match crate::ipc::read_bounded_line(r, MAX_SIGNAL_LINE_BYTES).await {
                Ok(Some(line)) => SignalInbound::TcpLine(line),
                Ok(None) | Err(_) => SignalInbound::Closed,
            }
        }
        Some(SignalReader::Mqtt(r)) => match r.next_event().await {
            Ok(Some(ev)) => SignalInbound::Mqtt(ev),
            Ok(None) | Err(_) => SignalInbound::Closed,
        },
        None => std::future::pending::<SignalInbound>().await,
    }
}

async fn write_outbound_signal(writer: &mut SignalWriter, sig: &OutboundSignal) -> bool {
    match writer {
        SignalWriter::Tcp(w) => {
            let msg = serde_json::json!({
                "type": "signal",
                "target_peer": sig.target_peer,
                "payload": sig.payload,
            });
            if let Ok(mut line) = serde_json::to_string(&msg) {
                line.push('\n');
                return w.write_all(line.as_bytes()).await.is_ok();
            }
            true
        }
        SignalWriter::Mqtt(w) => w.send_signal(sig).await.is_ok(),
    }
}

fn generate_random_peer_id(raw: Option<String>) -> String {
    if let Some(id) = raw {
        let clean: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(8)
            .collect();
        if clean.len() == 8 {
            return clean;
        }
    }
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("{:08x}", u32::from_le_bytes(b))
}

fn normalize_peer_id(raw: Option<String>) -> String {
    generate_random_peer_id(raw)
}

fn load_node_identity(explicit_path: Option<&std::path::Path>) -> Result<NodeIdentity> {
    if let Some(p) = explicit_path {
        return NodeIdentity::load_or_create(p);
    }
    if let Some(default_p) = NodeIdentity::default_path() {
        if let Ok(id) = NodeIdentity::load_or_create(&default_p) {
            return Ok(id);
        }
    }
    Ok(NodeIdentity::generate())
}

fn sync_peer_stats(peer_table: &PeerTable, coordinator: &RoomAccessCoordinator, stats: &VlanStats) {
    let (direct_cnt, total_cnt) = peer_table.counts();
    stats
        .direct_peers
        .store(direct_cnt as u64, Ordering::Relaxed);
    stats.total_peers.store(total_cnt as u64, Ordering::Relaxed);

    let approved = peer_table
        .approved_routes()
        .into_iter()
        .map(|(pid, virtual_ip, direct)| {
            let (name, fingerprint) = coordinator
                .peer_identity_info(&pid)
                .unwrap_or_else(|| (pid.clone(), String::new()));
            let pubkey_hex = coordinator.peer_pubkey_hex(&pid).unwrap_or_default();
            ApprovedPeerInfo {
                peer_id: pid,
                name,
                virtual_ip,
                direct,
                fingerprint,
                pubkey_hex,
            }
        })
        .collect();
    *stats.approved_peers.lock().unwrap() = approved;
    *stats.advertised_bridge_routes.lock().unwrap() =
        coordinator.advertised_bridge_routes_snapshot(peer_table);
    let host_ip = if coordinator.is_host() {
        *stats.local_ip.lock().unwrap()
    } else {
        coordinator
            .host_peer_id()
            .map(|hpid| peer_table.virtual_ip_for(hpid))
    };
    *stats.host_ip.lock().unwrap() = host_ip;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_coordinator_actions(
    actions: CoordinatorActions,
    coordinator: &RwLock<RoomAccessCoordinator>,
    peer_table: &RwLock<PeerTable>,
    signal_writer: &mut Option<SignalWriter>,
    udp: &DualUdp,
    local_peer_id: &str,
    transport_mode: VlanTransportMode,
    stats: &VlanStats,
    event_tx: &Option<UnboundedSender<VlanEvent>>,
) {
    let (co_hosts_hex, is_co_host, can_approve) = {
        let mut pt = peer_table.write().unwrap();
        let coord = coordinator.read().unwrap();

        for pid in &actions.removed_peers {
            pt.remove_peer(pid);
        }
        for (pid, approved) in &actions.approval_updates {
            pt.set_approved(pid, *approved);
        }
        for (pid, cands) in &actions.candidate_updates {
            if !cands.is_empty() {
                pt.replace_candidates(pid, cands.clone());
                if transport_mode != VlanTransportMode::RelayOnly {
                    match coord.encryption_mode() {
                        EncryptionMode::Required => {
                            for target in cands {
                                if !crate::transport::is_valid_peer_candidate(*target) {
                                    continue;
                                }
                                if let Some(ping) = coord.issue_punch_ping_for_addr(pid, *target) {
                                    let _ = udp.send_to(&ping, *target);
                                }
                            }
                        }
                        EncryptionMode::Disabled => {
                            if let Some(ping) = (OsfpPunch {
                                kind: PunchKind::Ping,
                                peer_id: local_peer_id.to_string(),
                            })
                            .encode()
                            {
                                for target in cands {
                                    let _ = udp.send_to(&ping, *target);
                                }
                            }
                        }
                    }
                }
            }
        }

        stats.is_host.store(coord.is_host(), Ordering::Relaxed);
        *stats.pending_peers.lock().unwrap() = coord.pending_peers_snapshot();
        sync_peer_stats(&pt, &coord, stats);

        let co_hosts: Vec<String> = coord.co_host_pubkeys().iter().map(hex::encode).collect();
        (co_hosts, coord.is_co_host(), coord.can_approve_peers())
    };

    if let Some(ref mut writer) = signal_writer {
        for sig in &actions.signals {
            if !write_outbound_signal(writer, sig).await {
                *signal_writer = None;
                stats.signaling_connected.store(false, Ordering::Relaxed);
                break;
            }
        }
    }

    for ev in actions.events {
        match &ev {
            VlanEvent::PeerPendingApproval(info) => {
                info!(
                    "Peer '{}' ({}) pending host approval [fingerprint: {}]",
                    info.name, info.peer_id, info.fingerprint
                );
            }
            VlanEvent::PeerApproved { peer_id, name, .. } => {
                info!("Peer '{name}' ({peer_id}) approved for Virtual LAN access");
            }
            VlanEvent::PeerRejected {
                peer_id,
                pubkey_hex,
            } => {
                if peer_id.is_empty() {
                    warn!("Peer key {pubkey_hex} revoked by host");
                } else {
                    warn!("Peer {peer_id} ({pubkey_hex}) rejected by host");
                }
            }
            VlanEvent::PeerAuthFailed { peer_id, reason } => {
                stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                warn!("Peer {peer_id} authentication failed: {reason}");
            }
            VlanEvent::PeerSessionEstablished {
                peer_id,
                candidates,
            } => {
                info!(
                    "E2EE session established with {peer_id} ({} NAT candidate(s) unlocked)",
                    candidates.len()
                );
            }
            VlanEvent::HostStatusChanged {
                is_host,
                host_peer_id,
            } => {
                stats.is_host.store(*is_host, Ordering::Relaxed);
                stats.is_co_host.store(is_co_host, Ordering::Relaxed);
                stats.can_approve.store(can_approve, Ordering::Relaxed);
                let host_ip = if *is_host {
                    *stats.local_ip.lock().unwrap()
                } else {
                    host_peer_id
                        .as_deref()
                        .map(|hpid| peer_table.read().unwrap().virtual_ip_for(hpid))
                };
                *stats.host_ip.lock().unwrap() = host_ip;
                if *is_host && !co_hosts_hex.is_empty() {
                    if let Some(SignalWriter::Tcp(ref mut writer)) = signal_writer {
                        let msg = serde_json::json!({
                            "type": "set_co_hosts",
                            "co_hosts": &co_hosts_hex,
                        });
                        if let Ok(mut line) = serde_json::to_string(&msg) {
                            line.push('\n');
                            let _ = writer.write_all(line.as_bytes()).await;
                        }
                    }
                }
                debug!("Room host status: is_host={is_host} host={host_peer_id:?}");
            }
            VlanEvent::OwnershipVerified {
                verified_by_peer_id,
                ..
            } => {
                stats.ownership_verified.store(true, Ordering::Relaxed);
                info!("Room ownership verified via authority peer {verified_by_peer_id}");
            }
            VlanEvent::OwnershipMismatch {
                reason,
                observed_pubkey_hex,
                ..
            } => {
                stats.ownership_verified.store(false, Ordering::Relaxed);
                *stats.ownership_mismatch.lock().unwrap() = Some(reason.clone());
                *stats.observed_owner_hex.lock().unwrap() = observed_pubkey_hex.clone();
                *stats.last_error.lock().unwrap() = Some(format!("Room ownership mismatch: {reason}"));
                stats.auth_failures.fetch_add(1, Ordering::Relaxed);
                warn!("Room ownership mismatch (IP:port withheld): {reason}");
            }
            VlanEvent::PeerLeft { .. } => {}
        }
        if let Some(ref tx) = event_tx {
            let _ = tx.send(ev);
        }
    }
}

#[cfg(target_os = "windows")]
fn read_tun_packet(
    tun: &SyncDevice,
    interrupt: &InterruptEvent,
    buf: &mut [u8],
    stop: &AtomicBool,
    session_stop: &AtomicBool,
) -> std::io::Result<usize> {
    loop {
        for i in 0..16 {
            match tun.try_recv(buf) {
                Ok(n) => return Ok(n),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if i < 4 {
                        std::hint::spin_loop();
                    } else {
                        std::thread::yield_now();
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if stop.load(Ordering::Relaxed) || session_stop.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "VLAN stopped",
            ));
        }
        match tun.recv_intr(buf, interrupt) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn read_tun_packet(
    tun: &SyncDevice,
    interrupt: &InterruptEvent,
    buf: &mut [u8],
    stop: &AtomicBool,
    session_stop: &AtomicBool,
) -> std::io::Result<usize> {
    loop {
        if stop.load(Ordering::Relaxed) || session_stop.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "VLAN stopped",
            ));
        }
        match tun.recv_intr(buf, interrupt) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(target_os = "windows")]
fn write_tun_packet(tun: &SyncDevice, pkt: &[u8]) -> std::io::Result<usize> {
    match tun.try_send(pkt) {
        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => tun.send(pkt),
        other => other,
    }
}

#[cfg(not(target_os = "windows"))]
fn write_tun_packet(tun: &SyncDevice, pkt: &[u8]) -> std::io::Result<usize> {
    tun.send(pkt)
}

#[derive(Clone)]
enum PacketBackend {
    Tun {
        tun: Arc<SyncDevice>,
        interrupt: Arc<InterruptEvent>,
    },
    Userspace {
        port: Arc<UserspacePacketPort>,
    },
}

impl PacketBackend {
    fn is_userspace_only(&self) -> bool {
        matches!(self, Self::Userspace { .. })
    }
}

fn read_backend_packet(
    backend: &PacketBackend,
    buf: &mut [u8],
    stop: &AtomicBool,
    session_stop: &AtomicBool,
) -> std::io::Result<usize> {
    match backend {
        PacketBackend::Tun { tun, interrupt } => {
            read_tun_packet(tun, interrupt, buf, stop, session_stop)
        }
        PacketBackend::Userspace { port } => port.read_to_wire(buf, stop, session_stop),
    }
}

fn write_backend_packet(backend: &PacketBackend, pkt: &[u8]) -> std::io::Result<usize> {
    match backend {
        PacketBackend::Tun { tun, .. } => write_tun_packet(tun, pkt),
        PacketBackend::Userspace { port } => {
            port.push_from_wire(pkt);
            Ok(pkt.len())
        }
    }
}

fn is_userspace_transfer_tcp(pkt: &[u8]) -> bool {
    parse_ipv4(pkt).is_some_and(|info| {
        info.proto == TransportProto::Tcp
            && (info.src_port == Some(OSF_FILE_TRANSFER_PORT)
                || info.dst_port == Some(OSF_FILE_TRANSFER_PORT))
    })
}

struct DataPlaneThreadsGuard {
    session_stop: Arc<AtomicBool>,
    tun_interrupt: Option<Arc<InterruptEvent>>,
    userspace_port: Option<Arc<UserspacePacketPort>>,
    local_port: u16,
    local_v6_port: Option<u16>,
    tx_handle: Option<std::thread::JoinHandle<()>>,
    rx_handle: Option<std::thread::JoinHandle<()>>,
    rx_v6_handle: Option<std::thread::JoinHandle<()>>,
    tcp_handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for DataPlaneThreadsGuard {
    fn drop(&mut self) {
        self.session_stop.store(true, Ordering::SeqCst);
        if let Some(ref intr) = self.tun_interrupt {
            let _ = intr.trigger();
        }
        if let Some(ref port) = self.userspace_port {
            port.notify_shutdown();
        }
        if let Ok(sock) = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            let _ = sock.send_to(
                &[0u8; 1],
                SocketAddr::from((Ipv4Addr::LOCALHOST, self.local_port)),
            );
        }
        if let Some(v6_port) = self.local_v6_port {
            if let Ok(sock) = std::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)) {
                let _ = sock.send_to(
                    &[0u8; 1],
                    SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, v6_port)),
                );
            }
        }
        if let Some(h) = self.tx_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.rx_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.rx_v6_handle.take() {
            let _ = h.join();
        }
        if let Some(h) = self.tcp_handle.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_tun_tx_loop(
    backend: PacketBackend,
    udp: DualUdp,
    coordinator: Arc<RwLock<RoomAccessCoordinator>>,
    peer_table: Arc<RwLock<PeerTable>>,
    filter: Arc<RwLock<VlanFilterConfig>>,
    filter_version: Arc<AtomicU64>,
    flow_table: Arc<std::sync::Mutex<OutboundFlowTable>>,
    accepted_bridge_routes: Arc<RwLock<Vec<AcceptedBridgeRoute>>>,
    stats: Arc<VlanStats>,
    stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
    room_code: String,
    peer_id: String,
    relay_addr: Option<SocketAddr>,
    udp_token: Option<[u8; 16]>,
    relay_tx_seq: Arc<AtomicU64>,
    transport_mode: VlanTransportMode,
    has_signaling: bool,
    enc_mode: EncryptionMode,
) {
    let mut tun_buf = vec![0u8; 4096];
    let mut tx_frame_buf = Vec::with_capacity(2048);
    let mut bcast_limiter = BroadcastRateLimiter::new();
    let mut local_filter_ver = filter_version.load(Ordering::Acquire);
    let mut filter_snap = filter.read().unwrap().clone();
    let userspace_only = backend.is_userspace_only();

    while !stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::SeqCst) {
        let n = match read_backend_packet(&backend, &mut tun_buf, &stop, &session_stop) {
            Ok(0) => continue,
            Ok(n) => n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => break,
            Err(err) => {
                debug!("Data-plane outbound recv exited: {err}");
                break;
            }
        };

        let cur_ver = filter_version.load(Ordering::Acquire);
        if cur_ver != local_filter_ver {
            filter_snap = filter.read().unwrap().clone();
            local_filter_ver = cur_ver;
        }

        let pkt = &tun_buf[..n];
        if userspace_only && !is_userspace_transfer_tcp(pkt) {
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(info) = parse_ipv4(pkt) else {
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let is_bcast_or_mcast = info.dst_ip == Ipv4Addr::BROADCAST
            || info.dst_ip == filter_snap.subnet_broadcast()
            || info.dst_ip.is_multicast();
        let is_unicast = !is_bcast_or_mcast && filter_snap.is_in_subnet(info.dst_ip);
        if !is_bcast_or_mcast && !is_unicast {
            // Split-tunnel client forwarding: allow non-subnet RFC1918 traffic ONLY if the
            // destination matches an explicitly accepted route actively advertised by an
            // approved bridge peer.
            if !userspace_only && enc_mode == EncryptionMode::Required {
                let bridge_target = {
                    let accepted = accepted_bridge_routes.read().unwrap();
                    if accepted.is_empty() {
                        None
                    } else {
                        let pt = peer_table.read().unwrap();
                        let coord = coordinator.read().unwrap();
                        coord
                            .lookup_accepted_bridge_peer(
                                &pt,
                                &accepted,
                                info.dst_ip,
                                info.proto,
                                info.dst_port,
                            )
                            .and_then(|(bpid, _)| {
                                if coord
                                    .seal_unicast_into(&bpid, pkt, &mut tx_frame_buf)
                                    .is_ok()
                                {
                                    let direct = if transport_mode == VlanTransportMode::RelayOnly {
                                        None
                                    } else {
                                        pt.direct_addr_for_peer(&bpid)
                                    };
                                    Some(direct)
                                } else {
                                    None
                                }
                            })
                    }
                };
                if let Some(direct_opt) = bridge_target {
                    if let Ok(mut ft) = flow_table.lock() {
                        ft.record_outbound(&info);
                    }
                    if let Some(direct_addr) = direct_opt {
                        if udp.send_to(&tx_frame_buf, direct_addr).is_ok() {
                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    } else if transport_mode == VlanTransportMode::P2pOnly {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else if let (Some(relay_addr), Some(ref tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(relay_pkt) =
                            encode_relay_payload(&room_code, &peer_id, tok, seq, &tx_frame_buf)
                        {
                            if udp.send_to(&relay_pkt, relay_addr).is_ok() {
                                stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
            }
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let target_pubkey: Option<[u8; 32]> =
            if is_unicast && filter_snap.needs_peer_pubkey_lookup() {
                let pt = peer_table.read().unwrap();
                let coord = coordinator.read().unwrap();
                pt.peer_id_for_ip(info.dst_ip)
                    .and_then(|pid| coord.peer_pubkey_bytes(pid))
            } else {
                None
            };
        let rule_allowed = filter_snap.allows_outbound_packet(&info, target_pubkey.as_ref());
        let allowed_out = if rule_allowed {
            if is_unicast {
                if let Ok(mut ft) = flow_table.lock() {
                    ft.record_outbound(&info);
                }
            }
            true
        } else {
            is_unicast
                && flow_table
                    .lock()
                    .is_ok_and(|mut ft| ft.matches_outbound_reply(&info))
        };
        if !allowed_out {
            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let action = if is_bcast_or_mcast {
            PacketAction::BroadcastOrMulticast
        } else {
            PacketAction::Unicast(info.dst_ip)
        };
        match action {
            PacketAction::Drop => {
                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            }
            PacketAction::BroadcastOrMulticast if userspace_only || !bcast_limiter.allow() => {
                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
            }
            PacketAction::Unicast(dst_ip) => {
                match enc_mode {
                EncryptionMode::Required => {
                    let direct_addr_opt = {
                        let pt = peer_table.read().unwrap();
                        let coord = coordinator.read().unwrap();
                        let seal_target = match pt.peer_id_for_ip(dst_ip) {
                            Some(pid) => Some(pid),
                            None if !has_signaling => Some("headless"),
                            None => None,
                        };
                        let Some(target_id) = seal_target else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if coord
                            .seal_unicast_into(target_id, pkt, &mut tx_frame_buf)
                            .is_err()
                        {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if transport_mode == VlanTransportMode::RelayOnly {
                            None
                        } else {
                            pt.direct_addr_for_ip(dst_ip)
                        }
                    };

                    if let Some(direct_addr) = direct_addr_opt {
                        if udp.send_to(&tx_frame_buf, direct_addr).is_ok() {
                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    } else if transport_mode == VlanTransportMode::P2pOnly {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else if let (Some(relay_addr), Some(ref tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(relay_pkt) =
                            encode_relay_payload(&room_code, &peer_id, tok, seq, &tx_frame_buf)
                        {
                            match udp.send_to(&relay_pkt, relay_addr) {
                                Ok(_) => {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                Err(err) => warn!("UDP relay send error: {err}"),
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
                EncryptionMode::Disabled => {
                    let (allowed, direct_addr_opt) = {
                        let pt = peer_table.read().unwrap();
                        if has_signaling && pt.peer_id_for_ip(dst_ip).is_none() {
                            (false, None)
                        } else if transport_mode == VlanTransportMode::RelayOnly {
                            (true, None)
                        } else {
                            (true, pt.direct_addr_for_ip(dst_ip))
                        }
                    };

                    if !allowed {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else if let Some(direct_addr) = direct_addr_opt {
                        tx_frame_buf.clear();
                        tx_frame_buf.extend_from_slice(&crate::transport::OSFV_MAGIC);
                        tx_frame_buf.extend_from_slice(pkt);
                        if udp.send_to(&tx_frame_buf, direct_addr).is_ok() {
                            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                            stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    } else if transport_mode == VlanTransportMode::P2pOnly {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else if let (Some(relay_addr), Some(ref tok)) = (relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(frame) = encode_relay_osfv(&room_code, &peer_id, tok, seq, pkt) {
                            match udp.send_to(&frame, relay_addr) {
                                Ok(_) => {
                                    stats.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                }
                                Err(err) => warn!("UDP relay send error: {err}"),
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            }
            PacketAction::BroadcastOrMulticast => {
                let pt = peer_table.read().unwrap();
                let coord = coordinator.read().unwrap();
                send_broadcast_ipv4(
                    pkt,
                    &coord,
                    &pt,
                    &udp,
                    &room_code,
                    &peer_id,
                    relay_addr,
                    udp_token.as_ref(),
                    &relay_tx_seq,
                    transport_mode,
                    &stats,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_udp_rx_loop(
    backend: PacketBackend,
    recv_sock: Arc<std::net::UdpSocket>,
    pending_stun: PendingStunSlot,
    udp: DualUdp,
    coordinator: Arc<RwLock<RoomAccessCoordinator>>,
    peer_table: Arc<RwLock<PeerTable>>,
    filter: Arc<RwLock<VlanFilterConfig>>,
    filter_version: Arc<AtomicU64>,
    flow_table: Arc<std::sync::Mutex<OutboundFlowTable>>,
    bridge_proxy: Option<Arc<BridgeProxyHandle>>,
    accepted_bridge_routes: Arc<RwLock<Vec<AcceptedBridgeRoute>>>,
    stats: Arc<VlanStats>,
    stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
    peer_id: String,
    local_ip: Ipv4Addr,
    transport_mode: VlanTransportMode,
    has_signaling: bool,
    enc_mode: EncryptionMode,
) {
    let mut udp_buf = vec![0u8; 4096];
    let mut rx_plain_buf = Vec::with_capacity(2048);
    let mut local_filter_ver = filter_version.load(Ordering::Acquire);
    let mut filter_snap = filter.read().unwrap().clone();
    let userspace_only = backend.is_userspace_only();
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum DirectOsfeAction {
        None,
        TouchConfirmed,
        ChallengeNewPath,
    }
    let mut last_osfe_path_challenge: std::collections::HashMap<String, Instant> =
        std::collections::HashMap::new();
    let mut last_disabled_punch_ack: std::collections::HashMap<String, Instant> =
        std::collections::HashMap::new();
    let apply_direct_osfe_action =
        |action: DirectOsfeAction,
         auth_sender: &str,
         src: SocketAddr,
         last_challenge: &mut std::collections::HashMap<String, Instant>| {
            match action {
                DirectOsfeAction::None => {}
                DirectOsfeAction::TouchConfirmed => {
                    let mut pt = peer_table.write().unwrap();
                    let _ = pt.touch_direct_rx(auth_sender, src);
                }
                DirectOsfeAction::ChallengeNewPath => {
                    let now = Instant::now();
                    if last_challenge.len() > 256 {
                        last_challenge.retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(60));
                    }
                    let allowed = last_challenge
                        .get(auth_sender)
                        .is_none_or(|ts| now.saturating_duration_since(*ts) >= Duration::from_secs(2));
                    if allowed {
                        if let Some(challenge_ping) = coordinator
                            .read()
                            .unwrap()
                            .issue_punch_ping_for_addr(auth_sender, src)
                        {
                            last_challenge.insert(auth_sender.to_string(), now);
                            let _ = udp.send_to(&challenge_ping, src);
                        }
                    }
                }
            }
        };

    while !stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::SeqCst) {
        let (n, src) = match recv_sock.recv_from(&mut udp_buf) {
            Ok(res) => res,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) || e.raw_os_error() == Some(10054) =>
            {
                continue;
            }
            Err(err) => {
                debug!("UDP recv exited: {err}");
                break;
            }
        };

        if stop.load(Ordering::Relaxed) || session_stop.load(Ordering::SeqCst) {
            break;
        }

        let cur_ver = filter_version.load(Ordering::Acquire);
        if cur_ver != local_filter_ver {
            filter_snap = filter.read().unwrap().clone();
            local_filter_ver = cur_ver;
        }

        let packet_slice = &udp_buf[..n];
        if n >= 20
            && packet_slice[0] == 0x01
            && packet_slice[1] == 0x01
            && packet_slice[4..8] == [0x21, 0x12, 0xA4, 0x42]
        {
            let mut slot = pending_stun.lock().unwrap();
            if let Some((tx_id, _)) = slot.as_ref() {
                if packet_slice[8..20] == *tx_id {
                    if let Ok(mapped) = parse_stun_binding_response(packet_slice, *tx_id) {
                        if mapped.is_ipv4() == src.is_ipv4()
                            && crate::transport::is_valid_peer_candidate(mapped)
                        {
                            if let Some((_, tx)) = slot.take() {
                                let _ = tx.send(mapped);
                                continue;
                            }
                        }
                    }
                }
            }
        }
        match enc_mode {
            EncryptionMode::Required => {
                let punch_opt = coordinator
                    .read()
                    .unwrap()
                    .verify_incoming_punch(packet_slice);
                if let Some(verified_punch) = punch_opt {
                    if transport_mode != VlanTransportMode::RelayOnly {
                        if verified_punch.is_ack {
                            let already_confirmed = peer_table
                                .read()
                                .unwrap()
                                .is_confirmed_direct(&verified_punch.sender_peer_id, src);
                            let challenge_ok = already_confirmed
                                || coordinator.read().unwrap().verify_punch_ack_for_addr(
                                    &verified_punch.sender_peer_id,
                                    src,
                                    verified_punch.challenge,
                                );
                            if challenge_ok {
                                let mut pt = peer_table.write().unwrap();
                                if pt.confirm_direct(&verified_punch.sender_peer_id, src) {
                                    let coord = coordinator.read().unwrap();
                                    sync_peer_stats(&pt, &coord, &stats);
                                    info!(
                                        "Authenticated Direct P2P established with {} ({}) via {src}",
                                        verified_punch.sender_peer_id,
                                        pt.virtual_ip_for(&verified_punch.sender_peer_id)
                                    );
                                }
                            }
                        } else {
                            let ack_opt = coordinator
                                .read()
                                .unwrap()
                                .encode_punch_with_challenge(
                                    &verified_punch.sender_peer_id,
                                    true,
                                    verified_punch.challenge,
                                );
                            if let Some(ack) = ack_opt {
                                let _ = udp.send_to(&ack, src);
                            }
                            let already_confirmed = peer_table
                                .read()
                                .unwrap()
                                .is_confirmed_direct(&verified_punch.sender_peer_id, src);
                            if already_confirmed {
                                let mut pt = peer_table.write().unwrap();
                                let _ = pt.confirm_direct(&verified_punch.sender_peer_id, src);
                            } else if let Some(challenge_ping) = coordinator
                                .read()
                                .unwrap()
                                .issue_punch_ping_for_addr(&verified_punch.sender_peer_id, src)
                            {
                                let _ = udp.send_to(&challenge_ping, src);
                            }
                        }
                    }
                } else if let Some((relay_sender_opt, osfe_bytes)) =
                    unwrap_incoming_vlan_datagram(packet_slice, &OSFE_MAGIC)
                {
                    if transport_mode == VlanTransportMode::P2pOnly && relay_sender_opt.is_some() {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let open_res = {
                            let coord = coordinator.read().unwrap();
                            coord.open_osfe_into(osfe_bytes, &mut rx_plain_buf)
                        };
                        if let Ok((auth_sender, osfe_kind)) = open_res {
                            if relay_sender_opt.is_some_and(|rs| rs != auth_sender) {
                                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            } else {
                                let is_bcast_frame = matches!(
                                    osfe_kind,
                                    crate::crypto::OsfeKind::Broadcast
                                        | crate::crypto::OsfeKind::HeadlessBroadcast
                                );
                                let mut is_mc_mcast = false;
                                let (allow, direct_action) = if let Some(info) =
                                    parse_ipv4(&rx_plain_buf)
                                {
                                    if !has_signaling
                                        && !peer_table.read().unwrap().is_approved(auth_sender)
                                    {
                                        peer_table.write().unwrap().set_approved(auth_sender, true);
                                    }
                                    let (src_ip_ok, direct_action) = {
                                        let pt = peer_table.read().unwrap();
                                        let ip_ok = if has_signaling {
                                            pt.peer_id_for_ip(info.src_ip) == Some(auth_sender)
                                        } else {
                                            info.src_ip == pt.virtual_ip_for(auth_sender)
                                        };
                                        let action = if !is_bcast_frame
                                            && relay_sender_opt.is_none()
                                            && transport_mode != VlanTransportMode::RelayOnly
                                        {
                                            if pt.is_confirmed_direct(auth_sender, src) {
                                                if pt.needs_confirmed_direct_touch(auth_sender, src)
                                                {
                                                    DirectOsfeAction::TouchConfirmed
                                                } else {
                                                    DirectOsfeAction::None
                                                }
                                            } else if crate::transport::is_valid_peer_candidate(src)
                                                && pt.needs_direct_refresh(auth_sender, src)
                                            {
                                                DirectOsfeAction::ChallengeNewPath
                                            } else {
                                                DirectOsfeAction::None
                                            }
                                        } else {
                                            DirectOsfeAction::None
                                        };
                                        (ip_ok, action)
                                    };
                                    // Cryptokey source-IP binding prevents intra-room IP spoofing.
                                    // For split-tunnel return packets, allow non-subnet src_ip ONLY
                                    // when it belongs to an explicitly accepted active bridge peer
                                    // AND matches a recorded outbound flow.
                                    let bridge_return_ok = !userspace_only
                                        && !is_bcast_frame
                                        && !src_ip_ok
                                        && !filter_snap.is_in_subnet(info.src_ip)
                                        && info.dst_ip == local_ip
                                        && {
                                            let accepted = accepted_bridge_routes.read().unwrap();
                                            !accepted.is_empty()
                                                && coordinator
                                                    .read()
                                                    .unwrap()
                                                    .is_accepted_bridge_source(
                                                        auth_sender,
                                                        &accepted,
                                                        info.src_ip,
                                                    )
                                        }
                                        && flow_table
                                            .lock()
                                            .is_ok_and(|mut ft| ft.matches_inbound_reply(&info));

                                    if bridge_return_ok {
                                        (true, direct_action)
                                    } else if info.src_ip == local_ip || !src_ip_ok {
                                        (false, DirectOsfeAction::None)
                                    } else if userspace_only
                                        && !is_userspace_transfer_tcp(&rx_plain_buf)
                                    {
                                        (false, DirectOsfeAction::None)
                                    } else {
                                        is_mc_mcast = !userspace_only
                                            && info.proto == TransportProto::Udp
                                            && info.dst_ip == MINECRAFT_MCAST_IP
                                            && info.dst_port == Some(MINECRAFT_MCAST_PORT);
                                        // Shared symmetric broadcast frames must never carry unicast dst_ip.
                                        let custom_mcast_ok = !userspace_only
                                            && info.proto == TransportProto::Udp
                                            && info.dst_ip.is_multicast()
                                            && filter_snap
                                                .allows_multicast_dst(info.dst_ip, info.dst_port);
                                        let dst_ip_ok = (!is_bcast_frame && info.dst_ip == local_ip)
                                            || info.dst_ip == Ipv4Addr::BROADCAST
                                            || info.dst_ip == filter_snap.subnet_broadcast()
                                            || is_mc_mcast
                                            || custom_mcast_ok;
                                        let is_split_tunnel_bridge_candidate =
                                            is_split_tunnel_bridge_dst(
                                                userspace_only,
                                                is_bcast_frame,
                                                bridge_proxy.is_some(),
                                                &filter_snap,
                                                info.dst_ip,
                                            );
                                        if !dst_ip_ok && !is_split_tunnel_bridge_candidate {
                                            (false, DirectOsfeAction::None)
                                        } else {
                                            let sender_pubkey: Option<[u8; 32]> =
                                                if filter_snap.needs_peer_pubkey_lookup()
                                                    || (!is_bcast_frame && bridge_proxy.is_some())
                                                {
                                                    coordinator
                                                        .read()
                                                        .unwrap()
                                                        .peer_pubkey_bytes(auth_sender)
                                                } else {
                                                    None
                                                };
                                            let allow_ft = userspace_only
                                                || matches!(
                                                    filter_snap.preset,
                                                    VlanPreset::GeneralLan
                                                        | VlanPreset::MinecraftLan
                                                        | VlanPreset::DedicatedServer
                                                )
                                                || matches!(
                                                    &filter_snap.preset,
                                                    VlanPreset::RuleSet(rs) if rs.allow_file_transfer
                                                );
                                            let fw_info = if is_split_tunnel_bridge_candidate {
                                                let mut mapped = info;
                                                mapped.dst_ip = local_ip;
                                                mapped
                                            } else {
                                                info
                                            };
                                            let rule_ok = filter_snap
                                                .allows_inbound_packet_with_peer(
                                                    &fw_info,
                                                    sender_pubkey.as_ref(),
                                                    allow_ft,
                                                );
                                            // Enforce inbound room firewall BEFORE dispatching to Host-to-LAN Bridge.
                                            if rule_ok
                                                && !is_bcast_frame
                                                && bridge_proxy.as_ref().is_some_and(|bp| {
                                                    sender_pubkey.is_some_and(|pk| {
                                                        bp.handle_inbound_packet(
                                                            auth_sender,
                                                            &pk,
                                                            &rx_plain_buf,
                                                            &info,
                                                        )
                                                    })
                                                })
                                            {
                                                apply_direct_osfe_action(
                                                    direct_action,
                                                    auth_sender,
                                                    src,
                                                    &mut last_osfe_path_challenge,
                                                );
                                                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                                stats.rx_bytes.fetch_add(
                                                    rx_plain_buf.len() as u64,
                                                    Ordering::Relaxed,
                                                );
                                                continue;
                                            }
                                            if !dst_ip_ok {
                                                // Non-subnet split-tunnel candidate did not match any active
                                                // bridge rule; never fall through to host TUN or flow_table.
                                                (false, DirectOsfeAction::None)
                                            } else {
                                                let ok = if rule_ok {
                                                    if info.dst_ip == local_ip {
                                                        if let Ok(mut ft) = flow_table.lock() {
                                                            ft.record_inbound(&info);
                                                        }
                                                    }
                                                    true
                                                } else {
                                                    info.dst_ip == local_ip
                                                        && flow_table.lock().is_ok_and(|mut ft| {
                                                            ft.matches_inbound_reply(&info)
                                                        })
                                                };
                                                (ok, direct_action)
                                            }
                                        }
                                    }
                                } else {
                                    (false, DirectOsfeAction::None)
                                };

                                if allow {
                                    apply_direct_osfe_action(
                                        direct_action,
                                        auth_sender,
                                        src,
                                        &mut last_osfe_path_challenge,
                                    );
                                    if is_mc_mcast {
                                        let _ = rewrite_ipv4_dst_ip(&mut rx_plain_buf, local_ip);
                                    }
                                    if rx_plain_buf.len() >= 20 {
                                        let total_len =
                                            u16::from_be_bytes([rx_plain_buf[2], rx_plain_buf[3]])
                                                as usize;
                                        if total_len >= 20 && total_len < rx_plain_buf.len() {
                                            rx_plain_buf.truncate(total_len);
                                        }
                                    }
                                    if let Err(err) = write_backend_packet(&backend, &rx_plain_buf) {
                                        debug!("Backend RX write failed: {err}");
                                    } else {
                                        stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                        stats.rx_bytes.fetch_add(
                                            rx_plain_buf.len() as u64,
                                            Ordering::Relaxed,
                                        );
                                    }
                                } else {
                                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                }
            }
            EncryptionMode::Disabled => {
                if let Some(punch) = OsfpPunch::decode(packet_slice) {
                    if transport_mode != VlanTransportMode::RelayOnly
                        && punch.peer_id != peer_id
                        && crate::transport::is_valid_peer_candidate(src)
                    {
                        let allowed = {
                            let mut pt = peer_table.write().unwrap();
                            if pt.has_candidate_or_direct(&punch.peer_id, src) {
                                if punch.kind == PunchKind::Ack {
                                    if pt.confirm_direct(&punch.peer_id, src) {
                                        let coord = coordinator.read().unwrap();
                                        sync_peer_stats(&pt, &coord, &stats);
                                        info!(
                                            "Direct P2P established with {} ({}) via {src}",
                                            punch.peer_id,
                                            pt.virtual_ip_for(&punch.peer_id)
                                        );
                                    }
                                } else if pt.is_confirmed_direct(&punch.peer_id, src) {
                                    let _ = pt.touch_direct_rx(&punch.peer_id, src);
                                }
                                true
                            } else {
                                false
                            }
                        };
                        if allowed && punch.kind == PunchKind::Ping {
                            let now = Instant::now();
                            if last_disabled_punch_ack.len() > 256 {
                                last_disabled_punch_ack.retain(|_, ts| {
                                    now.saturating_duration_since(*ts) < Duration::from_secs(60)
                                });
                            }
                            let ack_allowed = last_disabled_punch_ack
                                .get(&punch.peer_id)
                                .is_none_or(|ts| {
                                    now.saturating_duration_since(*ts) >= Duration::from_secs(1)
                                });
                            if ack_allowed {
                                last_disabled_punch_ack.insert(punch.peer_id.clone(), now);
                                if let Some(ack) = (OsfpPunch {
                                    kind: PunchKind::Ack,
                                    peer_id: peer_id.clone(),
                                })
                                .encode()
                                {
                                    let _ = udp.send_to(&ack, src);
                                }
                            }
                        }
                    }
                } else if let Some((sender_id, ipv4_pkt)) = decode_incoming_osfv(packet_slice) {
                    if transport_mode == VlanTransportMode::P2pOnly && sender_id.is_some() {
                        stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let sender_blocked = sender_id.is_some_and(|sid| {
                            has_signaling && !peer_table.read().unwrap().is_approved(sid)
                        });
                        if sender_blocked {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        } else if let Some(info) = parse_ipv4(ipv4_pkt) {
                            let (peer_ok, needs_refresh) = {
                                let pt = peer_table.read().unwrap();
                                let src_peer = pt.peer_id_for_ip(info.src_ip);
                                let src_addr_ok = if sender_id.is_none() && has_signaling {
                                    src_peer.is_some_and(|sp| pt.is_direct_addr_for(sp, src))
                                } else {
                                    true
                                };
                                let ok = info.src_ip != local_ip
                                    && !(has_signaling && src_peer.is_none())
                                    && !(has_signaling
                                        && sender_id.is_some_and(|sid| src_peer != Some(sid)))
                                    && src_addr_ok;
                                // Never update direct routes from unauthenticated OSFV packets.
                                (ok, false)
                            };
                            let is_mc_mcast = !userspace_only
                                && info.proto == TransportProto::Udp
                                && info.dst_ip == MINECRAFT_MCAST_IP
                                && info.dst_port == Some(MINECRAFT_MCAST_PORT);
                            let custom_mcast_ok = !userspace_only
                                && info.proto == TransportProto::Udp
                                && info.dst_ip.is_multicast()
                                && filter_snap.allows_multicast_dst(info.dst_ip, info.dst_port);
                            let dst_ip_ok = info.dst_ip == local_ip
                                || info.dst_ip == Ipv4Addr::BROADCAST
                                || info.dst_ip == filter_snap.subnet_broadcast()
                                || is_mc_mcast
                                || custom_mcast_ok;
                            let allow_ft = userspace_only
                                || matches!(
                                    filter_snap.preset,
                                    VlanPreset::GeneralLan
                                        | VlanPreset::MinecraftLan
                                        | VlanPreset::DedicatedServer
                                )
                                || matches!(
                                    &filter_snap.preset,
                                    VlanPreset::RuleSet(rs) if rs.allow_file_transfer
                                );
                            let rule_ok = filter_snap.allows_inbound_packet_with_peer(
                                &info,
                                None,
                                allow_ft,
                            );
                            let flow_ok = if rule_ok {
                                if info.dst_ip == local_ip {
                                    if let Ok(mut ft) = flow_table.lock() {
                                        ft.record_inbound(&info);
                                    }
                                }
                                true
                            } else {
                                info.dst_ip == local_ip
                                    && flow_table
                                        .lock()
                                        .is_ok_and(|mut ft| ft.matches_inbound_reply(&info))
                            };
                            let allow = peer_ok
                                && dst_ip_ok
                                && (!userspace_only || is_userspace_transfer_tcp(ipv4_pkt))
                                && flow_ok;

                            if allow {
                                if needs_refresh {
                                    let mut pt = peer_table.write().unwrap();
                                    pt.touch_direct_by_ip(info.src_ip, src);
                                    let coord = coordinator.read().unwrap();
                                    sync_peer_stats(&pt, &coord, &stats);
                                }
                                let pkt_trimmed = if ipv4_pkt.len() >= 20 {
                                    let total_len =
                                        u16::from_be_bytes([ipv4_pkt[2], ipv4_pkt[3]]) as usize;
                                    if total_len >= 20 && total_len <= ipv4_pkt.len() {
                                        &ipv4_pkt[..total_len]
                                    } else {
                                        ipv4_pkt
                                    }
                                } else {
                                    ipv4_pkt
                                };
                                let send_res = if is_mc_mcast {
                                    rx_plain_buf.clear();
                                    rx_plain_buf.extend_from_slice(pkt_trimmed);
                                    let _ = rewrite_ipv4_dst_ip(&mut rx_plain_buf, local_ip);
                                    write_backend_packet(&backend, &rx_plain_buf)
                                } else {
                                    write_backend_packet(&backend, pkt_trimmed)
                                };
                                if let Err(err) = send_res {
                                    debug!("Backend RX write failed: {err}");
                                } else {
                                    stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats.rx_bytes.fetch_add(
                                        ipv4_pkt.len() as u64,
                                        Ordering::Relaxed,
                                    );
                                }
                            } else {
                                stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                            }
                        } else {
                            stats.dropped_packets.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }
}

enum SessionBackendMode {
    Tun,
    Userspace(oneshot::Sender<Arc<UserspaceNetHandle>>),
}

/// Runs a live Virtual TUN/TAP LAN session until `stop` becomes true or an error occurs.
pub async fn run_vlan_session(
    cfg: VlanSessionConfig,
    filter: Arc<RwLock<VlanFilterConfig>>,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
) -> Result<()> {
    run_vlan_session_with_channels(cfg, filter, stop, stats, None, None).await
}

/// Runs a live Virtual TUN/TAP LAN session with optional interactive control (`ApprovePeer` /
/// `RejectPeer`) and UI event notification channels.
pub async fn run_vlan_session_with_channels(
    cfg: VlanSessionConfig,
    filter: Arc<RwLock<VlanFilterConfig>>,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
) -> Result<()> {
    run_session_with_mode(
        cfg,
        filter,
        stop,
        stats,
        ctrl_rx,
        event_tx,
        SessionBackendMode::Tun,
    )
    .await
}

/// Runs an unprivileged TUN-less `OSFE` session backed by the userspace `smoltcp` TCP/IP stack,
/// supporting peer approval, NAT punch, relay fallback, and E2EE file/folder transfers without
/// `wintun.dll`, `CAP_NET_ADMIN`, or service privileges.
pub async fn run_userspace_session_with_channels(
    cfg: VlanSessionConfig,
    filter: Arc<RwLock<VlanFilterConfig>>,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
    net_ready_tx: oneshot::Sender<Arc<UserspaceNetHandle>>,
) -> Result<()> {
    run_session_with_mode(
        cfg,
        filter,
        stop,
        stats,
        ctrl_rx,
        event_tx,
        SessionBackendMode::Userspace(net_ready_tx),
    )
    .await
}

async fn run_session_with_mode(
    cfg: VlanSessionConfig,
    filter: Arc<RwLock<VlanFilterConfig>>,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
    backend_mode: SessionBackendMode,
) -> Result<()> {
    let is_userspace = matches!(backend_mode, SessionBackendMode::Userspace(_));
    stats.clear_session_endpoints();
    stats.running.store(true, Ordering::Relaxed);
    stats.userspace_only.store(is_userspace, Ordering::Relaxed);
    stats.signaling_connected.store(false, Ordering::Relaxed);
    stats.ownership_verified.store(false, Ordering::Relaxed);
    *stats.expected_owner_hex.lock().unwrap() =
        cfg.security.expected_owner_pubkey.map(hex::encode);
    *stats.ownership_mismatch.lock().unwrap() = None;
    *stats.observed_owner_hex.lock().unwrap() = None;
    *stats.transport_mode.lock().unwrap() = cfg.transport_mode;
    *stats.last_error.lock().unwrap() = None;

    let res = run_vlan_session_inner(
        cfg,
        filter,
        stop,
        Arc::clone(&stats),
        ctrl_rx,
        event_tx,
        backend_mode,
    )
    .await;
    if let Err(ref err) = res {
        *stats.last_error.lock().unwrap() = Some(format!("{err:#}"));
    }
    stats.clear_session_endpoints();
    stats.signaling_connected.store(false, Ordering::Relaxed);
    stats.has_relay.store(false, Ordering::Relaxed);
    stats.userspace_only.store(false, Ordering::Relaxed);
    stats.running.store(false, Ordering::Relaxed);
    res
}

async fn run_vlan_session_inner(
    cfg: VlanSessionConfig,
    filter: Arc<RwLock<VlanFilterConfig>>,
    stop: Arc<AtomicBool>,
    stats: Arc<VlanStats>,
    mut ctrl_rx: Option<UnboundedReceiver<VlanControlCommand>>,
    event_tx: Option<UnboundedSender<VlanEvent>>,
    backend_mode: SessionBackendMode,
) -> Result<()> {
    let room_code = normalize_room_code(&cfg.room_code).map_err(|e| anyhow!(e))?;
    cfg.security.validate()?;
    if cfg.transport_mode == VlanTransportMode::RelayOnly && cfg.relay_addr.is_none() {
        return Err(anyhow!(
            "Relay Only mode requires a UDP relay server (--relay <host>:39661)"
        ));
    }
    if cfg.security.encryption == EncryptionMode::Disabled && cfg.mqtt_signal.is_some() {
        return Err(anyhow!(
            "EncryptionMode::Disabled is not allowed with MQTT signaling (prevents plaintext IP exposure on public brokers)"
        ));
    }
    let has_signaling =
        cfg.signal_addr.is_some() || cfg.signal_url.is_some() || cfg.mqtt_signal.is_some();
    if !has_signaling
        && cfg.security.encryption == EncryptionMode::Required
        && !cfg.security.has_passphrase()
    {
        return Err(anyhow!(
            "Headless VLAN mode (no signaling server) with encryption requires a passphrase; otherwise configure --signal <osf-relay-host>:39660 or --signal public"
        ));
    }
    let transport_mode = if cfg.relay_addr.is_none() {
        VlanTransportMode::P2pOnly
    } else {
        cfg.transport_mode
    };
    *stats.transport_mode.lock().unwrap() = transport_mode;
    stats.has_relay.store(
        cfg.relay_addr.is_some() && transport_mode != VlanTransportMode::P2pOnly,
        Ordering::Relaxed,
    );

    let identity = match cfg.security.identity_override.clone() {
        Some(id) => id,
        None => load_node_identity(cfg.security.identity_path.as_deref())?,
    };
    *stats.local_pubkey_hex.lock().unwrap() = Some(identity.public_key_hex());
    *stats.local_fingerprint.lock().unwrap() = Some(identity.fingerprint());

    let is_userspace_only = matches!(backend_mode, SessionBackendMode::Userspace(_));
    let (subnet_base, subnet_mask) = {
        let mut g = filter.write().unwrap();
        if is_userspace_only {
            g.preset = VlanPreset::Custom {
                target_ip: None,
                port_range: PortRange::single(OSF_FILE_TRANSFER_PORT),
            };
        }
        (g.subnet_base, g.subnet_mask)
    };

    let mut peer_table = PeerTable::with_subnet(subnet_base);
    let (
        peer_id,
        udp_token,
        is_host,
        host_peer_id,
        mut signal_reader,
        mut signal_writer,
        lan_probe_ref,
    ) = if let Some(ref sig_url) = cfg.signal_url {
        let joined = connect_signaling_url(
            sig_url,
            &room_code,
            &cfg.player_name,
            &identity,
            cfg.security.expected_owner_pubkey,
            &cfg.security.co_host_pubkeys,
            cfg.allow_insecure_signaling,
            cfg.enforce_ipc_remote_ip_policy,
            &stats,
            &event_tx,
        )
        .await?;
        stats.signaling_connected.store(true, Ordering::Relaxed);
        for ep in &joined.existing_peers {
            // Peers start unapproved until cryptographic auth + host approval completes!
            peer_table.ensure_peer_with_approval(ep, false);
        }
        (
            joined.peer_id,
            joined.udp_token,
            joined.is_host,
            joined.host_peer_id,
            Some(SignalReader::Tcp(joined.reader)),
            Some(SignalWriter::Tcp(joined.writer)),
            cfg.relay_addr.unwrap_or(joined.remote_addr),
        )
    } else if let Some(sig_addr) = cfg.signal_addr {
        let joined = connect_signaling(
            sig_addr,
            &room_code,
            &cfg.player_name,
            &identity,
            cfg.security.expected_owner_pubkey,
            &cfg.security.co_host_pubkeys,
            cfg.allow_insecure_signaling,
            cfg.enforce_ipc_remote_ip_policy,
            &stats,
            &event_tx,
        )
        .await?;
        stats.signaling_connected.store(true, Ordering::Relaxed);
        for ep in &joined.existing_peers {
            // Peers start unapproved until cryptographic auth + host approval completes!
            peer_table.ensure_peer_with_approval(ep, false);
        }
        (
            joined.peer_id,
            joined.udp_token,
            joined.is_host,
            joined.host_peer_id,
            Some(SignalReader::Tcp(joined.reader)),
            Some(SignalWriter::Tcp(joined.writer)),
            cfg.relay_addr.unwrap_or(sig_addr),
        )
    } else if let Some(ref mqtt_srv) = cfg.mqtt_signal {
        let pid = generate_random_peer_id(cfg.peer_id_override.clone());
        let mqtt_room_key = cfg
            .security
            .passphrase
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .and_then(|p| osf_core::mqtt_crypto::derive_room_key_from_passphrase(&room_code, p).ok());
        let (mqtt_r, mqtt_w, broker_addr) = connect_mqtt_signaling_with_policy(
            mqtt_srv,
            &room_code,
            &pid,
            mqtt_room_key,
            cfg.allow_insecure_signaling,
        )
        .await?;
        stats.signaling_connected.store(true, Ordering::Relaxed);
        let fallback_ref = cfg
            .relay_addr
            .filter(|a| a.is_ipv4() && !a.ip().is_loopback())
            .or_else(|| {
                (broker_addr.is_ipv4() && !broker_addr.ip().is_loopback()).then_some(broker_addr)
            })
            .unwrap_or_else(|| "1.1.1.1:80".parse().unwrap());
        let local_pk = identity.public_key_bytes();
        let (mqtt_is_host, mqtt_host_pid) = match cfg.security.expected_owner_pubkey {
            Some(owner_pk) => {
                let is_owner = local_pk == owner_pk;
                (is_owner, if is_owner { Some(pid.clone()) } else { None })
            }
            None => (true, Some(pid.clone())),
        };
        (
            pid,
            None,
            mqtt_is_host,
            mqtt_host_pid,
            Some(SignalReader::Mqtt(mqtt_r)),
            Some(SignalWriter::Mqtt(mqtt_w)),
            fallback_ref,
        )
    } else {
        stats.signaling_connected.store(false, Ordering::Relaxed);
        (
            normalize_peer_id(cfg.peer_id_override.clone()),
            None,
            false,
            None,
            None,
            None,
            cfg.relay_addr
                .unwrap_or_else(|| "1.1.1.1:80".parse().unwrap()),
        )
    };

    let local_ip = virtual_ip_for_peer_in_subnet(subnet_base, &peer_id);
    peer_table.set_local_ip(local_ip);
    *stats.peer_id.lock().unwrap() = Some(peer_id.clone());
    *stats.local_ip.lock().unwrap() = Some(local_ip);

    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let (tun_opt, _fw_guard) = if is_userspace_only {
        (None, None)
    } else {
        let tun = open_sync_tun(&TunConfig {
            name: cfg.adapter_name.clone(),
            address: local_ip,
            netmask: subnet_mask,
            mtu: cfg.mtu,
        })?;
        if stop.load(Ordering::Relaxed) {
            drop(tun);
            return Ok(());
        }

        let fw_adapter = cfg.adapter_name.clone();
        let fw_guard = tokio::task::spawn_blocking(move || {
            install_windows_firewall_rule(&fw_adapter, subnet_base, subnet_mask)
        })
        .await
        .ok()
        .flatten();
        (Some(tun), fw_guard)
    };

    let udp_v4 = Arc::new(bind_tuned_std_udp_socket()?);
    let local_port = udp_v4.local_addr()?.port();
    let udp_v6 = if cfg.enable_ipv6 && transport_mode != VlanTransportMode::RelayOnly {
        bind_tuned_std_udp_socket_v6().map(Arc::new)
    } else {
        None
    };
    let local_v6_port = udp_v6.as_ref().and_then(|s| s.local_addr().ok()).map(|a| a.port());
    let udp = DualUdp {
        v4: Arc::clone(&udp_v4),
        v6: udp_v6.clone(),
    };
    let detected_lan = detect_lan_endpoint(local_port, lan_probe_ref).await;
    let local_lan_ip = detected_lan.and_then(|a| match a.ip() {
        IpAddr::V4(v4) => Some(v4),
        _ => None,
    });
    let (stun_addr, lan_addr, extra_v6_addrs) = if transport_mode == VlanTransportMode::RelayOnly {
        (None, None, Vec::new())
    } else {
        let stun = match cfg.stun_server.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                discover_stun_endpoint(&udp_v4, s.trim(), cfg.enforce_ipc_remote_ip_policy).await
            }
            _ => None,
        };
        let mut extra_v6 = Vec::new();
        if let (Some(ref v6_sock), Some(v6_port)) = (&udp_v6, local_v6_port) {
            if let Some(s) = cfg.stun_server.as_deref() {
                if !s.trim().is_empty() {
                    if let Some(sv6) = discover_stun_endpoint_v6(
                        v6_sock,
                        s.trim(),
                        cfg.enforce_ipc_remote_ip_policy,
                    )
                    .await
                    {
                        extra_v6.push(sv6);
                    }
                }
            }
            if let Some(lv6) = detect_global_ipv6_endpoint(v6_port).await {
                if !extra_v6.contains(&lv6) {
                    extra_v6.push(lv6);
                }
            }
            if !extra_v6.is_empty() {
                info!("IPv6 Direct P2P candidates ready: {:?}", extra_v6);
            }
        }
        (stun, detected_lan, extra_v6)
    };
    *stats.public_addr.lock().unwrap() = stun_addr.or(lan_addr);
    let mcast_sock = if is_userspace_only {
        None
    } else {
        bind_minecraft_mcast_listener(local_lan_ip)
    };

    let mut coordinator_raw = RoomAccessCoordinator::new(
        &room_code,
        peer_id.clone(),
        cfg.player_name.clone(),
        identity,
        &cfg.security,
        is_host,
        host_peer_id,
        stun_addr,
        lan_addr,
    )?;
    if !extra_v6_addrs.is_empty() {
        coordinator_raw.set_extra_candidates(extra_v6_addrs.clone());
    }
    if !has_signaling && cfg.security.encryption == EncryptionMode::Required {
        coordinator_raw.set_headless_static_psk_enabled(true)?;
    }

    let enc_mode = coordinator_raw.encryption_mode();
    stats
        .is_host
        .store(coordinator_raw.is_host(), Ordering::Relaxed);
    *stats.host_ip.lock().unwrap() = if coordinator_raw.is_host() {
        Some(local_ip)
    } else {
        coordinator_raw
            .host_peer_id()
            .map(|hpid| peer_table.virtual_ip_for(hpid))
    };
    stats
        .is_co_host
        .store(coordinator_raw.is_co_host(), Ordering::Relaxed);
    stats
        .can_approve
        .store(coordinator_raw.can_approve_peers(), Ordering::Relaxed);
    stats.manual_approval_required.store(
        coordinator_raw.manual_approval_required(),
        Ordering::Relaxed,
    );
    stats.encrypted.store(
        enc_mode == EncryptionMode::Required,
        Ordering::Relaxed,
    );
    stats.ownership_verified.store(
        coordinator_raw.expected_owner_pubkey().is_some()
            && coordinator_raw.is_ownership_satisfied(),
        Ordering::Relaxed,
    );

    info!(
        "{} up: adapter={} ip={local_ip} mask={subnet_mask} subnet={subnet_base} room={room_code} peer={peer_id} signaling={} relay={:?} mode={} host={} e2ee={} manual_approval={} fingerprint={}",
        if is_userspace_only {
            "Userspace File Share (NO TUN)"
        } else {
            "Virtual LAN"
        },
        if is_userspace_only {
            "userspace-smoltcp"
        } else {
            cfg.adapter_name.as_str()
        },
        if cfg.signal_addr.is_some() || cfg.signal_url.is_some() {
            "osf-relay"
        } else if cfg.mqtt_signal.is_some() {
            "mqtt"
        } else {
            "headless"
        },
        cfg.relay_addr,
        transport_mode.as_str(),
        coordinator_raw.is_host(),
        enc_mode.as_str(),
        coordinator_raw.manual_approval_required(),
        coordinator_raw.identity().fingerprint(),
    );

    let relay_tx_seq = Arc::new(AtomicU64::new(1));
    if let Some(SignalWriter::Mqtt(ref mut writer)) = signal_writer {
        writer.set_bye_identity(
            coordinator_raw.identity().secret_seed_bytes(),
            coordinator_raw.local_hello_nonce(),
        );
    }

    if transport_mode != VlanTransportMode::P2pOnly {
        if let (Some(relay_addr), Some(ref tok)) = (cfg.relay_addr, udp_token) {
            let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
            if let Some(keepalive) = encode_relay_keepalive(&room_code, &peer_id, tok, seq) {
                let _ = udp.send_to(&keepalive, relay_addr);
            }
        }
    }

    let coordinator = Arc::new(RwLock::new(coordinator_raw));
    let peer_table = Arc::new(RwLock::new(peer_table));

    // Send initial endpoint-free `vlan_hello` (NEVER raw `IP:port`)
    let init_actions = coordinator.read().unwrap().initial_actions();
    dispatch_coordinator_actions(
        init_actions,
        &coordinator,
        &peer_table,
        &mut signal_writer,
        &udp,
        &peer_id,
        transport_mode,
        &stats,
        &event_tx,
    )
    .await;

    let session_stop = Arc::new(AtomicBool::new(false));
    let filter_version = Arc::new(AtomicU64::new(0));

    let (backend, tun_interrupt, userspace_port, tcp_handle) = match backend_mode {
        SessionBackendMode::Tun => {
            let tun = tun_opt.expect("TUN device initialized");
            let interrupt = Arc::new(InterruptEvent::new()?);
            let backend = PacketBackend::Tun {
                tun,
                interrupt: Arc::clone(&interrupt),
            };
            (backend, Some(interrupt), None, None)
        }
        SessionBackendMode::Userspace(net_ready_tx) => {
            let (port, net_handle, tcp_handle) = UserspaceNetStack::start(
                local_ip,
                cfg.mtu,
                OSF_FILE_TRANSFER_PORT,
                Arc::clone(&stop),
                Arc::clone(&session_stop),
            )?;
            let _ = net_ready_tx.send(net_handle);
            let backend = PacketBackend::Userspace {
                port: Arc::clone(&port),
            };
            (backend, None, Some(port), Some(tcp_handle))
        }
    };

    let flow_table = Arc::new(std::sync::Mutex::new(OutboundFlowTable::new()));
    let accepted_bridge_routes = Arc::new(RwLock::new(
        cfg.accepted_bridge_routes
            .iter()
            .filter(|r| r.validate(subnet_base, subnet_mask).is_ok())
            .cloned()
            .collect::<Vec<_>>(),
    ));
    let mut route_manager = SplitTunnelRouteManager::new(cfg.adapter_name.clone());

    let bridge_proxy: Option<Arc<BridgeProxyHandle>> =
        if !is_userspace_only && enc_mode == EncryptionMode::Required {
            let initial_bridge = if cfg.bridge.validate(subnet_base, subnet_mask).is_ok() {
                cfg.bridge.clone()
            } else {
                warn!("Initial LAN bridge config failed validation; starting with bridge disabled");
                LanBridgeConfig::default()
            };
            {
                let mut coord = coordinator.write().unwrap();
                let _ = coord.set_local_bridge_config(initial_bridge.clone());
            }
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<(String, Vec<u8>)>(256);
            match BridgeProxyHandle::start(
                local_ip,
                cfg.mtu,
                initial_bridge,
                reply_tx,
                tokio::runtime::Handle::current(),
                Arc::clone(&stop),
                Arc::clone(&session_stop),
            ) {
                Ok(handle) => {
                    let udp_r = udp.clone();
                    let coord_r = Arc::clone(&coordinator);
                    let pt_r = Arc::clone(&peer_table);
                    let stats_r = Arc::clone(&stats);
                    let stop_r = Arc::clone(&stop);
                    let sstop_r = Arc::clone(&session_stop);
                    let rc_r = room_code.clone();
                    let pid_r = peer_id.clone();
                    let relay_r = cfg.relay_addr;
                    let tok_r = udp_token;
                    let seq_r = Arc::clone(&relay_tx_seq);
                    tokio::spawn(async move {
                        let mut frame_buf = Vec::with_capacity(2048);
                        while !stop_r.load(Ordering::Relaxed) && !sstop_r.load(Ordering::SeqCst) {
                            let Some((target_pid, pkt)) = reply_rx.recv().await else {
                                break;
                            };
                            frame_buf.clear();
                            let direct_opt = {
                                let pt = pt_r.read().unwrap();
                                let coord = coord_r.read().unwrap();
                                if coord
                                    .seal_unicast_into(&target_pid, &pkt, &mut frame_buf)
                                    .is_err()
                                {
                                    continue;
                                }
                                if transport_mode == VlanTransportMode::RelayOnly {
                                    None
                                } else {
                                    pt.direct_addr_for_peer(&target_pid)
                                }
                            };
                            if let Some(direct_addr) = direct_opt {
                                if udp_r.send_to(&frame_buf, direct_addr).is_ok() {
                                    stats_r.tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats_r.direct_tx_packets.fetch_add(1, Ordering::Relaxed);
                                    stats_r.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                }
                            } else if transport_mode != VlanTransportMode::P2pOnly {
                                if let (Some(relay_addr), Some(ref tok)) = (relay_r, tok_r) {
                                    let seq = seq_r.fetch_add(1, Ordering::Relaxed);
                                    if let Some(rpkt) =
                                        encode_relay_payload(&rc_r, &pid_r, tok, seq, &frame_buf)
                                    {
                                        if udp_r.send_to(&rpkt, relay_addr).is_ok() {
                                            stats_r.tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats_r.relay_tx_packets.fetch_add(1, Ordering::Relaxed);
                                            stats_r
                                                .tx_bytes
                                                .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }
                    });
                    Some(Arc::new(handle))
                }
                Err(err) => {
                    warn!("Failed to start userspace LAN bridge proxy: {err}");
                    None
                }
            }
        } else {
            None
        };

    let tx_handle = {
        let backend = backend.clone();
        let udp = udp.clone();
        let coordinator = Arc::clone(&coordinator);
        let peer_table = Arc::clone(&peer_table);
        let filter = Arc::clone(&filter);
        let filter_version = Arc::clone(&filter_version);
        let flow_table = Arc::clone(&flow_table);
        let accepted_bridge_routes = Arc::clone(&accepted_bridge_routes);
        let stats = Arc::clone(&stats);
        let stop = Arc::clone(&stop);
        let session_stop = Arc::clone(&session_stop);
        let room_code = room_code.clone();
        let peer_id = peer_id.clone();
        let relay_addr = cfg.relay_addr;
        let relay_tx_seq = Arc::clone(&relay_tx_seq);
        std::thread::Builder::new()
            .name("osf-vlan-tx".to_string())
            .spawn(move || {
                run_tun_tx_loop(
                    backend,
                    udp,
                    coordinator,
                    peer_table,
                    filter,
                    filter_version,
                    flow_table,
                    accepted_bridge_routes,
                    stats,
                    stop,
                    session_stop,
                    room_code,
                    peer_id,
                    relay_addr,
                    udp_token,
                    relay_tx_seq,
                    transport_mode,
                    has_signaling,
                    enc_mode,
                );
            })
            .context("failed to spawn osf-vlan-tx thread")?
    };

    let pending_stun_v4: PendingStunSlot = Arc::new(Mutex::new(None));
    let pending_stun_v6: PendingStunSlot = Arc::new(Mutex::new(None));

    let rx_handle = {
        let backend = backend.clone();
        let recv_sock = Arc::clone(&udp_v4);
        let pending_stun = Arc::clone(&pending_stun_v4);
        let udp = udp.clone();
        let coordinator = Arc::clone(&coordinator);
        let peer_table = Arc::clone(&peer_table);
        let filter = Arc::clone(&filter);
        let filter_version = Arc::clone(&filter_version);
        let flow_table = Arc::clone(&flow_table);
        let bridge_proxy = bridge_proxy.clone();
        let accepted_bridge_routes = Arc::clone(&accepted_bridge_routes);
        let stats = Arc::clone(&stats);
        let stop = Arc::clone(&stop);
        let session_stop = Arc::clone(&session_stop);
        let peer_id = peer_id.clone();
        std::thread::Builder::new()
            .name("osf-vlan-rx".to_string())
            .spawn(move || {
                run_udp_rx_loop(
                    backend,
                    recv_sock,
                    pending_stun,
                    udp,
                    coordinator,
                    peer_table,
                    filter,
                    filter_version,
                    flow_table,
                    bridge_proxy,
                    accepted_bridge_routes,
                    stats,
                    stop,
                    session_stop,
                    peer_id,
                    local_ip,
                    transport_mode,
                    has_signaling,
                    enc_mode,
                );
            })
            .context("failed to spawn osf-vlan-rx thread")?
    };

    let rx_v6_handle = if let Some(v6_sock) = udp_v6.clone() {
        let backend = backend.clone();
        let pending_stun = Arc::clone(&pending_stun_v6);
        let udp = udp.clone();
        let coordinator = Arc::clone(&coordinator);
        let peer_table = Arc::clone(&peer_table);
        let filter = Arc::clone(&filter);
        let filter_version = Arc::clone(&filter_version);
        let flow_table = Arc::clone(&flow_table);
        let bridge_proxy = bridge_proxy.clone();
        let accepted_bridge_routes = Arc::clone(&accepted_bridge_routes);
        let stats = Arc::clone(&stats);
        let stop = Arc::clone(&stop);
        let session_stop = Arc::clone(&session_stop);
        let peer_id = peer_id.clone();
        Some(
            std::thread::Builder::new()
                .name("osf-vlan-rx-v6".to_string())
                .spawn(move || {
                    run_udp_rx_loop(
                        backend,
                        v6_sock,
                        pending_stun,
                        udp,
                        coordinator,
                        peer_table,
                        filter,
                        filter_version,
                        flow_table,
                        bridge_proxy,
                        accepted_bridge_routes,
                        stats,
                        stop,
                        session_stop,
                        peer_id,
                        local_ip,
                        transport_mode,
                        has_signaling,
                        enc_mode,
                    );
                })
                .context("failed to spawn osf-vlan-rx-v6 thread")?,
        )
    } else {
        None
    };

    let data_plane_guard = DataPlaneThreadsGuard {
        session_stop: Arc::clone(&session_stop),
        tun_interrupt,
        userspace_port,
        local_port,
        local_v6_port,
        tx_handle: Some(tx_handle),
        rx_handle: Some(rx_handle),
        rx_v6_handle,
        tcp_handle,
    };

    let mut mcast_buf = vec![0u8; 2048];
    let mut signal_line = String::new();
    let mut keepalive_tick = tokio::time::interval(Duration::from_secs(10));
    let mut punch_tick = tokio::time::interval(Duration::from_secs(2));
    let mut stop_tick = tokio::time::interval(Duration::from_millis(250));
    let mut punch_ticks: u64 = 0;
    let mut bcast_limiter = BroadcastRateLimiter::new();
    let has_tcp_relay_signaling = cfg.signal_addr.is_some() || cfg.signal_url.is_some();
    let mut tcp_signal_lost_since: Option<tokio::time::Instant> = None;
    let mut last_mqtt_rx = tokio::time::Instant::now();
    let mut last_local_v4: Option<IpAddr> = lan_addr.map(|a| a.ip());
    let mut last_local_v6: Option<IpAddr> = extra_v6_addrs
        .iter()
        .find(|a| a.is_ipv6())
        .map(|a| a.ip());
    let mut last_endpoints = (stun_addr, lan_addr, extra_v6_addrs.clone());
    let mut last_stun_recheck = tokio::time::Instant::now();
    let mut pending_endpoint_refresh = false;

    while !stop.load(Ordering::Relaxed) {
        tokio::select! {
            _ = stop_tick.tick() => {}
            cmd_opt = async {
                match ctrl_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<VlanControlCommand>>().await,
                }
            } => {
                match cmd_opt {
                    Some(VlanControlCommand::UpdateFilter(next_filter)) => {
                        let current_matches_subnet = {
                            let cur = filter.read().unwrap();
                            next_filter.subnet_base == cur.subnet_base
                                && next_filter.subnet_mask == cur.subnet_mask
                        };
                        if !is_userspace_only && current_matches_subnet {
                            if let Err(err) = next_filter.validate() {
                                warn!("Ignored invalid VLAN filter update: {err}");
                            } else {
                                *filter.write().unwrap() = next_filter;
                                if let Ok(mut ft) = flow_table.lock() {
                                    ft.clear();
                                }
                                filter_version.fetch_add(1, Ordering::Release);
                            }
                        } else if !is_userspace_only {
                            warn!("Ignored invalid VLAN filter update: subnet change is forbidden mid-session");
                        }
                    }
                    Some(VlanControlCommand::UpdateBridge(next_bridge)) => {
                        if !is_userspace_only && enc_mode == EncryptionMode::Required {
                            if let Err(err) = next_bridge.validate(subnet_base, subnet_mask) {
                                warn!("Ignored invalid LAN bridge update: {err}");
                            } else {
                                if let Some(ref bp) = bridge_proxy {
                                    bp.update_config(next_bridge.clone());
                                }
                                let actions = coordinator
                                    .write()
                                    .unwrap()
                                    .set_local_bridge_config(next_bridge);
                                dispatch_coordinator_actions(
                                    actions,
                                    &coordinator,
                                    &peer_table,
                                    &mut signal_writer,
                                    &udp,
                                    &peer_id,
                                    transport_mode,
                                    &stats,
                                    &event_tx,
                                )
                                .await;
                            }
                        }
                    }
                    Some(VlanControlCommand::UpdateAcceptedBridgeRoutes(next_routes)) => {
                        if !is_userspace_only && enc_mode == EncryptionMode::Required {
                            let valid: Vec<AcceptedBridgeRoute> = next_routes
                                .into_iter()
                                .filter(|r| match r.validate(subnet_base, subnet_mask) {
                                    Ok(()) => true,
                                    Err(err) => {
                                        warn!("Ignored invalid accepted bridge route: {err}");
                                        false
                                    }
                                })
                                .collect();
                            *accepted_bridge_routes.write().unwrap() = valid.clone();
                            let desired = coordinator
                                .read()
                                .unwrap()
                                .active_accepted_bridge_cidrs(&valid);
                            route_manager.sync_routes(&desired);
                            if let Ok(mut ft) = flow_table.lock() {
                                ft.clear();
                            }
                        }
                    }
                    Some(cmd) => {
                        let (co_hosts_hex_opt, actions) = {
                            let mut coord = coordinator.write().unwrap();
                            let co_hosts = if let VlanControlCommand::SetCoHosts { ref co_hosts } = cmd {
                                if coord.is_host() {
                                    Some(co_hosts.iter().map(hex::encode).collect::<Vec<_>>())
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            let actions = coord.handle_command(cmd);
                            stats
                                .is_co_host
                                .store(coord.is_co_host(), Ordering::Relaxed);
                            stats
                                .can_approve
                                .store(coord.can_approve_peers(), Ordering::Relaxed);
                            (co_hosts, actions)
                        };
                        if let Some(hex_list) = co_hosts_hex_opt {
                            if let Some(SignalWriter::Tcp(ref mut writer)) = signal_writer {
                                let msg = serde_json::json!({
                                    "type": "set_co_hosts",
                                    "co_hosts": hex_list,
                                });
                                if let Ok(mut line) = serde_json::to_string(&msg) {
                                    line.push('\n');
                                    let _ = writer.write_all(line.as_bytes()).await;
                                }
                            }
                        }
                        dispatch_coordinator_actions(
                            actions,
                            &coordinator,
                            &peer_table,
                            &mut signal_writer,
                            &udp,
                            &peer_id,
                            transport_mode,
                            &stats,
                            &event_tx,
                        ).await;
                    }
                    None => {
                        ctrl_rx = None;
                    }
                }
            }
            _ = keepalive_tick.tick() => {
                if let Some(ref bp) = bridge_proxy {
                    stats
                        .bridge_active_conns
                        .store(bp.active_conns(), Ordering::Relaxed);
                }
                if !is_userspace_only && enc_mode == EncryptionMode::Required {
                    let desired = {
                        let accepted = accepted_bridge_routes.read().unwrap();
                        coordinator
                            .read()
                            .unwrap()
                            .active_accepted_bridge_cidrs(&accepted)
                    };
                    route_manager.sync_routes(&desired);
                }
                if transport_mode != VlanTransportMode::P2pOnly {
                    if let (Some(relay_addr), Some(ref tok)) = (cfg.relay_addr, udp_token) {
                        let seq = relay_tx_seq.fetch_add(1, Ordering::Relaxed);
                        if let Some(keepalive) = encode_relay_keepalive(&room_code, &peer_id, tok, seq) {
                            let _ = udp.send_to(&keepalive, relay_addr);
                        }
                    }
                }
                if transport_mode != VlanTransportMode::RelayOnly {
                    let cur_v4 = detect_lan_endpoint(local_port, lan_probe_ref)
                        .await
                        .map(|a| a.ip());
                    let cur_v6 = match local_v6_port {
                        Some(p) => detect_global_ipv6_endpoint(p).await.map(|a| a.ip()),
                        None => None,
                    };
                    if (cur_v4, cur_v6) != (last_local_v4, last_local_v6)
                        && (cur_v4.is_some() || cur_v6.is_some())
                    {
                        info!(
                            "Local network interface changed ({last_local_v4:?}/{last_local_v6:?} -> {cur_v4:?}/{cur_v6:?}); refreshing endpoints"
                        );
                        last_local_v4 = cur_v4;
                        last_local_v6 = cur_v6;
                        pending_endpoint_refresh = true;
                        if cfg.mqtt_signal.is_some() && signal_writer.is_some() {
                            signal_writer = None;
                            signal_reader = None;
                            stats.signaling_connected.store(false, Ordering::Relaxed);
                        } else if signal_writer.is_some() {
                            let new_endpoints = discover_live_network_endpoints(
                                &udp_v4,
                                &pending_stun_v4,
                                local_port,
                                udp_v6.as_ref(),
                                &pending_stun_v6,
                                local_v6_port,
                                cfg.stun_server.as_deref(),
                                lan_probe_ref,
                                transport_mode,
                                cfg.enforce_ipc_remote_ip_policy,
                            )
                            .await;
                            last_stun_recheck = tokio::time::Instant::now();
                            last_endpoints = new_endpoints.clone();
                            *stats.public_addr.lock().unwrap() =
                                new_endpoints.0.or(new_endpoints.1);
                            peer_table.write().unwrap().clear_all_direct_paths();
                            let actions = coordinator
                                .write()
                                .unwrap()
                                .refresh_local_network_endpoints(
                                    new_endpoints.0,
                                    new_endpoints.1,
                                    new_endpoints.2,
                                );
                            pending_endpoint_refresh = false;
                            dispatch_coordinator_actions(
                                actions,
                                &coordinator,
                                &peer_table,
                                &mut signal_writer,
                                &udp,
                                &peer_id,
                                transport_mode,
                                &stats,
                                &event_tx,
                            )
                            .await;
                        }
                    }
                }
                match signal_writer.as_mut() {
                    Some(SignalWriter::Tcp(writer)) => {
                        if writer.write_all(b"{\"type\":\"ping\"}\n").await.is_err() {
                            signal_writer = None;
                            signal_reader = None;
                            stats.signaling_connected.store(false, Ordering::Relaxed);
                            if has_tcp_relay_signaling {
                                tcp_signal_lost_since.get_or_insert_with(tokio::time::Instant::now);
                            }
                        } else {
                            tcp_signal_lost_since = None;
                        }
                    }
                    Some(SignalWriter::Mqtt(writer)) => {
                        if last_mqtt_rx.elapsed() >= MQTT_RX_LIVENESS_TIMEOUT {
                            warn!(
                                "MQTT signaling PINGRESP timeout ({:?} without broker activity); reconnecting",
                                last_mqtt_rx.elapsed()
                            );
                            signal_writer = None;
                            signal_reader = None;
                            stats.signaling_connected.store(false, Ordering::Relaxed);
                            pending_endpoint_refresh = true;
                        } else if writer.send_ping().await.is_err() {
                            signal_writer = None;
                            signal_reader = None;
                            stats.signaling_connected.store(false, Ordering::Relaxed);
                        } else {
                            let (direct_peers, total_peers) = peer_table.read().unwrap().counts();
                            if total_peers == 0 {
                                let hello_actions = coordinator.read().unwrap().initial_actions();
                                dispatch_coordinator_actions(
                                    hello_actions,
                                    &coordinator,
                                    &peer_table,
                                    &mut signal_writer,
                                    &udp,
                                    &peer_id,
                                    transport_mode,
                                    &stats,
                                    &event_tx,
                                ).await;
                            } else if direct_peers == 0
                                && transport_mode != VlanTransportMode::RelayOnly
                                && last_stun_recheck.elapsed() >= STUN_RECHECK_COOLDOWN
                            {
                                last_stun_recheck = tokio::time::Instant::now();
                                let new_endpoints = discover_live_network_endpoints(
                                    &udp_v4,
                                    &pending_stun_v4,
                                    local_port,
                                    udp_v6.as_ref(),
                                    &pending_stun_v6,
                                    local_v6_port,
                                    cfg.stun_server.as_deref(),
                                    lan_probe_ref,
                                    transport_mode,
                                    cfg.enforce_ipc_remote_ip_policy,
                                )
                                .await;
                                if new_endpoints != last_endpoints {
                                    info!(
                                        "External NAT/IPv6 endpoints changed while peers offline; refreshing handshake"
                                    );
                                    last_endpoints = new_endpoints.clone();
                                    *stats.public_addr.lock().unwrap() =
                                        new_endpoints.0.or(new_endpoints.1);
                                    peer_table.write().unwrap().clear_all_direct_paths();
                                    let (actions, seed, new_nonce) = {
                                        let mut c = coordinator.write().unwrap();
                                        let a = c.refresh_local_network_endpoints(
                                            new_endpoints.0,
                                            new_endpoints.1,
                                            new_endpoints.2,
                                        );
                                        (a, c.identity().secret_seed_bytes(), c.local_hello_nonce())
                                    };
                                    if let Some(SignalWriter::Mqtt(ref mut w)) = signal_writer {
                                        w.set_bye_identity(seed, new_nonce);
                                    }
                                    dispatch_coordinator_actions(
                                        actions,
                                        &coordinator,
                                        &peer_table,
                                        &mut signal_writer,
                                        &udp,
                                        &peer_id,
                                        transport_mode,
                                        &stats,
                                        &event_tx,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    None => {
                        if has_tcp_relay_signaling {
                            let since = *tcp_signal_lost_since
                                .get_or_insert_with(tokio::time::Instant::now);
                            let direct_peers = peer_table.read().unwrap().counts().0;
                            let grace = if direct_peers == 0 {
                                Duration::from_secs(10)
                            } else {
                                Duration::from_secs(45)
                            };
                            if since.elapsed() >= grace {
                                warn!(
                                    "TCP osf-relay signaling lost for {:?} (direct_peers={direct_peers}); exiting session for supervisor reconnect",
                                    since.elapsed()
                                );
                                return Err(anyhow!("signaling connection lost (osf-relay)"));
                            }
                        } else if let Some(ref mqtt_srv) = cfg.mqtt_signal {
                            let mqtt_room_key = cfg
                                .security
                                .passphrase
                                .as_deref()
                                .filter(|p| !p.trim().is_empty())
                                .and_then(|p| {
                                    osf_core::mqtt_crypto::derive_room_key_from_passphrase(
                                        &room_code, p,
                                    )
                                    .ok()
                                });
                            if let Ok((mqtt_r, mut mqtt_w, _)) = connect_mqtt_signaling_with_policy(
                                mqtt_srv,
                                &room_code,
                                &peer_id,
                                mqtt_room_key,
                                cfg.allow_insecure_signaling,
                            )
                            .await
                            {
                                last_mqtt_rx = tokio::time::Instant::now();
                                let new_endpoints = discover_live_network_endpoints(
                                    &udp_v4,
                                    &pending_stun_v4,
                                    local_port,
                                    udp_v6.as_ref(),
                                    &pending_stun_v6,
                                    local_v6_port,
                                    cfg.stun_server.as_deref(),
                                    lan_probe_ref,
                                    transport_mode,
                                    cfg.enforce_ipc_remote_ip_policy,
                                )
                                .await;
                                last_stun_recheck = tokio::time::Instant::now();
                                let endpoints_changed = new_endpoints != last_endpoints;
                                let no_direct = peer_table.read().unwrap().counts().0 == 0;
                                let actions =
                                    if pending_endpoint_refresh || endpoints_changed || no_direct {
                                        last_endpoints = new_endpoints.clone();
                                        *stats.public_addr.lock().unwrap() =
                                            new_endpoints.0.or(new_endpoints.1);
                                        peer_table.write().unwrap().clear_all_direct_paths();
                                        let mut c = coordinator.write().unwrap();
                                        let a = c.refresh_local_network_endpoints(
                                            new_endpoints.0,
                                            new_endpoints.1,
                                            new_endpoints.2,
                                        );
                                        let (seed, nonce) = (
                                            c.identity().secret_seed_bytes(),
                                            c.local_hello_nonce(),
                                        );
                                        mqtt_w.set_bye_identity(seed, nonce);
                                        pending_endpoint_refresh = false;
                                        info!(
                                            "MQTT reconnected; refreshed local endpoints and rotated hello_nonce (changed={endpoints_changed}, no_direct={no_direct})"
                                        );
                                        a
                                    } else {
                                        let c = coordinator.read().unwrap();
                                        let (seed, nonce) = (
                                            c.identity().secret_seed_bytes(),
                                            c.local_hello_nonce(),
                                        );
                                        mqtt_w.set_bye_identity(seed, nonce);
                                        c.initial_actions()
                                    };
                                signal_reader = Some(SignalReader::Mqtt(mqtt_r));
                                signal_writer = Some(SignalWriter::Mqtt(mqtt_w));
                                stats.signaling_connected.store(true, Ordering::Relaxed);
                                dispatch_coordinator_actions(
                                    actions,
                                    &coordinator,
                                    &peer_table,
                                    &mut signal_writer,
                                    &udp,
                                    &peer_id,
                                    transport_mode,
                                    &stats,
                                    &event_tx,
                                ).await;
                            }
                        }
                    }
                }
            }
            _ = punch_tick.tick() => {
                punch_ticks = punch_ticks.saturating_add(1);
                let total_peers_count = {
                    let mut pt = peer_table.write().unwrap();
                    pt.expire_stale(DIRECT_PEER_TIMEOUT);
                    let coord = coordinator.read().unwrap();
                    sync_peer_stats(&pt, &coord, &stats);
                    pt.counts().1
                };
                if cfg.mqtt_signal.is_some()
                    && punch_ticks == 2
                    && total_peers_count == 0
                    && signal_writer.is_some()
                {
                    let hello_actions = coordinator.read().unwrap().initial_actions();
                    dispatch_coordinator_actions(
                        hello_actions,
                        &coordinator,
                        &peer_table,
                        &mut signal_writer,
                        &udp,
                        &peer_id,
                        transport_mode,
                        &stats,
                        &event_tx,
                    ).await;
                }
                let retry_actions = coordinator.write().unwrap().retry_pending_handshakes();
                dispatch_coordinator_actions(
                    retry_actions,
                    &coordinator,
                    &peer_table,
                    &mut signal_writer,
                    &udp,
                    &peer_id,
                    transport_mode,
                    &stats,
                    &event_tx,
                ).await;

                if transport_mode != VlanTransportMode::RelayOnly {
                    let punch_packets: Vec<(Vec<u8>, SocketAddr)> = {
                        let pt = peer_table.read().unwrap();
                        let coord = coordinator.read().unwrap();
                        let mut out = Vec::new();
                        match enc_mode {
                            EncryptionMode::Required => {
                                for (target_pid, addrs) in pt.punch_targets_by_peer() {
                                    for addr in addrs {
                                        if !crate::transport::is_valid_peer_candidate(addr) {
                                            continue;
                                        }
                                        if let Some(ping) =
                                            coord.issue_punch_ping_for_addr(&target_pid, addr)
                                        {
                                            out.push((ping, addr));
                                        }
                                    }
                                }
                            }
                            EncryptionMode::Disabled => {
                                if let Some(ping) = (OsfpPunch {
                                    kind: PunchKind::Ping,
                                    peer_id: peer_id.clone(),
                                }).encode() {
                                    for target in pt.punch_targets() {
                                        out.push((ping.clone(), target));
                                    }
                                }
                            }
                        }
                        out
                    };
                    for (pkt, addr) in punch_packets {
                        let _ = udp.send_to(&pkt, addr);
                    }
                }
            }
            sig_ev = read_next_signal(&mut signal_reader, &mut signal_line) => {
                match sig_ev {
                    SignalInbound::Closed => {
                        signal_reader = None;
                        signal_writer = None;
                        stats.signaling_connected.store(false, Ordering::Relaxed);
                        if has_tcp_relay_signaling {
                            tcp_signal_lost_since.get_or_insert_with(tokio::time::Instant::now);
                        }
                        warn!("Signaling server connection closed");
                    }
                    SignalInbound::Mqtt(MqttSignalIncoming::Pong) => {
                        last_mqtt_rx = tokio::time::Instant::now();
                    }
                    SignalInbound::Mqtt(MqttSignalIncoming::Signal { from_peer, payload }) => {
                        last_mqtt_rx = tokio::time::Instant::now();
                        let actions = coordinator.write().unwrap().on_signal(&from_peer, &payload);
                        dispatch_coordinator_actions(
                            actions,
                            &coordinator,
                            &peer_table,
                            &mut signal_writer,
                            &udp,
                            &peer_id,
                            transport_mode,
                            &stats,
                            &event_tx,
                        ).await;
                        sync_split_tunnel_routes_if_any(
                            is_userspace_only,
                            enc_mode,
                            &accepted_bridge_routes,
                            &coordinator,
                            &mut route_manager,
                        );
                    }
                    SignalInbound::Mqtt(MqttSignalIncoming::PeerLeft {
                        peer_id: pid,
                        identity_pk,
                        bye_nonce,
                        bye_sig,
                    }) => {
                        last_mqtt_rx = tokio::time::Instant::now();
                        let verified = coordinator.read().unwrap().verify_peer_mqtt_bye(
                            &pid,
                            identity_pk.as_deref(),
                            bye_nonce.as_deref(),
                            bye_sig.as_deref(),
                        );
                        if !verified {
                            debug!("Ignored unauthenticated MQTT bye for peer {pid}");
                            continue;
                        }
                        peer_table.write().unwrap().remove_peer(&pid);
                        let actions = coordinator.write().unwrap().on_peer_left(&pid, None);
                        dispatch_coordinator_actions(
                            actions,
                            &coordinator,
                            &peer_table,
                            &mut signal_writer,
                            &udp,
                            &peer_id,
                            transport_mode,
                            &stats,
                            &event_tx,
                        ).await;
                        sync_split_tunnel_routes_if_any(
                            is_userspace_only,
                            enc_mode,
                            &accepted_bridge_routes,
                            &coordinator,
                            &mut route_manager,
                        );
                    }
                    SignalInbound::TcpLine(line) => {
                        if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
                            match val.get("type").and_then(|v| v.as_str()) {
                                Some("peer_joined") => {
                                    if let Some(pid) = val.get("peer_id").and_then(|v| v.as_str()) {
                                        peer_table.write().unwrap().ensure_peer_with_approval(pid, false);
                                        let actions = coordinator.write().unwrap().on_peer_joined(pid);
                                        dispatch_coordinator_actions(
                                            actions,
                                            &coordinator,
                                            &peer_table,
                                            &mut signal_writer,
                                            &udp,
                                            &peer_id,
                                            transport_mode,
                                            &stats,
                                            &event_tx,
                                        ).await;
                                    }
                                }
                                Some("peer_left") => {
                                    if let Some(pid) = val.get("peer_id").and_then(|v| v.as_str()) {
                                        peer_table.write().unwrap().remove_peer(pid);
                                        let new_host = val.get("host_peer_id").and_then(|v| v.as_str());
                                        let actions = coordinator.write().unwrap().on_peer_left(pid, new_host);
                                        dispatch_coordinator_actions(
                                            actions,
                                            &coordinator,
                                            &peer_table,
                                            &mut signal_writer,
                                            &udp,
                                            &peer_id,
                                            transport_mode,
                                            &stats,
                                            &event_tx,
                                        ).await;
                                        sync_split_tunnel_routes_if_any(
                                            is_userspace_only,
                                            enc_mode,
                                            &accepted_bridge_routes,
                                            &coordinator,
                                            &mut route_manager,
                                        );
                                    }
                                }
                                Some("signal") => {
                                    if let (Some(from_peer), Some(payload)) = (
                                        val.get("from_peer").and_then(|v| v.as_str()),
                                        val.get("payload"),
                                    ) {
                                        let actions = coordinator.write().unwrap().on_signal(from_peer, payload);
                                        dispatch_coordinator_actions(
                                            actions,
                                            &coordinator,
                                            &peer_table,
                                            &mut signal_writer,
                                            &udp,
                                            &peer_id,
                                            transport_mode,
                                            &stats,
                                            &event_tx,
                                        ).await;
                                        sync_split_tunnel_routes_if_any(
                                            is_userspace_only,
                                            enc_mode,
                                            &accepted_bridge_routes,
                                            &coordinator,
                                            &mut route_manager,
                                        );
                                    }
                                }
                                _ => {}
                            }
                        }
                        if coordinator.read().unwrap().is_ownership_mismatched() {
                            break;
                        }
                    }
                }
                if coordinator.read().unwrap().is_ownership_mismatched() {
                    break;
                }
            }
            mcast_res = async {
                match mcast_sock.as_ref() {
                    Some(s) => s.recv_from(&mut mcast_buf).await,
                    None => std::future::pending::<std::io::Result<(usize, SocketAddr)>>().await,
                }
            } => {
                if let Ok((len, src_addr)) = mcast_res {
                    let from_local = match src_addr.ip() {
                        IpAddr::V4(src_v4) => {
                            Some(src_v4) == local_lan_ip || src_v4.is_loopback()
                        }
                        _ => false,
                    };
                    if from_local && is_minecraft_lan_announcement(&mcast_buf[..len]) {
                        let allowed = {
                            let g = filter.read().unwrap();
                            g.allows_packet(MINECRAFT_MCAST_IP, None, Some(MINECRAFT_MCAST_PORT))
                        };
                        if allowed && bcast_limiter.allow() {
                            let pkt = build_ipv4_udp_packet(
                                local_ip,
                                MINECRAFT_MCAST_IP,
                                MINECRAFT_MCAST_PORT,
                                MINECRAFT_MCAST_PORT,
                                &mcast_buf[..len],
                            );
                            let pt = peer_table.read().unwrap();
                            let coord = coordinator.read().unwrap();
                            send_broadcast_ipv4(
                                &pkt,
                                &coord,
                                &pt,
                                &udp,
                                &room_code,
                                &peer_id,
                                cfg.relay_addr,
                                udp_token.as_ref(),
                                &relay_tx_seq,
                                transport_mode,
                                &stats,
                            );
                        }
                    }
                }
            }
        }
    }

    drop(data_plane_guard);

    match signal_writer {
        Some(SignalWriter::Tcp(ref mut writer)) => {
            let _ = writer.write_all(b"{\"type\":\"leave_room\"}\n").await;
        }
        Some(SignalWriter::Mqtt(ref mut writer)) => {
            writer.send_bye_and_disconnect().await;
        }
        None => {}
    }
    if let crate::approval::OwnershipState::Mismatch { reason, .. } =
        coordinator.read().unwrap().ownership_state()
    {
        return Err(anyhow!("Room ownership mismatch: {reason}"));
    }
    info!("Virtual LAN stopped.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlan_stats_apply_snapshot_preserves_all_fields() {
        let src = VlanStats::default();
        src.running.store(true, Ordering::Relaxed);
        src.userspace_only.store(true, Ordering::Relaxed);
        src.signaling_connected.store(true, Ordering::Relaxed);
        src.has_relay.store(true, Ordering::Relaxed);
        src.is_host.store(true, Ordering::Relaxed);
        src.is_co_host.store(false, Ordering::Relaxed);
        src.can_approve.store(true, Ordering::Relaxed);
        src.manual_approval_required.store(true, Ordering::Relaxed);
        src.encrypted.store(true, Ordering::Relaxed);
        *src.transport_mode.lock().unwrap() = VlanTransportMode::RelayOnly;
        src.tx_packets.store(12, Ordering::Relaxed);
        src.direct_tx_packets.store(5, Ordering::Relaxed);
        src.relay_tx_packets.store(7, Ordering::Relaxed);
        src.rx_packets.store(20, Ordering::Relaxed);
        src.tx_bytes.store(1200, Ordering::Relaxed);
        src.rx_bytes.store(2400, Ordering::Relaxed);
        src.dropped_packets.store(3, Ordering::Relaxed);
        src.auth_failures.store(1, Ordering::Relaxed);
        src.direct_peers.store(1, Ordering::Relaxed);
        src.total_peers.store(2, Ordering::Relaxed);
        *src.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        *src.host_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        *src.peer_id.lock().unwrap() = Some("peer1234".to_string());
        *src.local_pubkey_hex.lock().unwrap() = Some("aa".repeat(32));
        *src.local_fingerprint.lock().unwrap() = Some("1122-3344".to_string());
        src.ownership_verified.store(true, Ordering::Relaxed);

        let snap = src.snapshot();
        let dst = VlanStats::default();
        dst.apply_snapshot(snap.clone());
        let roundtrip = dst.snapshot();

        assert_eq!(roundtrip.running, snap.running);
        assert_eq!(roundtrip.userspace_only, snap.userspace_only);
        assert_eq!(roundtrip.signaling_connected, snap.signaling_connected);
        assert_eq!(roundtrip.has_relay, snap.has_relay);
        assert_eq!(roundtrip.is_host, snap.is_host);
        assert_eq!(roundtrip.can_approve, snap.can_approve);
        assert_eq!(roundtrip.encrypted, snap.encrypted);
        assert_eq!(roundtrip.transport_mode, snap.transport_mode);
        assert_eq!(roundtrip.tx_packets, snap.tx_packets);
        assert_eq!(roundtrip.direct_tx_packets, snap.direct_tx_packets);
        assert_eq!(roundtrip.relay_tx_packets, snap.relay_tx_packets);
        assert_eq!(roundtrip.rx_packets, snap.rx_packets);
        assert_eq!(roundtrip.local_ip, snap.local_ip);
        assert_eq!(roundtrip.host_ip, snap.host_ip);
        assert_eq!(roundtrip.peer_id, snap.peer_id);
        assert_eq!(roundtrip.local_fingerprint, snap.local_fingerprint);
        assert_eq!(roundtrip.ownership_verified, snap.ownership_verified);
    }

    #[test]
    fn split_tunnel_bridge_dst_gate_and_firewall_mapping() {
        use crate::packet::Ipv4PacketInfo;
        let local_ip = Ipv4Addr::new(10, 66, 0, 10);
        let peer_ip = Ipv4Addr::new(10, 66, 0, 20);
        let lan_target = Ipv4Addr::new(192, 168, 1, 91);

        let general = VlanFilterConfig::default();
        assert!(is_split_tunnel_bridge_dst(false, false, true, &general, lan_target));
        assert!(!is_split_tunnel_bridge_dst(true, false, true, &general, lan_target));
        assert!(!is_split_tunnel_bridge_dst(false, true, true, &general, lan_target));
        assert!(!is_split_tunnel_bridge_dst(false, false, false, &general, lan_target));
        assert!(!is_split_tunnel_bridge_dst(false, false, true, &general, local_ip));
        assert!(!is_split_tunnel_bridge_dst(false, false, true, &general, Ipv4Addr::BROADCAST));
        assert!(!is_split_tunnel_bridge_dst(false, false, true, &general, MINECRAFT_MCAST_IP));

        let custom = VlanFilterConfig::with_preset(VlanPreset::Custom {
            target_ip: None,
            port_range: PortRange::single(18088),
        });
        let mut allowed = Ipv4PacketInfo {
            src_ip: peer_ip,
            dst_ip: lan_target,
            proto: TransportProto::Tcp,
            src_port: Some(50000),
            dst_port: Some(18088),
        };
        allowed.dst_ip = local_ip;
        assert!(custom.allows_inbound_packet_with_peer(&allowed, None, true));

        let mut blocked = allowed;
        blocked.dst_port = Some(18089);
        assert!(!custom.allows_inbound_packet_with_peer(&blocked, None, true));
    }
}
