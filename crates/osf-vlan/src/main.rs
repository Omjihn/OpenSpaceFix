//! Standalone non-game-specific OpenSpaceFix Virtual LAN (`osf-vlan`) CLI / Service.
//!
//! Zero-account, self-hostable P2P Virtual LAN with end-to-end ChaCha20-Poly1305
//! encryption, passphrase/Ed25519-allowlist authentication, and mandatory manual
//! host peer approval for LAN games, dedicated servers, and private services.

use anyhow::{bail, Result};
use clap::Parser;
use osf_vlan::ipc::{run_stdio_ipc_server_with_policy, IpcServerPolicy};
#[cfg(unix)]
use osf_vlan::ipc::{run_unix_socket_server_with_policy, LINUX_SYSTEM_SOCKET_PATH};
#[cfg(target_os = "windows")]
use osf_vlan::ipc::{run_windows_named_pipe_server_with_policy, WINDOWS_PIPE_NAME};
use osf_vlan::service::{
    detect_service_status, install_service_interactive, run_windows_service_with_headless,
    standalone_removal_command, start_service_interactive, uninstall_service_interactive,
    HeadlessServiceConfig, SERVICE_PROTOCOL_VERSION,
};
use osf_vlan::{
    parse_pubkey_hex, run_headless_daemon, run_vlan_session_with_channels, DaemonConfigSource,
    EncryptionMode, NodeIdentity, VlanConfigFile, VlanControlCommand, VlanEvent,
    VlanSessionConfig, VlanStats, VlanStatsSnapshot, VlanTransportMode,
};
use std::io::BufRead;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(
    name = "osf-vlan",
    about = "Standalone OpenSpaceFix Virtual TUN/TAP LAN (E2EE Hamachi/Radmin/VPN alternative)"
)]
struct Args {
    /// Load settings from an INI config file (repeatable with --daemon for multi-room mode)
    #[arg(long = "config")]
    configs: Vec<PathBuf>,

    /// Load all *.ini room config files from a directory (for --daemon / --service with live hot-reload)
    #[arg(long = "config-dir")]
    config_dir: Option<PathBuf>,

    /// Write an INI config file to the given path and exit
    #[arg(long)]
    write_config: Option<PathBuf>,

    /// Print this node's persistent Ed25519 public key and fingerprint, then exit
    #[arg(long)]
    print_pubkey: bool,

    /// Allowlist rule exposing a LAN target over osf-vlan (label|cidr|tcp/udp/both|port[-end]|vport/none|any/pk1,pk2)
    #[arg(long = "bridge-rule")]
    bridge_rules: Vec<String>,

    /// Path to persistent Ed25519 identity key file
    #[arg(long)]
    identity_file: Option<PathBuf>,

    /// 6..=32 character room code to join or create
    #[arg(long)]
    room: Option<String>,

    /// Signaling server: TCP osf-relay (e.g. 127.0.0.1:39660) or MQTT ('public' / mqtt://...)
    #[arg(long)]
    signal: Option<String>,

    /// UDP relay address (e.g. 127.0.0.1:39661 or 'auto')
    #[arg(long)]
    relay: Option<String>,

    /// STUN server for direct NAT hole-punching (e.g. stun.l.google.com:19302)
    #[arg(long)]
    stun: Option<String>,

    /// Player / node display name
    #[arg(long)]
    name: Option<String>,

    /// Optional deterministic 8-char peer ID (used when --signal is omitted)
    #[arg(long)]
    peer_id: Option<String>,

    /// Preset: general, minecraft, ollama, dedicated, custom
    #[arg(long)]
    preset: Option<String>,

    /// Custom target/multicast IPv4 address (for --preset custom)
    #[arg(long)]
    target_ip: Option<Ipv4Addr>,

    /// Custom port range, e.g. 25565-25575 (for --preset custom)
    #[arg(long)]
    port_range: Option<String>,

    /// Virtual /24 subnet base (e.g. 10.66.0.0 or "auto" for deterministic room subnet)
    #[arg(long)]
    subnet: Option<String>,

    /// Room passphrase for Argon2id + ChaCha20-Poly1305 authentication
    #[arg(long)]
    passphrase: Option<String>,

    /// Allowed peer Ed25519 public key (64 hex chars); may be specified multiple times
    #[arg(long = "allow-pubkey")]
    allow_pubkeys: Vec<String>,

    /// Pre-approved peer Ed25519 public key (64 hex chars); remembered without bypassing manual approval for others
    #[arg(long = "approved-pubkey")]
    approved_pubkeys: Vec<String>,

    /// Expected Permanent Room owner Ed25519 public key (64 hex chars or osf1:...)
    #[arg(long = "owner-pubkey")]
    owner_pubkey: Option<String>,

    /// Require manual host approval even when passphrase or public-key allowlist is configured
    #[arg(long, conflicts_with = "auto_approve")]
    manual_approval: bool,

    /// Auto-approve authenticated peers (only valid when --passphrase or --allow-pubkey is set)
    #[arg(long, conflicts_with = "manual_approval")]
    auto_approve: bool,

    /// Encryption mode: required (default) or disabled
    #[arg(long)]
    encryption: Option<String>,

    /// Allow plaintext mqtt:// or tcp:// signaling to non-loopback hosts
    #[arg(long)]
    allow_insecure_signaling: bool,

    /// Disable IPv6 Direct P2P candidate discovery and hole punching (IPv4 only)
    #[arg(long = "disable-ipv6")]
    disable_ipv6: bool,

    /// Transport mode: auto (default, P2P + relay fallback), p2p_only, or relay_only
    #[arg(long)]
    mode: Option<String>,

    /// Run as a local IPC daemon (Named Pipe on Windows, Unix socket on Linux)
    #[arg(long)]
    daemon: bool,

    /// Unix domain socket path for --daemon on Linux/Unix
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Run newline-delimited JSON IPC server over stdin/stdout (used by unprivileged GUI)
    #[arg(long)]
    ipc_stdio: bool,

    /// Run as Windows Service (invoked by Windows SCM)
    #[arg(long)]
    service: bool,

    /// Install & start the opt-in Virtual LAN helper service (or grant CAP_NET_ADMIN on Linux)
    #[arg(long)]
    install_service: bool,

    /// Start the already-installed Virtual LAN Windows service
    #[arg(long)]
    start_service: bool,

    /// Stop & completely remove the opt-in Virtual LAN service / CAP_NET_ADMIN helper
    #[arg(long)]
    uninstall_service: bool,

    /// Print the current Virtual LAN service / helper status and exit
    #[arg(long)]
    service_status: bool,

    /// Print the service/IPC protocol version number and exit
    #[arg(long)]
    service_version: bool,

    /// Source directory containing osf-vlan.exe + wintun.dll for --install-service
    #[arg(long)]
    source_dir: Option<PathBuf>,

    /// Explicit path to wintun.dll for --install-service (used when cached in user APPDATA)
    #[arg(long)]
    wintun_path: Option<PathBuf>,

    /// Expected SHA-256 hex digest for osf-vlan.exe during elevated --install-service
    #[arg(long)]
    expected_sha256: Option<String>,

    /// Allow installing an unsigned osf-vlan.exe without a pinned --expected-sha256 (dev builds)
    #[arg(long)]
    allow_unsigned: bool,

    /// Allow unprivileged IPC clients to install OS-wide RFC1918 split-tunnel routes (disabled by default)
    #[arg(long)]
    allow_ipc_split_tunnel: bool,
}

#[cfg(target_os = "linux")]
fn running_with_unprivileged_cap_net_admin() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return false;
    }
    std::fs::read_to_string("/proc/self/status")
        .map(|s| osf_vlan::device::parse_proc_status_has_cap_net_admin(&s))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn running_with_unprivileged_cap_net_admin() -> bool {
    false
}

fn is_allowed_unprivileged_cap_net_admin_args(args: &Args) -> bool {
    (args.ipc_stdio || args.service_version || args.service_status) && !args.allow_ipc_split_tunnel
}

fn spawn_shutdown_and_reload_handlers(
    stop: Arc<AtomicBool>,
    reload_tx: Option<mpsc::UnboundedSender<()>>,
) {
    let stop_ctrlc = Arc::clone(&stop);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\nShutting down Virtual LAN...");
            stop_ctrlc.store(true, Ordering::Relaxed);
        }
    });
    #[cfg(unix)]
    {
        let stop_term = Arc::clone(&stop);
        tokio::spawn(async move {
            if let Ok(mut term) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                if term.recv().await.is_some() {
                    stop_term.store(true, Ordering::Relaxed);
                }
            }
        });
        if let Some(tx) = reload_tx {
            tokio::spawn(async move {
                if let Ok(mut hup) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    while hup.recv().await.is_some() {
                        if tx.send(()).is_err() {
                            break;
                        }
                    }
                }
            });
        }
    }
    #[cfg(not(unix))]
    let _ = reload_tx;
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    if running_with_unprivileged_cap_net_admin() && !is_allowed_unprivileged_cap_net_admin_args(&args)
    {
        bail!(
            "osf-vlan helper with CAP_NET_ADMIN only accepts --ipc-stdio, --service-version, or --service-status from non-root callers"
        );
    }
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if args.ipc_stdio {
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(env_filter).init();
    }

    if args.service_version {
        println!("{SERVICE_PROTOCOL_VERSION}");
        return Ok(());
    }
    if args.service {
        if !args.configs.is_empty() || args.config_dir.is_some() {
            return run_windows_service_with_headless(Some(HeadlessServiceConfig {
                config_files: args.configs,
                config_dir: args.config_dir,
                allow_insecure_signaling: args.allow_insecure_signaling,
                allow_ipc_split_tunnel: args.allow_ipc_split_tunnel,
            }));
        }
        return run_windows_service_with_headless(Some(HeadlessServiceConfig {
            config_files: Vec::new(),
            config_dir: None,
            allow_insecure_signaling: args.allow_insecure_signaling,
            allow_ipc_split_tunnel: args.allow_ipc_split_tunnel,
        }));
    }
    if args.service_status {
        let status = detect_service_status();
        println!("State:          {:?}", status.state);
        println!("Detail:         {}", status.detail);
        println!(
            "Helper binary:  {}",
            status
                .helper_binary
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<not found>".to_string())
        );
        println!("Wintun ready:   {}", status.wintun_present);
        println!("Remove command: {}", standalone_removal_command());
        return Ok(());
    }
    if args.install_service {
        #[cfg(target_os = "windows")]
        if osf_vlan::device::has_tun_privileges() && args.source_dir.is_some() {
            return osf_vlan::service::install_windows_service_elevated_self(
                args.source_dir.as_deref(),
                args.wintun_path.as_deref(),
                args.expected_sha256.as_deref(),
                args.allow_unsigned,
            );
        }
        return install_service_interactive(false);
    }
    if args.start_service {
        return start_service_interactive(false);
    }
    if args.uninstall_service {
        return uninstall_service_interactive(false);
    }
    if args.ipc_stdio {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ctrlc = Arc::clone(&stop);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                stop_ctrlc.store(true, Ordering::Relaxed);
            }
        });
        let policy = IpcServerPolicy {
            allow_split_tunnel_routes: args.allow_ipc_split_tunnel,
        };
        return run_stdio_ipc_server_with_policy(stop, policy).await;
    }
    if args.daemon {
        let stop = Arc::new(AtomicBool::new(false));
        let (reload_tx, reload_rx) = mpsc::unbounded_channel::<()>();
        spawn_shutdown_and_reload_handlers(Arc::clone(&stop), Some(reload_tx));

        let has_headless_target =
            !args.configs.is_empty() || args.config_dir.is_some() || args.room.is_some();
        if has_headless_target {
            if args.room.is_none() && (!args.configs.is_empty() || args.config_dir.is_some()) {
                let source = DaemonConfigSource::Paths {
                    config_files: args.configs,
                    config_dir: args.config_dir,
                };
                return run_headless_daemon(
                    source,
                    args.allow_insecure_signaling,
                    stop,
                    Some(reload_rx),
                )
                .await;
            }
            if args.configs.len() > 1 || args.config_dir.is_some() {
                bail!("--room cannot be combined with multiple --config files or --config-dir");
            }
            let mut file_cfg = if let Some(path) = args.configs.first() {
                VlanConfigFile::from_file_checked(path)?
            } else {
                VlanConfigFile::default()
            };
            apply_cli_overrides(&mut file_cfg, &args)?;
            return run_headless_daemon(
                DaemonConfigSource::Inline(Box::new(file_cfg)),
                args.allow_insecure_signaling,
                stop,
                None,
            )
            .await;
        }

        let ipc_policy = IpcServerPolicy {
            allow_split_tunnel_routes: args.allow_ipc_split_tunnel,
        };
        #[cfg(target_os = "windows")]
        {
            let _ = args.socket;
            return run_windows_named_pipe_server_with_policy(
                WINDOWS_PIPE_NAME,
                stop,
                None,
                ipc_policy,
            )
            .await;
        }
        #[cfg(unix)]
        {
            let sock = args
                .socket
                .unwrap_or_else(|| PathBuf::from(LINUX_SYSTEM_SOCKET_PATH));
            return run_unix_socket_server_with_policy(&sock, stop, ipc_policy).await;
        }
    }

    if args.configs.len() > 1 || args.config_dir.is_some() {
        bail!("multiple --config files or --config-dir require --daemon (or --service on Windows)");
    }
    let mut file_cfg = if let Some(path) = args.configs.first() {
        VlanConfigFile::from_file_checked(path)?
    } else {
        VlanConfigFile::default()
    };

    if let Some(ref id_path) = args.identity_file {
        file_cfg.identity_file = Some(id_path.clone());
    }

    if args.print_pubkey {
        let id = match file_cfg.identity_file.as_deref() {
            Some(p) => NodeIdentity::load_or_create(p)?,
            None => match NodeIdentity::default_path() {
                Some(p) => NodeIdentity::load_or_create(&p)?,
                None => NodeIdentity::generate(),
            },
        };
        println!("Public Key:  {}", id.public_key_hex());
        println!("Fingerprint: {}", id.fingerprint());
        return Ok(());
    }

    apply_cli_overrides(&mut file_cfg, &args)?;

    if let Some(out_path) = args.write_config {
        file_cfg.save_to_file(&out_path)?;
        println!("Wrote Virtual LAN config to {}", out_path.display());
        return Ok(());
    }

    let security = file_cfg.to_security_config()?;
    let bridge = file_cfg.to_bridge_config()?;
    let accepted_bridge_routes = file_cfg.to_accepted_bridge_routes()?;
    let filter = Arc::new(RwLock::new(file_cfg.to_filter()));
    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(VlanStats::default());

    let stop_ctrlc = Arc::clone(&stop);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            println!("\nShutting down Virtual LAN...");
            stop_ctrlc.store(true, Ordering::Relaxed);
        }
    });

    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<VlanControlCommand>();
    let (event_tx, mut event_rx) = mpsc::unbounded_channel::<VlanEvent>();

    // Print clear interactive host approval prompts and ownership warnings on stdout
    tokio::spawn(async move {
        while let Some(ev) = event_rx.recv().await {
            match ev {
                VlanEvent::PeerPendingApproval(p) => {
                    println!(
                        "\n[HOST APPROVAL REQUIRED] Peer '{}' (id: {}, fingerprint: {}, pubkey: {}) wants to join.\n  Type `approve {}` (or `allow {}` to approve + allowlist key, `reject {}` to deny):",
                        p.name,
                        p.peer_id,
                        p.fingerprint,
                        p.pubkey_hex,
                        p.peer_id,
                        p.peer_id,
                        p.peer_id
                    );
                }
                VlanEvent::OwnershipMismatch {
                    expected_owner_hex,
                    observed_pubkey_hex,
                    reason,
                    ..
                } => {
                    eprintln!(
                        "\n[ROOM OWNERSHIP MISMATCH — BLOCKED] {reason}\n  Expected owner: {expected_owner_hex}\n  Observed key:   {}",
                        observed_pubkey_hex.as_deref().unwrap_or("<none>")
                    );
                }
                _ => {}
            }
        }
    });

    // Interactive stdin reader for headless/CLI host peer approval
    let stats_stdin = Arc::clone(&stats);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line_res in stdin.lock().lines() {
            let Ok(line) = line_res else { break };
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["approve" | "accept", target] => {
                    let snap = stats_stdin.snapshot();
                    if let Some(pubkey) = resolve_peer_pubkey(target, &snap) {
                        let _ = ctrl_tx.send(VlanControlCommand::ApprovePeer {
                            pubkey,
                            add_to_allowlist: false,
                        });
                    } else {
                        eprintln!("Unknown peer or invalid Ed25519 key: {target}");
                    }
                }
                ["allow" | "allowlist", target] => {
                    let snap = stats_stdin.snapshot();
                    if let Some(pubkey) = resolve_peer_pubkey(target, &snap) {
                        let _ = ctrl_tx.send(VlanControlCommand::ApprovePeer {
                            pubkey,
                            add_to_allowlist: true,
                        });
                    } else {
                        eprintln!("Unknown peer or invalid Ed25519 key: {target}");
                    }
                }
                ["reject" | "deny" | "revoke", target] => {
                    let snap = stats_stdin.snapshot();
                    if let Some(pubkey) = resolve_peer_pubkey(target, &snap) {
                        let _ = ctrl_tx.send(VlanControlCommand::RejectPeer { pubkey });
                    } else {
                        eprintln!("Unknown peer or invalid Ed25519 key: {target}");
                    }
                }
                ["pending" | "peers"] => {
                    let snap = stats_stdin.snapshot();
                    let local_ip = snap
                        .local_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "<starting>".to_string());
                    println!(
                        "Local IP: {}  |  Mode: {}  |  Signaling: {}  |  TX: {} (D:{} R:{})  |  RX: {}",
                        local_ip,
                        snap.transport_mode.as_str(),
                        if snap.signaling_connected { "connected" } else { "offline" },
                        snap.tx_packets,
                        snap.direct_tx_packets,
                        snap.relay_tx_packets,
                        snap.rx_packets
                    );
                    if snap.approved_peers.is_empty() {
                        println!("Approved peers: 0 (direct: 0)");
                    } else {
                        println!(
                            "Approved peers: {} (direct: {}):",
                            snap.total_peers, snap.direct_peers
                        );
                        for p in &snap.approved_peers {
                            let link = if p.direct { "DIRECT" } else { "RELAY" };
                            let pk_short = if p.pubkey_hex.len() >= 12 {
                                &p.pubkey_hex[..12]
                            } else {
                                &p.pubkey_hex
                            };
                            println!(
                                "  - {} ({}) ip={} [{}] fp={} key={}...",
                                p.peer_id, p.name, p.virtual_ip, link, p.fingerprint, pk_short
                            );
                        }
                    }
                    if snap.pending_peers.is_empty() {
                        println!("Pending peers: 0");
                    } else {
                        println!("Pending peers ({}):", snap.pending_peers.len());
                        for p in snap.pending_peers {
                            let pk_short = if p.pubkey_hex.len() >= 12 {
                                &p.pubkey_hex[..12]
                            } else {
                                &p.pubkey_hex
                            };
                            println!(
                                "  - {} ({}) fingerprint={} key={}...",
                                p.peer_id, p.name, p.fingerprint, pk_short
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let (signal_addr, signal_url, mqtt_signal) = file_cfg.resolved_signaling_target()?;
    let relay_addr = file_cfg.resolved_relay_addr(signal_addr)?;

    let cfg = VlanSessionConfig {
        room_code: file_cfg.room.clone(),
        signal_addr,
        signal_url,
        mqtt_signal,
        relay_addr,
        stun_server: file_cfg.stun.clone(),
        player_name: file_cfg.name.clone(),
        peer_id_override: file_cfg.peer_id.clone(),
        adapter_name: file_cfg.adapter_name.clone(),
        mtu: file_cfg.mtu,
        transport_mode: file_cfg.transport_mode,
        allow_insecure_signaling: args.allow_insecure_signaling || file_cfg.allow_insecure_signaling,
        enable_ipv6: file_cfg.enable_ipv6 && !args.disable_ipv6,
        security,
        bridge,
        accepted_bridge_routes,
        enforce_ipc_remote_ip_policy: false,
    };

    struct VlanStateClearGuard;
    impl Drop for VlanStateClearGuard {
        fn drop(&mut self) {
            let _ = osf_core::handler::clear_active_vlan_state();
        }
    }
    let _vlan_state_guard = VlanStateClearGuard;
    let stop_watch = Arc::clone(&stop);
    let stats_watch = Arc::clone(&stats);
    let room_watch = file_cfg.room.trim().to_ascii_uppercase();
    let watcher = tokio::spawn(async move {
        let mut last_key: Option<(String, Option<String>, bool)> = None;
        while !stop_watch.load(Ordering::Relaxed) {
            let snap = stats_watch.snapshot();
            if let Some(local_ip) = snap.local_ip {
                let local_s = local_ip.to_string();
                let host_s = snap.host_ip.map(|ip| ip.to_string());
                let key = (local_s.clone(), host_s.clone(), snap.is_host);
                if last_key.as_ref() != Some(&key) {
                    let state = osf_core::handler::ActiveVlanState::new(
                        local_s,
                        host_s,
                        snap.is_host,
                        (!room_watch.is_empty()).then(|| room_watch.clone()),
                    );
                    let _ = osf_core::handler::write_active_vlan_state(&state);
                    last_key = Some(key);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    });

    let res =
        run_vlan_session_with_channels(cfg, filter, stop, stats, Some(ctrl_rx), Some(event_tx)).await;
    watcher.abort();
    res
}

fn apply_cli_overrides(file_cfg: &mut VlanConfigFile, args: &Args) -> Result<()> {
    if let Some(ref id_path) = args.identity_file {
        file_cfg.identity_file = Some(id_path.clone());
    }
    if let Some(ref room) = args.room {
        file_cfg.room = room.trim().to_ascii_uppercase();
    }
    if let Some(ref sig) = args.signal {
        file_cfg.signal = if sig.trim().is_empty() {
            None
        } else {
            Some(sig.clone())
        };
    }
    if let Some(ref rel) = args.relay {
        file_cfg.relay = rel.clone();
    }
    if let Some(ref stun) = args.stun {
        file_cfg.stun = if stun.trim().is_empty() {
            None
        } else {
            Some(stun.clone())
        };
    }
    if let Some(ref name) = args.name {
        file_cfg.name = name.clone();
    }
    if let Some(ref pid) = args.peer_id {
        file_cfg.peer_id = Some(pid.clone());
    }
    if let Some(ref preset) = args.preset {
        file_cfg.preset = preset.clone();
    }
    if let Some(ip) = args.target_ip {
        file_cfg.target_ip = Some(ip);
    }
    if let Some(ref pr) = args.port_range {
        file_cfg.port_range = Some(pr.clone());
    }
    if let Some(ref sub) = args.subnet {
        file_cfg.subnet = Some(sub.clone());
    }
    if let Some(ref pass) = args.passphrase {
        file_cfg.passphrase = Some(pass.clone());
    }
    if !args.allow_pubkeys.is_empty() {
        file_cfg
            .allowed_pubkeys
            .extend(args.allow_pubkeys.iter().cloned());
    }
    if !args.approved_pubkeys.is_empty() {
        file_cfg
            .approved_pubkeys
            .extend(args.approved_pubkeys.iter().cloned());
    }
    if let Some(ref owner_pk) = args.owner_pubkey {
        file_cfg.owner_pubkey = if owner_pk.trim().is_empty() {
            None
        } else {
            Some(owner_pk.clone())
        };
    }
    if args.manual_approval {
        file_cfg.manual_approval = Some(true);
    } else if args.auto_approve {
        file_cfg.manual_approval = Some(false);
    }
    if let Some(ref enc_raw) = args.encryption {
        let Some(enc) = EncryptionMode::parse(enc_raw) else {
            bail!("unknown --encryption mode '{enc_raw}' (expected 'required' or 'disabled')");
        };
        file_cfg.encryption = enc;
    }
    if let Some(ref mode_raw) = args.mode {
        let Some(mode) = VlanTransportMode::parse(mode_raw) else {
            bail!("unknown --mode '{mode_raw}' (expected 'auto', 'p2p_only', or 'relay_only')");
        };
        file_cfg.transport_mode = mode;
    }
    if !args.bridge_rules.is_empty() {
        file_cfg.bridge_enabled = true;
        file_cfg
            .bridge_rules
            .extend(args.bridge_rules.iter().cloned());
    }
    if args.allow_insecure_signaling {
        file_cfg.allow_insecure_signaling = true;
    }
    if args.disable_ipv6 {
        file_cfg.enable_ipv6 = false;
    }
    Ok(())
}

fn resolve_peer_pubkey(token: &str, snap: &VlanStatsSnapshot) -> Option<[u8; 32]> {
    let trimmed = token.trim();
    if let Ok(pk) = parse_pubkey_hex(trimmed) {
        return Some(pk);
    }
    for p in &snap.pending_peers {
        if p.peer_id.eq_ignore_ascii_case(trimmed)
            || p.pubkey_hex.eq_ignore_ascii_case(trimmed)
            || p.fingerprint.eq_ignore_ascii_case(trimmed)
        {
            if let Ok(pk) = parse_pubkey_hex(&p.pubkey_hex) {
                return Some(pk);
            }
        }
    }
    for p in &snap.approved_peers {
        if p.peer_id.eq_ignore_ascii_case(trimmed)
            || p.pubkey_hex.eq_ignore_ascii_case(trimmed)
            || p.fingerprint.eq_ignore_ascii_case(trimmed)
        {
            if let Ok(pk) = parse_pubkey_hex(&p.pubkey_hex) {
                return Some(pk);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_vlan_flags_and_rejects_conflicting_approval_flags() {
        let pk1 = "aa".repeat(32);
        let pk2 = "bb".repeat(32);
        let parsed = Args::try_parse_from([
            "osf-vlan",
            "--room",
            "PRIVATEHOMEVPN2026ABCDEF",
            "--signal",
            "192.168.1.50:39660",
            "--relay",
            "192.168.1.50:39661",
            "--preset",
            "custom",
            "--port-range",
            "25565-25575",
            "--passphrase",
            "vault-pass",
            "--allow-pubkey",
            &pk1,
            "--allow-pubkey",
            &pk2,
            "--owner-pubkey",
            &pk1,
            "--subnet",
            "auto",
            "--mode",
            "relay_only",
            "--write-config",
            "osf-vlan.ini",
            "--auto-approve",
        ])
        .expect("parses osf-vlan CLI flags");

        assert_eq!(parsed.room.as_deref(), Some("PRIVATEHOMEVPN2026ABCDEF"));
        assert_eq!(parsed.signal.as_deref(), Some("192.168.1.50:39660"));
        assert_eq!(parsed.relay.as_deref(), Some("192.168.1.50:39661"));
        assert_eq!(parsed.preset.as_deref(), Some("custom"));
        assert_eq!(parsed.port_range.as_deref(), Some("25565-25575"));
        assert_eq!(parsed.passphrase.as_deref(), Some("vault-pass"));
        assert_eq!(parsed.allow_pubkeys, vec![pk1.clone(), pk2]);
        assert_eq!(parsed.owner_pubkey.as_deref(), Some(pk1.as_str()));
        assert_eq!(parsed.subnet.as_deref(), Some("auto"));
        assert_eq!(parsed.mode.as_deref(), Some("relay_only"));
        assert_eq!(parsed.write_config, Some(PathBuf::from("osf-vlan.ini")));
        assert!(parsed.auto_approve);

        let mqtt_parsed = Args::try_parse_from([
            "osf-vlan",
            "--room",
            "7CRXMB",
            "--signal",
            "public",
            "--relay",
            "auto",
        ])
        .expect("parses serverless MQTT flags");
        assert_eq!(mqtt_parsed.signal.as_deref(), Some("public"));
        assert_eq!(mqtt_parsed.relay.as_deref(), Some("auto"));

        let conflict = Args::try_parse_from([
            "osf-vlan",
            "--manual-approval",
            "--auto-approve",
        ]);
        assert!(conflict.is_err());
    }

    #[test]
    fn cli_parses_service_and_ipc_flags() {
        let stdio = Args::try_parse_from(["osf-vlan", "--ipc-stdio"]).unwrap();
        assert!(stdio.ipc_stdio);

        let daemon = Args::try_parse_from(["osf-vlan", "--daemon", "--socket", "/tmp/osf.sock"]).unwrap();
        assert!(daemon.daemon);
        assert_eq!(daemon.socket, Some(PathBuf::from("/tmp/osf.sock")));

        let svc = Args::try_parse_from(["osf-vlan", "--service"]).unwrap();
        assert!(svc.service);

        let inst = Args::try_parse_from([
            "osf-vlan",
            "--install-service",
            "--source-dir",
            "C:/OSF",
        ])
        .unwrap();
        assert!(inst.install_service);
        assert_eq!(inst.source_dir, Some(PathBuf::from("C:/OSF")));

        let uninst = Args::try_parse_from(["osf-vlan", "--uninstall-service"]).unwrap();
        assert!(uninst.uninstall_service);

        let status = Args::try_parse_from(["osf-vlan", "--service-status"]).unwrap();
        assert!(status.service_status);
    }

    #[test]
    fn cli_parses_headless_daemon_config_dir_and_service_flags() {
        let multi = Args::try_parse_from([
            "osf-vlan",
            "--daemon",
            "--config",
            "a.ini",
            "--config",
            "b.ini",
        ])
        .unwrap();
        assert!(multi.daemon);
        assert_eq!(
            multi.configs,
            vec![PathBuf::from("a.ini"), PathBuf::from("b.ini")]
        );
        assert!(multi.config_dir.is_none());

        let dir_daemon = Args::try_parse_from([
            "osf-vlan",
            "--daemon",
            "--config-dir",
            "/etc/openspacefix/rooms.d",
        ])
        .unwrap();
        assert!(dir_daemon.daemon);
        assert_eq!(
            dir_daemon.config_dir,
            Some(PathBuf::from("/etc/openspacefix/rooms.d"))
        );

        let win_headless = Args::try_parse_from([
            "osf-vlan",
            "--service",
            "--config-dir",
            r"C:\ProgramData\OpenSpaceFix\rooms.d",
        ])
        .unwrap();
        assert!(win_headless.service);
        assert_eq!(
            win_headless.config_dir,
            Some(PathBuf::from(r"C:\ProgramData\OpenSpaceFix\rooms.d"))
        );
    }

    #[test]
    fn unprivileged_cap_net_admin_restricts_invocation_to_ipc_stdio() {
        let ipc = Args::try_parse_from(["osf-vlan", "--ipc-stdio"]).unwrap();
        assert!(is_allowed_unprivileged_cap_net_admin_args(&ipc));

        let ipc_split =
            Args::try_parse_from(["osf-vlan", "--ipc-stdio", "--allow-ipc-split-tunnel"]).unwrap();
        assert!(!is_allowed_unprivileged_cap_net_admin_args(&ipc_split));

        let ver = Args::try_parse_from(["osf-vlan", "--service-version"]).unwrap();
        assert!(is_allowed_unprivileged_cap_net_admin_args(&ver));

        let status = Args::try_parse_from(["osf-vlan", "--service-status"]).unwrap();
        assert!(is_allowed_unprivileged_cap_net_admin_args(&status));

        let daemon = Args::try_parse_from(["osf-vlan", "--daemon"]).unwrap();
        assert!(!is_allowed_unprivileged_cap_net_admin_args(&daemon));

        let direct = Args::try_parse_from(["osf-vlan", "--room", "TESTROOM"]).unwrap();
        assert!(!is_allowed_unprivileged_cap_net_admin_args(&direct));
    }
}
