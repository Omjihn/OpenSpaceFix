//! Persistent headless multi-room Virtual LAN supervisor (`osf-vlan --daemon` / `--service`).
//!
//! Features:
//! - Runs 1..=`MAX_DAEMON_ROOMS` Permanent Rooms concurrently with zero GUI and no `stdin` prompts.
//! - Exponential-backoff auto-reconnect on boot / network / `osf-relay` drops (reset after healthy run;
//!   loud error + `OWNERSHIP_MISMATCH_BACKOFF` on room ownership mismatch).
//! - Live `.ini` hot-reload (polling every `CONFIG_RELOAD_POLL_INTERVAL` + immediate Unix `SIGHUP`):
//!   - Firewall rules, Host-to-LAN Bridge rules, accepted split-tunnel routes, allowlist/approved
//!     keys, and co-hosts apply **live without disconnecting** via `VlanControlCommand`.
//!   - Room code, passphrase, signaling/relay server, subnet, adapter, MTU, transport mode, or
//!     empty↔non-empty allowlist transitions restart **only that room**.
//!   - Adding/removing `.ini` files in `--config-dir` starts/stops only those rooms.
//!   - Invalid edits are rejected with an error log while keeping the last valid config running.

use crate::approval::{VlanControlCommand, VlanEvent};
use crate::bridge::{AcceptedBridgeRoute, LanBridgeConfig};
use crate::config::VlanConfigFile;
use crate::engine::{run_vlan_session_with_channels, VlanSessionConfig, VlanStats};
use crate::presets::VlanFilterConfig;
use crate::transport::{deterministic_subnet_for_room, DEFAULT_SUBNET_BASE};
use anyhow::{anyhow, bail, Context, Result};
use osf_core::rendezvous::normalize_room_code;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

pub const MAX_DAEMON_ROOMS: usize = 8;
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(2);
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);
pub const OWNERSHIP_MISMATCH_BACKOFF: Duration = Duration::from_secs(60);
pub const HEALTHY_RESET_AFTER: Duration = Duration::from_secs(60);
pub const CONFIG_RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(2);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Deterministic exponential-backoff state machine for headless room reconnects.
#[derive(Debug, Clone, Default)]
pub struct DaemonBackoff {
    consecutive_failures: u32,
}

impl DaemonBackoff {
    pub fn new() -> Self {
        Self {
            consecutive_failures: 0,
        }
    }

    pub fn reset(&mut self) {
        self.consecutive_failures = 0;
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Computes the next retry delay after a room session exits.
    /// - `ownership_mismatch`: logs loudly and returns `OWNERSHIP_MISMATCH_BACKOFF` without rapid retry.
    /// - `run_duration >= HEALTHY_RESET_AFTER`: resets consecutive failures to 0 before computing delay.
    pub fn next_delay(&mut self, run_duration: Duration, ownership_mismatch: bool) -> Duration {
        if ownership_mismatch {
            return OWNERSHIP_MISMATCH_BACKOFF;
        }
        if run_duration >= HEALTHY_RESET_AFTER {
            self.consecutive_failures = 0;
        }
        let shift = self.consecutive_failures.min(4);
        let secs = INITIAL_BACKOFF
            .as_secs()
            .saturating_mul(1u64 << shift)
            .min(MAX_BACKOFF.as_secs());
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        Duration::from_secs(secs)
    }
}

#[derive(Debug, Clone)]
pub enum DaemonConfigSource {
    Inline(Box<VlanConfigFile>),
    Paths {
        config_files: Vec<PathBuf>,
        config_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone)]
pub struct DaemonRoomPlan {
    pub source_key: String,
    pub session_cfg: VlanSessionConfig,
    pub filter_cfg: VlanFilterConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveRoomPatch {
    pub new_filter: Option<VlanFilterConfig>,
    pub new_bridge: Option<LanBridgeConfig>,
    pub new_accepted_routes: Option<Vec<AcceptedBridgeRoute>>,
    pub approve_pubkeys: Vec<([u8; 32], bool)>,
    pub reject_pubkeys: Vec<[u8; 32]>,
    pub new_co_hosts: Option<Vec<[u8; 32]>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomConfigDiff {
    Unchanged,
    LiveUpdate(LiveRoomPatch),
    DisruptiveRestart,
}

/// Collects and validates `.ini` config file paths from explicit `--config` arguments and/or
/// `--config-dir`. Rejects symlinked directories and symlinked `.ini` files.
pub fn collect_config_paths(
    config_files: &[PathBuf],
    config_dir: Option<&Path>,
) -> Result<Vec<PathBuf>> {
    let mut raw_paths: Vec<PathBuf> = Vec::new();
    for p in config_files {
        let meta = std::fs::symlink_metadata(p)
            .with_context(|| format!("failed to stat config file {}", p.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing to load symlinked config file {}", p.display());
        }
        if !meta.is_file() {
            bail!("config path is not a regular file: {}", p.display());
        }
        raw_paths.push(p.clone());
    }

    if let Some(dir) = config_dir {
        let dir_meta = std::fs::symlink_metadata(dir)
            .with_context(|| format!("failed to stat config directory {}", dir.display()))?;
        if dir_meta.file_type().is_symlink() {
            bail!("refusing to scan symlinked config directory {}", dir.display());
        }
        if !dir_meta.is_dir() {
            bail!("--config-dir is not a directory: {}", dir.display());
        }
        let mut dir_entries: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in std::fs::read_dir(dir)
            .with_context(|| format!("failed to read config directory {}", dir.display()))?
        {
            let entry = entry_res?;
            let path = entry.path();
            let file_name = entry.file_name().to_string_lossy().to_string();
            if file_name.starts_with('.') {
                continue;
            }
            let lower = file_name.to_ascii_lowercase();
            if lower.ends_with(".example") || !lower.ends_with(".ini") {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("failed to stat {}", path.display()))?;
            if meta.file_type().is_symlink() {
                bail!("refusing to load symlinked config file {}", path.display());
            }
            if !meta.is_file() {
                continue;
            }
            dir_entries.push((lower, path));
        }
        dir_entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, path) in dir_entries {
            raw_paths.push(path);
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for p in raw_paths {
        let key = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        if seen.insert(key) {
            out.push(p);
        }
    }

    if out.is_empty() {
        bail!("no .ini configuration files found for headless daemon");
    }
    if out.len() > MAX_DAEMON_ROOMS {
        bail!(
            "too many room configs ({}; maximum supported is {MAX_DAEMON_ROOMS})",
            out.len()
        );
    }
    Ok(out)
}

/// Loads all config files and keys each by its canonical path string.
pub fn load_daemon_configs(
    config_files: &[PathBuf],
    config_dir: Option<&Path>,
) -> Result<Vec<(String, VlanConfigFile)>> {
    let paths = collect_config_paths(config_files, config_dir)?;
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let cfg = VlanConfigFile::from_file_checked(&path)?;
        let key = std::fs::canonicalize(&path)
            .unwrap_or_else(|_| path.clone())
            .to_string_lossy()
            .into_owned();
        out.push((key, cfg));
    }
    Ok(out)
}

fn clamp_daemon_adapter_name(name: &str) -> String {
    #[cfg(unix)]
    {
        crate::device::clamp_unix_tun_name(name)
    }
    #[cfg(not(unix))]
    {
        let cleaned: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        if cleaned.is_empty() {
            "OSF-VLAN".to_string()
        } else {
            cleaned
        }
    }
}

fn allocate_unique_daemon_subnet(room_code: &str, used: &[Ipv4Addr]) -> Result<Ipv4Addr> {
    let candidate = deterministic_subnet_for_room(room_code);
    if !used.contains(&candidate) {
        return Ok(candidate);
    }
    for third in 1u8..=254u8 {
        let alt = Ipv4Addr::new(10, 66, third, 0);
        if !used.contains(&alt) {
            return Ok(alt);
        }
    }
    bail!("no unused 10.66.x.0/24 subnet available for room '{room_code}'")
}

/// Validates every room config upfront and allocates non-overlapping `/24` subnets and adapter
/// names across rooms. Fails fast if two rooms explicitly request the same subnet or adapter.
pub fn build_daemon_room_plans(
    configs: Vec<(String, VlanConfigFile)>,
    allow_insecure_cli: bool,
) -> Result<Vec<DaemonRoomPlan>> {
    if configs.is_empty() {
        bail!("headless daemon requires at least one room configuration");
    }
    if configs.len() > MAX_DAEMON_ROOMS {
        bail!(
            "too many room configs ({}; maximum supported is {MAX_DAEMON_ROOMS})",
            configs.len()
        );
    }
    let multi = configs.len() > 1;
    let mut used_subnets: Vec<Ipv4Addr> = Vec::with_capacity(configs.len());
    let mut used_adapters: Vec<String> = Vec::with_capacity(configs.len());
    let mut plans = Vec::with_capacity(configs.len());

    for (_idx, (source_key, mut cfg)) in configs.into_iter().enumerate() {
        let room_code = normalize_room_code(&cfg.room)
            .map_err(|e| anyhow!("[{source_key}] invalid room code: {e}"))?;
        cfg.room = room_code.clone();
        if allow_insecure_cli {
            cfg.allow_insecure_signaling = true;
        }

        let explicit_subnet = cfg
            .subnet
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty() && !s.eq_ignore_ascii_case("default"));
        let subnet_base = if multi && !explicit_subnet {
            allocate_unique_daemon_subnet(&room_code, &used_subnets)
                .with_context(|| format!("[{source_key}]"))?
        } else {
            let resolved = cfg
                .resolve_subnet_base()
                .with_context(|| format!("[{source_key}]"))?;
            if used_subnets.contains(&resolved) {
                bail!(
                    "[{source_key}] subnet {resolved}/24 conflicts with another daemon room"
                );
            }
            resolved
        };
        cfg.subnet = Some(subnet_base.to_string());
        used_subnets.push(subnet_base);

        let is_default_adapter = cfg.adapter_name.trim().is_empty()
            || cfg.adapter_name.trim().eq_ignore_ascii_case("OSF-VLAN");
        let adapter_name = if is_default_adapter {
            let base_name = clamp_daemon_adapter_name("OSF-VLAN");
            if !used_adapters
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&base_name))
            {
                base_name
            } else {
                let mut suffix = 2usize;
                loop {
                    let alt = clamp_daemon_adapter_name(&format!("OSF-VLAN-{suffix}"));
                    if !used_adapters.iter().any(|a| a.eq_ignore_ascii_case(&alt)) {
                        break alt;
                    }
                    suffix += 1;
                }
            }
        } else {
            let cleaned = clamp_daemon_adapter_name(cfg.adapter_name.trim());
            if used_adapters
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&cleaned))
            {
                bail!(
                    "[{source_key}] adapter_name '{cleaned}' conflicts with another daemon room"
                );
            }
            cleaned
        };
        cfg.adapter_name = adapter_name.clone();
        used_adapters.push(adapter_name.clone());

        let security = cfg
            .to_security_config()
            .with_context(|| format!("[{source_key}] invalid security config"))?;
        let bridge = cfg
            .to_bridge_config()
            .with_context(|| format!("[{source_key}] invalid bridge config"))?;
        let accepted_bridge_routes = cfg
            .to_accepted_bridge_routes()
            .with_context(|| format!("[{source_key}] invalid accepted_bridge_route"))?;
        let mut filter_cfg = cfg.to_filter();
        filter_cfg.subnet_base = subnet_base;

        let (signal_addr, signal_url, mqtt_signal) = cfg
            .resolved_signaling_target()
            .with_context(|| format!("[{source_key}] invalid signaling target"))?;
        let relay_addr = cfg
            .resolved_relay_addr(signal_addr)
            .with_context(|| format!("[{source_key}] invalid relay address"))?;

        let session_cfg = VlanSessionConfig {
            room_code,
            signal_addr,
            signal_url,
            mqtt_signal,
            relay_addr,
            stun_server: cfg.stun.clone(),
            player_name: cfg.name.clone(),
            peer_id_override: cfg.peer_id.clone(),
            adapter_name,
            mtu: cfg.mtu,
            transport_mode: cfg.transport_mode,
            allow_insecure_signaling: cfg.allow_insecure_signaling,
            enable_ipv6: cfg.enable_ipv6,
            security,
            bridge,
            accepted_bridge_routes,
            enforce_ipc_remote_ip_policy: false,
        };
        plans.push(DaemonRoomPlan {
            source_key,
            session_cfg,
            filter_cfg,
        });
    }

    Ok(plans)
}

/// Classifies a config change for a single room as `Unchanged`, zero-disconnect `LiveUpdate`,
/// or scoped `DisruptiveRestart`.
pub fn diff_room_plan(old: &DaemonRoomPlan, new: &DaemonRoomPlan) -> RoomConfigDiff {
    let o = &old.session_cfg;
    let n = &new.session_cfg;

    let core_changed = o.room_code != n.room_code
        || o.signal_addr != n.signal_addr
        || o.signal_url != n.signal_url
        || o.mqtt_signal != n.mqtt_signal
        || o.relay_addr != n.relay_addr
        || o.stun_server != n.stun_server
        || o.player_name != n.player_name
        || o.peer_id_override != n.peer_id_override
        || o.adapter_name != n.adapter_name
        || o.mtu != n.mtu
        || o.transport_mode != n.transport_mode
        || o.allow_insecure_signaling != n.allow_insecure_signaling
        || o.enable_ipv6 != n.enable_ipv6
        || o.security.passphrase != n.security.passphrase
        || o.security.encryption != n.security.encryption
        || o.security.expected_owner_pubkey != n.security.expected_owner_pubkey
        || o.security.require_manual_approval != n.security.require_manual_approval
        || o.security.explicit_auto_approve_requested != n.security.explicit_auto_approve_requested
        || o.security.identity_path != n.security.identity_path
        || old.filter_cfg.subnet_base != new.filter_cfg.subnet_base
        || old.filter_cfg.subnet_mask != new.filter_cfg.subnet_mask
        // Transitioning between empty and non-empty allowlist changes mandatory approval rules.
        || o.security.allowed_pubkeys.is_empty() != n.security.allowed_pubkeys.is_empty();

    if core_changed {
        return RoomConfigDiff::DisruptiveRestart;
    }

    let mut patch = LiveRoomPatch::default();
    let mut any_live = false;

    if old.filter_cfg != new.filter_cfg {
        patch.new_filter = Some(new.filter_cfg.clone());
        any_live = true;
    }
    if o.bridge != n.bridge {
        patch.new_bridge = Some(n.bridge.clone());
        any_live = true;
    }
    if o.accepted_bridge_routes != n.accepted_bridge_routes {
        patch.new_accepted_routes = Some(n.accepted_bridge_routes.clone());
        any_live = true;
    }

    let old_allowed: HashSet<[u8; 32]> = o.security.allowed_pubkeys.iter().copied().collect();
    let new_allowed: HashSet<[u8; 32]> = n.security.allowed_pubkeys.iter().copied().collect();
    let old_approved: HashSet<[u8; 32]> = o.security.approved_pubkeys.iter().copied().collect();
    let new_approved: HashSet<[u8; 32]> = n.security.approved_pubkeys.iter().copied().collect();

    for pk in new_allowed.difference(&old_allowed) {
        patch.approve_pubkeys.push((*pk, true));
        any_live = true;
    }
    for pk in new_approved.difference(&old_approved) {
        if !new_allowed.contains(pk) {
            patch.approve_pubkeys.push((*pk, false));
            any_live = true;
        }
    }
    let mut rejected: HashSet<[u8; 32]> = HashSet::new();
    for pk in old_allowed.difference(&new_allowed) {
        if !new_approved.contains(pk) && rejected.insert(*pk) {
            patch.reject_pubkeys.push(*pk);
            any_live = true;
        }
    }
    for pk in old_approved.difference(&new_approved) {
        if !new_allowed.contains(pk) && rejected.insert(*pk) {
            patch.reject_pubkeys.push(*pk);
            any_live = true;
        }
    }
    if o.security.co_host_pubkeys != n.security.co_host_pubkeys {
        patch.new_co_hosts = Some(n.security.co_host_pubkeys.clone());
        any_live = true;
    }

    if any_live {
        RoomConfigDiff::LiveUpdate(patch)
    } else {
        RoomConfigDiff::Unchanged
    }
}

type PathFingerprint = BTreeMap<PathBuf, (u64, Option<SystemTime>)>;

fn snapshot_config_fingerprint(
    config_files: &[PathBuf],
    config_dir: Option<&Path>,
) -> PathFingerprint {
    let mut map = BTreeMap::new();
    if let Ok(paths) = collect_config_paths(config_files, config_dir) {
        for p in paths {
            let meta = std::fs::symlink_metadata(&p).ok();
            let entry = meta
                .map(|m| (m.len(), m.modified().ok()))
                .unwrap_or((0, None));
            map.insert(p, entry);
        }
    }
    map
}

struct RunningRoomHandle {
    plan: DaemonRoomPlan,
    session_cfg: Arc<RwLock<VlanSessionConfig>>,
    filter: Arc<RwLock<VlanFilterConfig>>,
    ctrl_tx: Arc<Mutex<Option<mpsc::UnboundedSender<VlanControlCommand>>>>,
    room_stop: Arc<AtomicBool>,
    join_handle: tokio::task::JoinHandle<()>,
}

fn spawn_room_supervisor(plan: DaemonRoomPlan, global_stop: Arc<AtomicBool>) -> RunningRoomHandle {
    let room_stop = Arc::new(AtomicBool::new(false));
    let session_cfg = Arc::new(RwLock::new(plan.session_cfg.clone()));
    let filter = Arc::new(RwLock::new(plan.filter_cfg.clone()));
    let ctrl_slot: Arc<Mutex<Option<mpsc::UnboundedSender<VlanControlCommand>>>> =
        Arc::new(Mutex::new(None));

    let task_stop = Arc::clone(&room_stop);
    let task_global_stop = Arc::clone(&global_stop);
    let task_cfg = Arc::clone(&session_cfg);
    let task_filter = Arc::clone(&filter);
    let task_ctrl = Arc::clone(&ctrl_slot);
    let source_key = plan.source_key.clone();

    let join_handle = tokio::spawn(async move {
        let mut backoff = DaemonBackoff::new();
        while !task_global_stop.load(Ordering::Relaxed) && !task_stop.load(Ordering::Relaxed) {
            let current_cfg = task_cfg.read().unwrap().clone();
            let room_label = current_cfg.room_code.clone();
            let adapter_label = current_cfg.adapter_name.clone();
            let stats = Arc::new(VlanStats::default());
            let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<VlanControlCommand>();
            let (event_tx, mut event_rx) = mpsc::unbounded_channel::<VlanEvent>();

            // Combine global stop & per-room stop into a single flag polled by the engine.
            let session_stop = Arc::new(AtomicBool::new(false));
            let bridge_stop = Arc::clone(&session_stop);
            let bridge_global = Arc::clone(&task_global_stop);
            let bridge_room = Arc::clone(&task_stop);
            let stop_fwd = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(150));
                loop {
                    tick.tick().await;
                    if bridge_global.load(Ordering::Relaxed)
                        || bridge_room.load(Ordering::Relaxed)
                    {
                        bridge_stop.store(true, Ordering::Relaxed);
                        break;
                    }
                    if bridge_stop.load(Ordering::Relaxed) {
                        break;
                    }
                }
            });

            let log_room = room_label.clone();
            let ev_task = tokio::spawn(async move {
                while let Some(ev) = event_rx.recv().await {
                    match ev {
                        VlanEvent::PeerPendingApproval(p) => {
                            warn!(
                                room = %log_room,
                                peer_id = %p.peer_id,
                                name = %p.name,
                                fingerprint = %p.fingerprint,
                                "Peer pending approval on unattended headless daemon (add pubkey to allowed_pubkeys/approved_pubkeys or disable manual_approval)"
                            );
                        }
                        VlanEvent::PeerApproved { peer_id, name, .. } => {
                            info!(room = %log_room, peer_id = %peer_id, name = %name, "Peer approved");
                        }
                        VlanEvent::PeerRejected {
                            peer_id,
                            pubkey_hex,
                        } => {
                            warn!(room = %log_room, peer_id = %peer_id, pubkey = %pubkey_hex, "Peer rejected/revoked");
                        }
                        VlanEvent::OwnershipMismatch {
                            expected_owner_hex,
                            observed_pubkey_hex,
                            reason,
                            ..
                        } => {
                            error!(
                                room = %log_room,
                                expected = %expected_owner_hex,
                                observed = %observed_pubkey_hex.as_deref().unwrap_or("<none>"),
                                "ROOM OWNERSHIP MISMATCH — BLOCKED: {reason}"
                            );
                        }
                        _ => {}
                    }
                }
            });

            *task_ctrl.lock().unwrap() = Some(ctrl_tx);
            let started = Instant::now();
            info!(
                source = %source_key,
                room = %room_label,
                adapter = %adapter_label,
                "Starting headless Virtual LAN room"
            );

            let res = run_vlan_session_with_channels(
                current_cfg,
                Arc::clone(&task_filter),
                Arc::clone(&session_stop),
                Arc::clone(&stats),
                Some(ctrl_rx),
                Some(event_tx),
            )
            .await;

            *task_ctrl.lock().unwrap() = None;
            session_stop.store(true, Ordering::Relaxed);
            stop_fwd.abort();
            let _ = ev_task.await;

            if task_global_stop.load(Ordering::Relaxed) || task_stop.load(Ordering::Relaxed) {
                info!(room = %room_label, "Headless Virtual LAN room stopped cleanly");
                break;
            }

            let elapsed = started.elapsed();
            let mismatch = stats.snapshot().ownership_mismatch.is_some();
            let delay = backoff.next_delay(elapsed, mismatch);
            match res {
                Ok(()) => {
                    warn!(
                        room = %room_label,
                        retry_in_secs = delay.as_secs(),
                        "Headless room exited unexpectedly; reconnecting"
                    );
                }
                Err(err) => {
                    if mismatch {
                        error!(
                            room = %room_label,
                            retry_in_secs = delay.as_secs(),
                            "Headless room blocked due to ownership mismatch; backing off: {err:#}"
                        );
                    } else {
                        warn!(
                            room = %room_label,
                            attempt = backoff.consecutive_failures(),
                            retry_in_secs = delay.as_secs(),
                            "Headless room session ended ({err:#}); reconnecting"
                        );
                    }
                }
            }

            let deadline = Instant::now() + delay;
            while Instant::now() < deadline {
                if task_global_stop.load(Ordering::Relaxed) || task_stop.load(Ordering::Relaxed) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    });

    RunningRoomHandle {
        plan,
        session_cfg,
        filter,
        ctrl_tx: ctrl_slot,
        room_stop,
        join_handle,
    }
}

async fn stop_room_handle(mut handle: RunningRoomHandle) {
    handle.room_stop.store(true, Ordering::Relaxed);
    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, &mut handle.join_handle).await;
}

fn apply_live_patch(handle: &mut RunningRoomHandle, new_plan: DaemonRoomPlan, patch: LiveRoomPatch) {
    let room = new_plan.session_cfg.room_code.clone();
    // Always persist latest live-updated settings into the shared config snapshot so any future
    // reconnect starts with the updated rules/keys/bridge instead of stale startup settings.
    *handle.session_cfg.write().unwrap() = new_plan.session_cfg.clone();

    if let Some(ref f) = patch.new_filter {
        *handle.filter.write().unwrap() = f.clone();
    }

    if let Some(tx) = handle.ctrl_tx.lock().unwrap().as_ref() {
        if let Some(f) = patch.new_filter {
            let _ = tx.send(VlanControlCommand::UpdateFilter(f));
        }
        if let Some(b) = patch.new_bridge {
            let _ = tx.send(VlanControlCommand::UpdateBridge(b));
        }
        if let Some(routes) = patch.new_accepted_routes {
            let _ = tx.send(VlanControlCommand::UpdateAcceptedBridgeRoutes(routes));
        }
        for (pubkey, add_to_allowlist) in patch.approve_pubkeys {
            let _ = tx.send(VlanControlCommand::ApprovePeer {
                pubkey,
                add_to_allowlist,
            });
        }
        for pubkey in patch.reject_pubkeys {
            let _ = tx.send(VlanControlCommand::RejectPeer { pubkey });
        }
        if let Some(co_hosts) = patch.new_co_hosts {
            let _ = tx.send(VlanControlCommand::SetCoHosts { co_hosts });
        }
    }
    handle.plan = new_plan;
    info!(room = %room, "Applied live configuration hot-reload (no disconnect)");
}

/// Runs the persistent headless multi-room Virtual LAN daemon until `stop` becomes true.
pub async fn run_headless_daemon(
    source: DaemonConfigSource,
    allow_insecure_cli: bool,
    stop: Arc<AtomicBool>,
    mut reload_rx: Option<mpsc::UnboundedReceiver<()>>,
) -> Result<()> {
    let (initial_plans, mut last_fp) = match &source {
        DaemonConfigSource::Inline(cfg) => {
            let plans = build_daemon_room_plans(
                vec![("inline".to_string(), (**cfg).clone())],
                allow_insecure_cli,
            )?;
            (plans, PathFingerprint::new())
        }
        DaemonConfigSource::Paths {
            config_files,
            config_dir,
        } => {
            let raw = load_daemon_configs(config_files, config_dir.as_deref())?;
            let plans = build_daemon_room_plans(raw, allow_insecure_cli)?;
            let fp = snapshot_config_fingerprint(config_files, config_dir.as_deref());
            (plans, fp)
        }
    };

    info!(
        rooms = initial_plans.len(),
        "OpenSpaceFix headless VLAN daemon started (live hot-reload enabled for .ini sources)"
    );
    let mut running: HashMap<String, RunningRoomHandle> = HashMap::new();
    for plan in initial_plans {
        let key = plan.source_key.clone();
        info!(
            source = %key,
            room = %plan.session_cfg.room_code,
            subnet = %plan.filter_cfg.subnet_base,
            adapter = %plan.session_cfg.adapter_name,
            "Scheduled daemon room"
        );
        running.insert(key, spawn_room_supervisor(plan, Arc::clone(&stop)));
    }

    let mut stop_tick = tokio::time::interval(Duration::from_millis(250));
    let mut reload_tick = tokio::time::interval(CONFIG_RELOAD_POLL_INTERVAL);
    // Consume immediate first tick
    reload_tick.tick().await;

    while !stop.load(Ordering::Relaxed) {
        let force_reload = tokio::select! {
            _ = stop_tick.tick() => continue,
            _ = reload_tick.tick() => false,
            ev = async {
                match reload_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending::<Option<()>>().await,
                }
            } => {
                if ev.is_some() {
                    info!("Received reload signal (SIGHUP); re-reading daemon configs");
                    true
                } else {
                    reload_rx = None;
                    false
                }
            }
        };

        let DaemonConfigSource::Paths {
            ref config_files,
            ref config_dir,
        } = source
        else {
            continue;
        };

        let cur_fp = snapshot_config_fingerprint(config_files, config_dir.as_deref());
        if !force_reload && cur_fp == last_fp {
            continue;
        }
        last_fp = cur_fp;

        let new_plans = match load_daemon_configs(config_files, config_dir.as_deref())
            .and_then(|cfgs| build_daemon_room_plans(cfgs, allow_insecure_cli))
        {
            Ok(p) => p,
            Err(err) => {
                error!("Hot-reload rejected (keeping active configuration): {err:#}");
                continue;
            }
        };

        let new_keys: HashSet<String> = new_plans.iter().map(|p| p.source_key.clone()).collect();
        let removed_keys: Vec<String> = running
            .keys()
            .filter(|k| !new_keys.contains(*k))
            .cloned()
            .collect();
        for key in removed_keys {
            if let Some(handle) = running.remove(&key) {
                info!(source = %key, room = %handle.plan.session_cfg.room_code, "Removing room from daemon");
                stop_room_handle(handle).await;
            }
        }

        for plan in new_plans {
            let key = plan.source_key.clone();
            if let Some(existing) = running.get_mut(&key) {
                match diff_room_plan(&existing.plan, &plan) {
                    RoomConfigDiff::Unchanged => {}
                    RoomConfigDiff::LiveUpdate(patch) => {
                        apply_live_patch(existing, plan, patch);
                    }
                    RoomConfigDiff::DisruptiveRestart => {
                        info!(
                            source = %key,
                            room = %plan.session_cfg.room_code,
                            "Disruptive config change detected; restarting room"
                        );
                        if let Some(old_handle) = running.remove(&key) {
                            stop_room_handle(old_handle).await;
                        }
                        running.insert(key, spawn_room_supervisor(plan, Arc::clone(&stop)));
                    }
                }
            } else {
                info!(
                    source = %key,
                    room = %plan.session_cfg.room_code,
                    subnet = %plan.filter_cfg.subnet_base,
                    adapter = %plan.session_cfg.adapter_name,
                    "Adding new room from hot-reloaded config"
                );
                running.insert(key, spawn_room_supervisor(plan, Arc::clone(&stop)));
            }
        }
    }

    info!("Stopping {} headless daemon room(s)...", running.len());
    for (_, handle) in running {
        handle.room_stop.store(true, Ordering::Relaxed);
        let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, handle.join_handle).await;
    }
    let _ = osf_core::handler::clear_active_vlan_state();
    // Keep DEFAULT_SUBNET_BASE referenced cleanly on all configurations.
    let _ = DEFAULT_SUBNET_BASE;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::NodeIdentity;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "osf_daemon_test_{label}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn backoff_doubles_caps_resets_and_handles_ownership_mismatch() {
        let mut bo = DaemonBackoff::new();
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(2));
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(4));
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(8));
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(16));
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(30));
        assert_eq!(bo.next_delay(Duration::from_secs(1), false), Duration::from_secs(30));

        // Ownership mismatch returns dedicated 60s backoff
        assert_eq!(
            bo.next_delay(Duration::from_secs(10), true),
            OWNERSHIP_MISMATCH_BACKOFF
        );

        // Healthy run >= 60s resets exponent back to INITIAL_BACKOFF
        assert_eq!(
            bo.next_delay(HEALTHY_RESET_AFTER, false),
            INITIAL_BACKOFF
        );
        assert_eq!(bo.consecutive_failures(), 1);
    }

    #[test]
    fn load_and_plan_multi_room_allocates_unique_subnets_and_rejects_explicit_collisions() {
        let dir = temp_dir("multi");
        let a_ini = dir.join("01_alpha.ini");
        let b_ini = dir.join("02_beta.ini");
        let ignored_example = dir.join("03_sample.ini.example");
        let ignored_hidden = dir.join(".hidden.ini");

        let mut cfg_a = VlanConfigFile::default();
        cfg_a.room = "HOMESERVERROOMA1".to_string();
        cfg_a.signal = Some("public".to_string());
        cfg_a.relay = "auto".to_string();
        cfg_a.passphrase = Some("pass-a".to_string());
        std::fs::write(&a_ini, cfg_a.to_ini_string()).unwrap();

        let mut cfg_b = VlanConfigFile::default();
        cfg_b.room = "OLLAMAROOMBBBB22".to_string();
        cfg_b.signal = Some("public".to_string());
        cfg_b.relay = "auto".to_string();
        cfg_b.passphrase = Some("pass-b".to_string());
        std::fs::write(&b_ini, cfg_b.to_ini_string()).unwrap();

        std::fs::write(&ignored_example, "room = IGNORED\n").unwrap();
        std::fs::write(&ignored_hidden, "room = IGNORED\n").unwrap();

        let loaded = load_daemon_configs(&[], Some(&dir)).expect("loads 2 sorted ini files");
        assert_eq!(loaded.len(), 2);
        assert!(loaded[0].0.ends_with("01_alpha.ini"));
        assert!(loaded[1].0.ends_with("02_beta.ini"));

        let plans = build_daemon_room_plans(loaded, false).expect("allocates non-overlapping plans");
        assert_eq!(plans.len(), 2);
        assert_ne!(plans[0].filter_cfg.subnet_base, plans[1].filter_cfg.subnet_base);
        assert_ne!(
            plans[0].session_cfg.adapter_name,
            plans[1].session_cfg.adapter_name
        );

        // Explicit duplicate subnet must fail fast
        let mut dup1 = cfg_a.clone();
        dup1.subnet = Some("10.66.42.0".to_string());
        dup1.adapter_name = "OSF-A".to_string();
        let mut dup2 = cfg_b.clone();
        dup2.subnet = Some("10.66.42.0".to_string());
        dup2.adapter_name = "OSF-B".to_string();
        let err = build_daemon_room_plans(
            vec![("a".to_string(), dup1), ("b".to_string(), dup2)],
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "unexpected err: {err}");

        // Explicit duplicate adapter must fail fast
        let mut ad1 = cfg_a;
        ad1.subnet = Some("10.66.41.0".to_string());
        ad1.adapter_name = "OSF-DUP".to_string();
        let mut ad2 = cfg_b;
        ad2.subnet = Some("10.66.42.0".to_string());
        ad2.adapter_name = "OSF-DUP".to_string();
        let err = build_daemon_room_plans(
            vec![("a".to_string(), ad1), ("b".to_string(), ad2)],
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("conflicts"), "unexpected err: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_room_plan_distinguishes_live_updates_from_disruptive_restarts() {
        let id1 = NodeIdentity::generate();
        let id2 = NodeIdentity::generate();

        let mut base = VlanConfigFile::default();
        base.room = "DAEMONDIFFROOM01".to_string();
        base.signal = Some("public".to_string());
        base.relay = "auto".to_string();
        base.passphrase = Some("secret".to_string());
        base.allowed_pubkeys = vec![id1.public_key_hex()];

        let old_plan = build_daemon_room_plans(vec![("r1".to_string(), base.clone())], false)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            diff_room_plan(&old_plan, &old_plan),
            RoomConfigDiff::Unchanged
        );

        // Live update: preset + bridge + allowlist add + co-host
        let mut live = base.clone();
        live.preset = "jellyfin".to_string();
        live.bridge_enabled = true;
        live.bridge_rules = vec!["Ollama|127.0.0.1|tcp|11434|11434|any".to_string()];
        live.allowed_pubkeys.push(id2.public_key_hex());
        live.co_hosts.push(id2.public_key_hex());
        let live_plan = build_daemon_room_plans(vec![("r1".to_string(), live)], false)
            .unwrap()
            .pop()
            .unwrap();
        match diff_room_plan(&old_plan, &live_plan) {
            RoomConfigDiff::LiveUpdate(patch) => {
                assert!(patch.new_filter.is_some());
                assert!(patch.new_bridge.is_some());
                assert_eq!(patch.approve_pubkeys, vec![(id2.public_key_bytes(), true)]);
                assert_eq!(patch.new_co_hosts, Some(vec![id2.public_key_bytes()]));
            }
            other => panic!("expected LiveUpdate, got {other:?}"),
        }

        // Disruptive: clearing allowlist (empty <-> non-empty changes mandatory manual approval)
        let mut cleared = base.clone();
        cleared.allowed_pubkeys.clear();
        let cleared_plan = build_daemon_room_plans(vec![("r1".to_string(), cleared)], false)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            diff_room_plan(&old_plan, &cleared_plan),
            RoomConfigDiff::DisruptiveRestart
        );

        // Disruptive: changing passphrase
        let mut new_pw = base;
        new_pw.passphrase = Some("other-secret".to_string());
        let new_pw_plan = build_daemon_room_plans(vec![("r1".to_string(), new_pw)], false)
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            diff_room_plan(&old_plan, &new_pw_plan),
            RoomConfigDiff::DisruptiveRestart
        );
    }

    #[test]
    fn adding_second_room_preserves_first_room_adapter_name() {
        let mut r1 = VlanConfigFile::default();
        r1.room = "ROOMONE01".to_string();
        r1.passphrase = Some("pw1".to_string());
        r1.subnet = Some("10.66.0.0".to_string());

        let mut r2 = VlanConfigFile::default();
        r2.room = "ROOMTWO02".to_string();
        r2.passphrase = Some("pw2".to_string());
        r2.subnet = None;

        let single =
            build_daemon_room_plans(vec![("r1".to_string(), r1.clone())], false).unwrap();
        assert_eq!(single[0].session_cfg.adapter_name, "OSF-VLAN");

        let multi = build_daemon_room_plans(
            vec![("r1".to_string(), r1), ("r2".to_string(), r2)],
            false,
        )
        .unwrap();
        assert_eq!(multi[0].session_cfg.adapter_name, "OSF-VLAN");
        assert_eq!(multi[1].session_cfg.adapter_name, "OSF-VLAN-2");
        assert_eq!(
            diff_room_plan(&single[0], &multi[0]),
            RoomConfigDiff::Unchanged,
            "adding a second room must NOT alter or restart the first room"
        );
    }
}
