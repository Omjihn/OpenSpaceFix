use crate::autostart;
use crate::deeplink;
use crate::modals;
use crate::rooms::{
    allocate_non_overlapping_vlan_target, resolve_download_destination, resolve_vlan_endpoints,
    sanitize_display_text, vlan_transport_mode_for, ActiveTransfer, AllowedPeerEntry, FriendEntry,
    PendingIncomingTransfer, ResolvedVlanEndpoints, RoomFirewallSelection, RoomSession,
    SavedFirewallProfile, SavedRoomProfile, TransferDirection, TransferStatus,
};
use crate::tabs;
use crate::theme::{self, ConnStatus};
use crate::tray::{TrayCommand, TrayHandle};
use eframe::egui::{self, Color32};
use osf_core::benchmark::BenchmarkReport;
use osf_core::compat_db::{build_report_markdown, fetch_compat_db, CompatDb};
use osf_core::config::{NetworkingMode, OsfConfig};
use osf_core::diagnostics::{NatType, NetworkReport};
use osf_core::handler::{
    apply_handler_networking_defaults, apply_handler_with_plan, args_use_dynamic_tokens,
    clear_active_vlan_state, discover_handler_for_game, load_handler, preview_handler_plan,
    manifest_requires_vlan, read_applied_handler_manifest, refresh_dynamic_handler_tweaks, resolve_companion_commands,
    resolve_launch_args, resolve_safe_dest, spawn_companion_processes, terminate_companions,
    write_active_vlan_state, ActiveVlanState, HandlerManifest, HandlerPlan, HandlerTemplateVars,
    LoadedHandler, RunningCompanion,
};
#[cfg(test)]
use osf_core::handler::{clear_active_vlan_state_at_paths, write_active_vlan_state_to_paths};
use osf_core::game_library::{
    discover_all_games, DiscoveredGame, GameSource, LibraryDiscoveryOptions,
};
use osf_core::patcher::{
    apply_handler_only_patch, apply_patch, detect_launch_exe, find_eos_sdk_libraries,
    find_steam_api_libraries, inspect_patch_health, inspect_patch_health_with_libs,
    remove_patch_smart, resolve_config_paths_from_libs, scan_pre_patch_warnings,
    PatchHealthReport, PatchState, PrePatchWarning, PrePatchWarningKind, SkippedRestoreReason,
};
use osf_core::rendezvous::{
    generate_room_code, generate_room_code_with_len, is_mqtt_signaling, is_valid_room_code,
    listen_mqtt_room_with_identity, normalize_room_code, MqttMember, RoomEvent,
    DEFAULT_PERMANENT_ROOM_CODE_LEN, MAX_ROOM_CODE_LEN, MIN_ROOM_CODE_LEN,
};
use osf_core::self_updater::{
    check_for_update, cleanup_old_update_files, current_version, download_and_apply_update,
    relaunch_self, ReleaseInfo, UpdateOutcome,
};
use osf_core::steam_library::{
    fetch_steam_multiplayer_info, find_steam_cloud_save_dirs, SteamAppMultiplayerInfo,
};
use osf_core::wrapper_updater::{
    all_wrapper_assets, any_wrapper_available_for, asset_name_for_wrapper, discover_wrapper,
    discover_wrapper_with_cache, expected_wrapper_dll_name, shared_wrapper_cache_dir,
    sync_wrappers, wrapper_assets,
    SyncReport, DEFAULT_WRAPPER_REPO,
};
use osf_vlan::device::has_tun_privileges;
use osf_vlan::ipc::{run_vlan_session_via_ipc, IpcSessionStartConfig};
use osf_vlan::service::{
    detect_service_status, download_wintun_dll, install_service_interactive,
    start_service_interactive, uninstall_service_interactive, VlanServiceState, VlanServiceStatus,
};
use osf_vlan::{
    format_bytes, run_transfer_listener_with_room, run_userspace_session_with_channels,
    run_userspace_transfer_listener_with_room, run_vlan_session_with_channels,
    send_path_over_stream_authenticated, send_path_to_peer_authenticated, IncomingTransferRequest,
    NodeIdentity, TransferDecision, TransferOutcome, TransferProgress, TransferSenderAuth,
    UserspaceNetHandle, VlanControlCommand, VlanEvent, VlanSessionConfig, VlanTransportMode,
    OSF_FILE_TRANSFER_PORT,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

fn resolve_verified_incoming_transfer_sender<'a>(
    verified_pubkey_hex: Option<&str>,
    peer_ip: Ipv4Addr,
    approved_peers: &'a [osf_vlan::ApprovedPeerInfo],
) -> Option<&'a osf_vlan::ApprovedPeerInfo> {
    let clean_pk = verified_pubkey_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    approved_peers.iter().find(|p| {
        !p.pubkey_hex.trim().is_empty()
            && p.pubkey_hex.eq_ignore_ascii_case(clean_pk)
            && p.virtual_ip == peer_ip
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Games,
    Room,
    Net,
    Config,
}

#[derive(Clone, Default, Debug)]
pub struct InFlightFlag(Arc<AtomicBool>);

pub struct InFlightGuard(Arc<AtomicBool>);

impl InFlightFlag {
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    pub fn is_busy(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }

    pub fn try_acquire(&self) -> Option<InFlightGuard> {
        if self.0.swap(true, Ordering::AcqRel) {
            None
        } else {
            Some(InFlightGuard(Arc::clone(&self.0)))
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

pub const MAX_CONCURRENT_OUTGOING_TRANSFERS: usize = 4;

struct InspectorRequest {
    gen: u64,
    idx: usize,
    game: DiscoveredGame,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum ConfigSubTab {
    #[default]
    GeneralNetwork,
    WindowAlerts,
    TransfersFriends,
    VlanService,
}

pub enum WorkerEvent {
    GamesScanned(Vec<DiscoveredGame>),
    RoomQueried {
        room_id: String,
        result: Result<Vec<MqttMember>, String>,
    },
    RoomConnChanged {
        room_id: String,
        listener_gen: u64,
        connected: bool,
    },
    ChatSent {
        room_id: String,
        result: Result<String, String>,
    },
    ChatReceived {
        room_id: String,
        listener_gen: u64,
        line: String,
        verified_pubkey_hex: Option<String>,
        sender_name: Option<String>,
        body: Option<String>,
    },
    PeerSeen {
        room_id: String,
        listener_gen: u64,
        member: MqttMember,
    },
    PeerLeft {
        room_id: String,
        listener_gen: u64,
        peer_id: String,
    },
    VlanEventReceived {
        room_id: String,
        vlan_gen: u64,
        event: VlanEvent,
    },
    VlanStopped {
        room_id: String,
        vlan_gen: u64,
        userspace_only: bool,
        result: Result<(), String>,
    },
    UserspaceNetReady {
        room_id: String,
        vlan_gen: u64,
        net: Arc<UserspaceNetHandle>,
    },
    VlanServiceStatusUpdated(VlanServiceStatus),
    VlanServiceActionDone {
        action: String,
        result: Result<(), String>,
        new_status: VlanServiceStatus,
        auto_start_room_id: Option<String>,
    },
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    LinuxRebootFailed(String),
    WintunDownloadDone {
        result: Result<PathBuf, String>,
        new_status: VlanServiceStatus,
    },
    NatDiagnosed(NetworkReport),
    BenchmarkDone(Result<BenchmarkReport, String>),
    WrappersSynced(Result<SyncReport, String>),
    WrapperDownloadDone {
        dest: PathBuf,
        result: Result<SyncReport, String>,
    },
    UpdateCheckDone {
        manual: bool,
        result: Result<Option<ReleaseInfo>, String>,
    },
    UpdateApplyDone(Result<UpdateOutcome, String>),
    CompatDbLoaded(CompatDb),
    SteamMpInfo(u32, Option<SteamAppMultiplayerInfo>),
    InspectorReady {
        gen: u64,
        cache: GameInspectorCache,
    },
    TransferIncoming {
        room_id: String,
        request: IncomingTransferRequest,
    },
    TransferProgress {
        room_id: String,
        progress: TransferProgress,
    },
    TransferDone {
        room_id: String,
        transfer_id: String,
        result: Result<TransferOutcome, String>,
    },
    TransferListenerStopped {
        room_id: String,
        ip: Ipv4Addr,
        error: Option<String>,
    },
    FilePickedForSend {
        room_id: String,
        peer_name: String,
        peer_ip: Ipv4Addr,
        path: PathBuf,
        is_folder: bool,
    },
    SavePathPickedForReceive {
        room_id: String,
        transfer_id: String,
        save_path: Option<PathBuf>,
    },
    GameExited {
        game_name: String,
        stopped_companions: usize,
    },
}

pub const MODES: &[(&str, NetworkingMode)] = &[
    ("auto", NetworkingMode::Auto),
    ("lan", NetworkingMode::Lan),
    ("p2p_only", NetworkingMode::P2pOnly),
    ("relay_only", NetworkingMode::RelayOnly),
    ("steam_sdr", NetworkingMode::SteamSdr),
    ("offline", NetworkingMode::Offline),
];

pub const VLAN_PRESETS: &[&str] = &[
    "General LAN",
    "Minecraft LAN (224.0.2.60:4445)",
    "Ollama (:11434)",
    "Dedicated Server",
    "Custom",
];

pub struct GameInspectorCache {
    pub idx: usize,
    pub steam_libs: Vec<PathBuf>,
    pub eos_libs: Vec<PathBuf>,
    pub warnings: Vec<PrePatchWarning>,
    pub active_cfg: Option<OsfConfig>,
    pub cloud_dirs: Vec<PathBuf>,
    pub local_handler_path: Option<PathBuf>,
    pub applied_handler_manifest: Option<HandlerManifest>,
    pub patch_health: PatchHealthReport,
}

pub struct PendingPatchConfirm {
    pub idx: usize,
    pub cfg: OsfConfig,
    pub experimental: bool,
    pub warnings: Vec<PrePatchWarning>,
    pub handler: Option<(LoadedHandler, HandlerPlan)>,
}

pub struct PendingWrapperPatch {
    pub game_name: String,
    pub install_dir: PathBuf,
    pub cfg: OsfConfig,
    pub experimental: bool,
    pub handler: Option<(LoadedHandler, HandlerPlan)>,
    pub target_asset: &'static str,
}

#[derive(Debug, Clone)]
pub struct StatusToast {
    pub message: String,
    pub is_error: bool,
    pub created_at: Instant,
    pub duration: Duration,
}

struct RoomSecuritySource<'a> {
    room_code: &'a str,
    passphrase: Option<&'a str>,
    allowed_pubkeys: &'a [AllowedPeerEntry],
    approved_pubkeys: &'a [AllowedPeerEntry],
    co_hosts: &'a [AllowedPeerEntry],
    owner_pubkey: Option<&'a str>,
    signal_override: Option<&'a str>,
    relay_override: Option<&'a str>,
    effective_manual_approval: bool,
    has_allowlist: bool,
}

fn default_permanent_room_code_len() -> usize {
    DEFAULT_PERMANENT_ROOM_CODE_LEN
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GameStatusFilter {
    #[default]
    All,
    Patched,
    Issues,
    Vanilla,
    NeedsWrapper,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum GameSourceFilter {
    #[default]
    All,
    Steam,
    EpicHeroic,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GameStatusPill {
    PatchBroken,
    Patched,
    Vanilla,
    NeedsWrapper,
    EosSdk,
    NoApi,
}

pub fn classify_game_status(game: &DiscoveredGame, wrapper_available: bool) -> GameStatusPill {
    if game.has_patch_issue() {
        GameStatusPill::PatchBroken
    } else if game.is_patched {
        GameStatusPill::Patched
    } else if game.has_steam_api && wrapper_available {
        GameStatusPill::Vanilla
    } else if game.has_steam_api {
        GameStatusPill::NeedsWrapper
    } else if game.has_eos_sdk {
        GameStatusPill::EosSdk
    } else {
        GameStatusPill::NoApi
    }
}

pub fn game_matches_filter(
    game: &DiscoveredGame,
    wrapper_available: bool,
    status_filter: GameStatusFilter,
    source_filter: GameSourceFilter,
    steam_api_only: bool,
    query_lower: &str,
) -> bool {
    let source_ok = match source_filter {
        GameSourceFilter::All => true,
        GameSourceFilter::Steam => game.source == GameSource::Steam,
        GameSourceFilter::EpicHeroic => matches!(
            game.source,
            GameSource::Epic | GameSource::Heroic | GameSource::Legendary
        ),
        GameSourceFilter::Custom => game.source == GameSource::Custom,
    };
    if !source_ok {
        return false;
    }
    if steam_api_only && !game.has_steam_api {
        return false;
    }
    if !query_lower.is_empty() {
        let name_hit = game.name.to_ascii_lowercase().contains(query_lower);
        let appid_hit = game.appid > 0 && game.appid.to_string().contains(query_lower);
        let ext_hit = game
            .external_id
            .as_deref()
            .is_some_and(|id| id.to_ascii_lowercase().contains(query_lower));
        if !name_hit && !appid_hit && !ext_hit {
            return false;
        }
    }
    match status_filter {
        GameStatusFilter::All => true,
        GameStatusFilter::Patched => game.is_patched && !game.has_patch_issue(),
        GameStatusFilter::Issues => game.has_patch_issue(),
        GameStatusFilter::Vanilla => {
            classify_game_status(game, wrapper_available) == GameStatusPill::Vanilla
        }
        GameStatusFilter::NeedsWrapper => {
            classify_game_status(game, wrapper_available) == GameStatusPill::NeedsWrapper
        }
    }
}

pub fn generate_guest_player_name(local_pubkey_hex: &str) -> String {
    let hex_tag: String = local_pubkey_hex
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .collect::<String>()
        .to_ascii_lowercase();
    if hex_tag.len() >= 4 {
        format!("guest-{hex_tag}")
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() ^ std::process::id())
            .unwrap_or_else(|_| std::process::id());
        format!("guest-{:06x}", nanos & 0x00FF_FFFF)
    }
}

pub fn is_default_guest_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("Player")
        || trimmed.to_ascii_lowercase().starts_with("guest-")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct OsfGuiProfile {
    #[serde(default)]
    pub room_code: String,
    #[serde(default)]
    pub player_name: String,
    #[serde(default)]
    pub mode_idx: usize,
    #[serde(default)]
    pub signal_server: String,
    #[serde(default)]
    pub relay_server: String,
    #[serde(default)]
    pub experimental: bool,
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
    #[serde(default = "default_true")]
    pub enable_ipv6: bool,
    #[serde(default)]
    pub hide_gui_presence: bool,
    #[serde(default = "default_true")]
    pub steam_api_only: bool,
    #[serde(default)]
    pub game_search: String,
    #[serde(default)]
    pub game_status_filter: GameStatusFilter,
    #[serde(default)]
    pub game_source_filter: GameSourceFilter,
    #[serde(default)]
    pub custom_game_dirs: Vec<String>,
    #[serde(default)]
    pub launch_overrides: HashMap<String, String>,
    #[serde(default)]
    pub vlan_preset_idx: usize,
    #[serde(default)]
    pub vlan_custom_ip: String,
    #[serde(default)]
    pub vlan_custom_port_start: String,
    #[serde(default)]
    pub vlan_custom_port_end: String,
    #[serde(default = "default_permanent_room_code_len")]
    pub permanent_room_code_length: usize,
    #[serde(default)]
    pub saved_rooms: Vec<SavedRoomProfile>,
    #[serde(default)]
    pub firewall_profiles: Vec<SavedFirewallProfile>,
    #[serde(default)]
    pub friends: Vec<FriendEntry>,
    #[serde(default)]
    pub last_permanent_room_id: Option<String>,
    #[serde(default)]
    pub close_to_tray: bool,
    #[serde(default)]
    pub start_in_tray: bool,
    #[serde(default)]
    pub launch_on_startup: bool,
    #[serde(default)]
    pub default_download_dir: String,
    #[serde(default)]
    pub auto_accept_trusted_transfers: bool,
    #[serde(default)]
    pub first_run_checklist_dismissed: bool,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    #[serde(default = "default_true")]
    pub notify_peer_approvals: bool,
    #[serde(default = "default_true")]
    pub notify_incoming_transfers: bool,
    #[serde(default = "default_true")]
    pub notify_room_chat: bool,
    #[serde(default = "default_true")]
    pub auto_register_uri_scheme: bool,
}

impl OsfGuiProfile {
    pub(crate) fn from_app(app: &OsfGuiApp) -> Self {
        let active_perm = app
            .active_room()
            .filter(|r| !r.is_ephemeral)
            .and_then(|r| {
                r.saved_room_id
                    .as_ref()
                    .map(|id| (id.clone(), r.room_code.clone()))
            });
        // Never persist ephemeral Quick Room codes to disk!
        let (last_permanent_room_id, room_code, vlan_preset_idx, vlan_custom_ip, vlan_custom_port_start, vlan_custom_port_end) =
            if let Some((sid, scode)) = active_perm {
                let r = app.active_room().unwrap();
                (
                    Some(sid),
                    scode,
                    r.vlan_preset_idx,
                    r.vlan_custom_ip.clone(),
                    r.vlan_custom_port_start.trim().to_string(),
                    r.vlan_custom_port_end.trim().to_string(),
                )
            } else {
                (
                    None,
                    String::new(),
                    0,
                    String::new(),
                    "25565".to_string(),
                    "25575".to_string(),
                )
            };

        Self {
            room_code,
            player_name: app.player_name.trim().to_string(),
            mode_idx: app.mode_idx,
            signal_server: app.signal_server.trim().to_string(),
            relay_server: app.relay_server.trim().to_string(),
            experimental: app.experimental,
            auto_accept_invites: app.auto_accept_invites,
            auto_send_invites: app.auto_send_invites,
            auto_invite_delay_ms: app
                .auto_invite_delay_ms
                .min(osf_core::config::MAX_AUTO_INVITE_DELAY_MS),
            auto_invite_retry_cooldown_ms: app
                .auto_invite_retry_cooldown_ms
                .min(osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS),
            auto_invite_max_retries: app
                .auto_invite_max_retries
                .min(osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES),
            enable_ipv6: app.enable_ipv6,
            hide_gui_presence: app.hide_gui_presence,
            steam_api_only: app.steam_api_only,
            game_search: app.game_search.clone(),
            game_status_filter: app.game_status_filter,
            game_source_filter: app.game_source_filter,
            custom_game_dirs: app.custom_game_dirs.clone(),
            launch_overrides: app.launch_overrides.clone(),
            vlan_preset_idx,
            vlan_custom_ip,
            vlan_custom_port_start,
            vlan_custom_port_end,
            permanent_room_code_length: app
                .permanent_room_code_length
                .clamp(MIN_ROOM_CODE_LEN, MAX_ROOM_CODE_LEN),
            saved_rooms: app.saved_rooms.clone(),
            firewall_profiles: app.firewall_profiles.clone(),
            friends: app.friends.clone(),
            last_permanent_room_id,
            close_to_tray: app.close_to_tray,
            start_in_tray: app.start_in_tray,
            launch_on_startup: app.launch_on_startup,
            default_download_dir: app.default_download_dir.trim().to_string(),
            auto_accept_trusted_transfers: app.auto_accept_trusted_transfers,
            first_run_checklist_dismissed: app.first_run_checklist_dismissed,
            desktop_notifications: app.desktop_notifications,
            notify_peer_approvals: app.notify_peer_approvals,
            notify_incoming_transfers: app.notify_incoming_transfers,
            notify_room_chat: app.notify_room_chat,
            auto_register_uri_scheme: app.auto_register_uri_scheme,
        }
    }
}

#[derive(Debug)]
pub(crate) enum ProfileLoadResult {
    Loaded(OsfGuiProfile),
    Missing,
    CorruptBackedUp {
        backup_path: PathBuf,
        error: String,
    },
    IoError(String),
}

pub const MAX_OPEN_ROOMS: usize = 8;

pub(crate) fn load_profile_from_path(path: &Path) -> ProfileLoadResult {
    if !path.exists() {
        return ProfileLoadResult::Missing;
    }
    let raw_bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return ProfileLoadResult::IoError(e.to_string()),
    };
    let raw_text = String::from_utf8_lossy(&raw_bytes);
    match serde_json::from_str::<OsfGuiProfile>(&raw_text) {
        Ok(mut p) => {
            for room in &mut p.saved_rooms {
                if let Some(ref stored) = room.passphrase {
                    if !stored.is_empty() {
                        match osf_core::secret_store::unprotect_secret_string(stored) {
                            Ok(plain) => room.passphrase = Some(plain),
                            Err(err) => {
                                eprintln!(
                                    "failed to decrypt passphrase for saved room '{}': {err}",
                                    room.label
                                );
                                room.passphrase = None;
                            }
                        }
                    }
                }
            }
            ProfileLoadResult::Loaded(p)
        }
        Err(parse_err) => {
            let backup_path = path.with_extension("json.bak");
            let _ = fs::write(&backup_path, &raw_bytes);
            let _ = osf_core::secret_store::restrict_file_to_current_user(&backup_path);
            ProfileLoadResult::CorruptBackedUp {
                backup_path,
                error: parse_err.to_string(),
            }
        }
    }
}

pub(crate) fn save_profile_to_path(path: &Path, profile: &OsfGuiProfile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let mut stored_profile = profile.clone();
    for room in &mut stored_profile.saved_rooms {
        if let Some(mut plain) = room.passphrase.take() {
            if !plain.is_empty() {
                let protected = osf_core::secret_store::protect_secret_string(&plain);
                plain.zeroize();
                room.passphrase = Some(
                    protected
                        .map_err(|e| format!("protect passphrase for '{}': {e}", room.label))?,
                );
            } else {
                room.passphrase = Some(plain);
            }
        }
    }
    let json = serde_json::to_string_pretty(&stored_profile)
        .map_err(|e| format!("serialize profile: {e}"))?;
    let tmp_path = path.with_extension("json.tmp");

    {
        use std::io::Write;
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
            f
        };
        #[cfg(not(unix))]
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;

        f.write_all(json.as_bytes())
            .map_err(|e| format!("write {}: {e}", tmp_path.display()))?;
        let _ = f.sync_all();
    }
    let _ = osf_core::secret_store::restrict_file_to_current_user(&tmp_path);

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp_path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            let _ = osf_core::secret_store::restrict_file_to_current_user(path);
            return Ok(());
        }
        let _ = fs::remove_file(path);
        let res = fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("replace {}: {e}", path.display())
        });
        if res.is_ok() {
            let _ = osf_core::secret_store::restrict_file_to_current_user(path);
        }
        res
    }
    #[cfg(not(target_os = "windows"))]
    {
        let res = fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename {}: {e}", path.display())
        });
        if res.is_ok() {
            let _ = osf_core::secret_store::restrict_file_to_current_user(path);
        }
        res
    }
}

pub fn should_hide_to_tray_on_close(
    close_to_tray: bool,
    tray_active: bool,
    force_quit: bool,
) -> bool {
    close_to_tray && tray_active && !force_quit
}

pub fn read_start_in_tray_pref() -> bool {
    let Some(path) = profile_path() else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<OsfGuiProfile>(&raw)
        .map(|p| p.start_in_tray)
        .unwrap_or(false)
}

#[cfg(not(test))]
fn profile_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))?;
    Some(base.join("OpenSpaceFix").join("profile.json"))
}

#[cfg(test)]
fn profile_path() -> Option<PathBuf> {
    None
}

pub struct OsfGuiApp {
    pub tab: Tab,
    pub config_subtab: ConfigSubTab,
    pub games: Vec<DiscoveredGame>,
    pub selected_game: Option<usize>,
    pub selected_cloud_save_idx: usize,
    pub steam_api_only: bool,
    pub game_search: String,
    pub game_status_filter: GameStatusFilter,
    pub game_source_filter: GameSourceFilter,
    pub custom_game_dirs: Vec<String>,
    pub custom_folders_modal_open: bool,
    pub revert_all_confirm_open: bool,
    pub wrappers_ready_regular: bool,
    pub wrappers_ready_experimental: bool,

    /// Active game-patching / focused room code (synced when switching rooms or via [SET AS GAME ROOM]).
    pub room_code: String,
    pub rooms: Vec<RoomSession>,
    pub active_room_id: String,
    pub next_quick_seq: u64,
    pub next_transfer_seq: u64,
    pub saved_rooms: Vec<SavedRoomProfile>,
    pub firewall_profiles: Vec<SavedFirewallProfile>,
    pub friends: Vec<FriendEntry>,
    pub permanent_room_code_length: usize,
    pub join_code_input: String,
    pub local_identity: NodeIdentity,
    pub local_pubkey_hex: String,
    pub local_fingerprint: String,

    pub net_output: String,
    pub stun_server: String,
    pub last_nat_type: Option<NatType>,
    pub last_ipv6_available: Option<bool>,
    pub last_bench_status: Option<(ConnStatus, String)>,

    pub player_name: String,
    pub mode_idx: usize,
    pub signal_server: String,
    pub relay_server: String,
    pub last_committed_signal_server: String,
    pub last_committed_relay_server: String,
    pub experimental: bool,
    pub auto_accept_invites: bool,
    pub auto_send_invites: bool,
    pub auto_invite_delay_ms: u32,
    pub auto_invite_retry_cooldown_ms: u32,
    pub auto_invite_max_retries: u32,
    pub enable_ipv6: bool,
    pub hide_gui_presence: bool,

    pub compat_db_syncing: InFlightFlag,
    pub wrapper_syncing: InFlightFlag,
    pub scanning_libraries: InFlightFlag,
    pub patching_game: InFlightFlag,
    pub nat_diagnosing: InFlightFlag,
    pub benchmark_running: InFlightFlag,
    pub picking_send_file: InFlightFlag,
    pub status_line: String,
    pub status_toast: Option<StatusToast>,
    pub console_open: bool,
    pub console_log: Vec<String>,
    pub tx: Sender<WorkerEvent>,
    pub rx: Receiver<WorkerEvent>,

    pub custom_patch_open: bool,
    pub custom_patch_game_idx: Option<usize>,
    pub custom_patch_player_name: String,
    pub custom_patch_room_code: String,
    pub custom_patch_mode_idx: usize,
    pub custom_patch_signal_server: String,
    pub custom_patch_relay_server: String,
    pub custom_patch_experimental: bool,
    pub custom_patch_auto_accept_invites: bool,
    pub custom_patch_auto_send_invites: bool,
    pub custom_patch_auto_invite_delay_ms: u32,
    pub custom_patch_auto_invite_retry_cooldown_ms: u32,
    pub custom_patch_auto_invite_max_retries: u32,
    pub custom_patch_launch_exe: String,
    pub launch_overrides: HashMap<String, String>,
    pub linux_launch_open: bool,
    pub linux_launch_game_idx: Option<usize>,
    pub linux_launch_tab: usize,
    pub vlan_required_open: bool,
    pub vlan_required_game_idx: Option<usize>,
    pub pending_prune_prompt: Option<modals::transfer_prune::PendingPrunePrompt>,
    pub pending_ini_sync_confirm: Option<modals::ini_sync_confirm::PendingIniSyncConfirm>,
    pub available_update: Option<ReleaseInfo>,
    pub update_banner_dismissed: bool,
    pub update_checking: InFlightFlag,
    pub update_applying: InFlightFlag,
    pub update_status_msg: Option<String>,
    pub update_pending_relaunch: Option<PathBuf>,
    pub compat_db: CompatDb,
    pub pending_patch_confirm: Option<PendingPatchConfirm>,
    pub pending_deeplink: Option<deeplink::OsfInviteLink>,
    pub pending_deeplink_save_permanent: bool,
    pub pending_deeplink_passphrase: String,
    pub pending_deeplink_show_pass: bool,
    pub pending_deeplink_error: Option<String>,
    pub pending_deeplink_focus_pass: bool,
    pub pending_deeplink_opened_at: Option<Instant>,
    pub pending_deeplink_replaced: bool,
    pub steam_mp_cache: HashMap<u32, Option<SteamAppMultiplayerInfo>>,
    pub inspector_cache: Option<GameInspectorCache>,
    inspector_req_tx: Option<Sender<InspectorRequest>>,
    inspector_gen: u64,
    inspector_in_flight_idx: Option<usize>,

    pub perm_modal_open: bool,
    pub perm_modal_edit_id: Option<String>,
    pub perm_modal_label: String,
    pub perm_modal_code: String,
    pub perm_modal_passphrase: String,
    pub perm_modal_show_pass: bool,
    pub perm_modal_allowlist: Vec<AllowedPeerEntry>,
    pub perm_modal_new_key_label: String,
    pub perm_modal_new_key_hex: String,
    pub perm_modal_co_hosts: Vec<AllowedPeerEntry>,
    pub perm_modal_new_co_host_label: String,
    pub perm_modal_new_co_host_hex: String,
    pub perm_modal_owner_pubkey: String,
    pub perm_modal_manual_approval: bool,
    pub perm_modal_preset_idx: usize,
    pub perm_modal_firewall: RoomFirewallSelection,
    pub perm_modal_signal_server: String,
    pub perm_modal_relay_server: String,
    pub perm_modal_auto_connect: bool,
    pub perm_modal_export_include_pass: bool,
    pub perm_modal_error: Option<String>,
    pub pending_auto_vlan_room_ids: Vec<String>,
    pub initial_vlan_service_checked: bool,

    pub firewall_modal: modals::firewall_rules::FirewallModalState,
    pub lan_bridge_modal: modals::lan_bridge::LanBridgeModalState,

    pub wrapper_dl_open: bool,
    pub wrapper_dl_busy: InFlightFlag,
    pub wrapper_dl_dest: String,
    pub wrapper_dl_repo: String,
    pub wrapper_dl_tag: String,
    pub wrapper_dl_selected: [bool; 5],
    pub wrapper_dl_reason: Option<String>,
    pub pending_patch_after_wrapper_dl: Option<PendingWrapperPatch>,
    pub wrapper_dl_last_result: Option<String>,

    pub vlan_service_status: VlanServiceStatus,
    pub vlan_service_busy: InFlightFlag,
    pub vlan_service_refreshing: InFlightFlag,
    vlan_status_req_tx: Option<Sender<InFlightGuard>>,
    vlan_service_delayed_refresh_at: Option<Instant>,
    pub vlan_service_modal_open: bool,
    pub vlan_service_reboot_modal_open: bool,
    pub vlan_service_reboot_error: Option<String>,
    pub vlan_service_consent_checked: bool,
    pub vlan_service_pending_room_id: Option<String>,
    pub vlan_service_last_error: Option<String>,

    pub friend_modal_open: bool,
    pub friend_modal_pubkey_hex: String,
    pub friend_modal_reported_name: String,
    pub friend_modal_nickname: String,
    pub friend_modal_trusted: bool,
    pub friend_modal_error: Option<String>,
    pub new_friend_nickname: String,
    pub new_friend_pubkey_hex: String,
    pub friend_book_error: Option<String>,

    pub first_run_checklist_dismissed: bool,
    pub uri_scheme_registered: bool,
    pub auto_register_uri_scheme: bool,
    pub profile_warning: Option<String>,

    pub desktop_notifications: bool,
    pub notify_peer_approvals: bool,
    pub notify_incoming_transfers: bool,
    pub notify_room_chat: bool,
    pub window_focused: bool,
    pub unread_alert_count: usize,
    last_chat_notify_at: Option<Instant>,

    pub close_to_tray: bool,
    pub start_in_tray: bool,
    pub launch_on_startup: bool,
    pub default_download_dir: String,
    pub auto_accept_trusted_transfers: bool,
    pub window_visible: bool,
    pub start_hidden_pending: u8,
    pub force_quit: Arc<AtomicBool>,
    pub tray: TrayHandle,
    last_tray_status: (bool, String, bool, usize),
    active_companion_groups: Vec<Arc<std::sync::Mutex<Vec<RunningCompanion>>>>,
    last_published_vlan_state: Option<(String, Option<String>, bool, Option<String>)>,
}

impl OsfGuiApp {
    #[allow(dead_code)]
    pub fn new() -> Self {
        Self::new_inner(TrayHandle::disabled(), Arc::new(AtomicBool::new(false)), false, None)
    }

    pub fn new_with_tray(
        egui_ctx: egui::Context,
        main_hwnd: Option<isize>,
        start_hidden: bool,
        single_instance: bool,
        initial_deep_link: Option<String>,
    ) -> Self {
        let force_quit = Arc::new(AtomicBool::new(false));
        let tray = TrayHandle::start(egui_ctx, main_hwnd, Arc::clone(&force_quit), single_instance);
        Self::new_inner(tray, force_quit, start_hidden, initial_deep_link)
    }

    fn new_inner(
        tray: TrayHandle,
        force_quit: Arc<AtomicBool>,
        start_hidden: bool,
        initial_deep_link: Option<String>,
    ) -> Self {
        let def = OsfConfig::default();
        let (tx, rx) = mpsc::channel();
        let identity = NodeIdentity::default_path()
            .and_then(|p| NodeIdentity::load_or_create(&p).ok())
            .unwrap_or_else(NodeIdentity::generate);
        let local_pubkey_hex = identity.public_key_hex();
        let local_fingerprint = identity.fingerprint();
        let default_guest_name = generate_guest_player_name(&local_pubkey_hex);

        let mut app = Self {
            tab: Tab::Room,
            config_subtab: ConfigSubTab::GeneralNetwork,
            games: Vec::new(),
            selected_game: None,
            selected_cloud_save_idx: 0,
            steam_api_only: true,
            game_search: String::new(),
            game_status_filter: GameStatusFilter::default(),
            game_source_filter: GameSourceFilter::default(),
            custom_game_dirs: Vec::new(),
            custom_folders_modal_open: false,
            revert_all_confirm_open: false,
            wrappers_ready_regular: any_wrapper_available_for(false),
            wrappers_ready_experimental: any_wrapper_available_for(true),
            room_code: String::new(),
            rooms: Vec::new(),
            active_room_id: String::new(),
            next_quick_seq: 1,
            next_transfer_seq: 1,
            saved_rooms: Vec::new(),
            firewall_profiles: Vec::new(),
            friends: Vec::new(),
            permanent_room_code_length: DEFAULT_PERMANENT_ROOM_CODE_LEN,
            join_code_input: String::new(),
            local_identity: identity,
            local_pubkey_hex,
            local_fingerprint,
            net_output: String::from("IDLE. SELECT AN ACTION ABOVE."),
            stun_server: "stun.l.google.com:19302".to_string(),
            last_nat_type: None,
            last_ipv6_available: None,
            last_bench_status: None,
            player_name: default_guest_name,
            mode_idx: 0,
            last_committed_signal_server: def.signaling_server.clone(),
            last_committed_relay_server: def.relay_server.clone(),
            signal_server: def.signaling_server,
            relay_server: def.relay_server,
            experimental: false,
            auto_accept_invites: def.auto_accept_invites,
            auto_send_invites: def.auto_send_invites,
            auto_invite_delay_ms: def.auto_invite_delay_ms,
            auto_invite_retry_cooldown_ms: def.auto_invite_retry_cooldown_ms,
            auto_invite_max_retries: def.auto_invite_max_retries,
            enable_ipv6: def.enable_ipv6,
            hide_gui_presence: false,
            compat_db_syncing: InFlightFlag::new(),
            wrapper_syncing: InFlightFlag::new(),
            scanning_libraries: InFlightFlag::new(),
            patching_game: InFlightFlag::new(),
            nat_diagnosing: InFlightFlag::new(),
            benchmark_running: InFlightFlag::new(),
            picking_send_file: InFlightFlag::new(),
            status_line: "READY".to_string(),
            status_toast: None,
            console_open: false,
            console_log: vec!["READY".to_string()],
            tx,
            rx,
            custom_patch_open: false,
            custom_patch_game_idx: None,
            custom_patch_player_name: String::new(),
            custom_patch_room_code: String::new(),
            custom_patch_mode_idx: 0,
            custom_patch_signal_server: String::new(),
            custom_patch_relay_server: String::new(),
            custom_patch_experimental: false,
            custom_patch_auto_accept_invites: true,
            custom_patch_auto_send_invites: true,
            custom_patch_auto_invite_delay_ms: 0,
            custom_patch_auto_invite_retry_cooldown_ms: 0,
            custom_patch_auto_invite_max_retries: 0,
            custom_patch_launch_exe: String::new(),
            launch_overrides: HashMap::new(),
            linux_launch_open: false,
            linux_launch_game_idx: None,
            linux_launch_tab: 0,
            vlan_required_open: false,
            vlan_required_game_idx: None,
            pending_prune_prompt: None,
            pending_ini_sync_confirm: None,
            available_update: None,
            update_banner_dismissed: false,
            update_checking: InFlightFlag::new(),
            update_applying: InFlightFlag::new(),
            update_status_msg: None,
            update_pending_relaunch: None,
            compat_db: CompatDb::embedded(),
            pending_patch_confirm: None,
            pending_deeplink: None,
            pending_deeplink_save_permanent: false,
            pending_deeplink_passphrase: String::new(),
            pending_deeplink_show_pass: false,
            pending_deeplink_error: None,
            pending_deeplink_focus_pass: false,
            pending_deeplink_opened_at: None,
            pending_deeplink_replaced: false,
            steam_mp_cache: HashMap::new(),
            inspector_cache: None,
            inspector_req_tx: None,
            inspector_gen: 0,
            inspector_in_flight_idx: None,
            perm_modal_open: false,
            perm_modal_edit_id: None,
            perm_modal_label: String::new(),
            perm_modal_code: String::new(),
            perm_modal_passphrase: String::new(),
            perm_modal_show_pass: false,
            perm_modal_allowlist: Vec::new(),
            perm_modal_new_key_label: String::new(),
            perm_modal_new_key_hex: String::new(),
            perm_modal_co_hosts: Vec::new(),
            perm_modal_new_co_host_label: String::new(),
            perm_modal_new_co_host_hex: String::new(),
            perm_modal_owner_pubkey: String::new(),
            perm_modal_manual_approval: false,
            perm_modal_preset_idx: 0,
            perm_modal_firewall: RoomFirewallSelection::GeneralLan,
            perm_modal_signal_server: String::new(),
            perm_modal_relay_server: String::new(),
            perm_modal_auto_connect: false,
            perm_modal_export_include_pass: false,
            perm_modal_error: None,
            pending_auto_vlan_room_ids: Vec::new(),
            initial_vlan_service_checked: false,
            firewall_modal: modals::firewall_rules::FirewallModalState::default(),
            lan_bridge_modal: modals::lan_bridge::LanBridgeModalState::default(),
            wrapper_dl_open: false,
            wrapper_dl_busy: InFlightFlag::new(),
            wrapper_dl_dest: default_wrapper_dest_dir().display().to_string(),
            wrapper_dl_repo: DEFAULT_WRAPPER_REPO.to_string(),
            wrapper_dl_tag: "latest".to_string(),
            wrapper_dl_selected: if cfg!(target_os = "windows") {
                [true, true, true, true, false]
            } else {
                [true, true, false, false, true]
            },
            wrapper_dl_reason: None,
            pending_patch_after_wrapper_dl: None,
            wrapper_dl_last_result: None,
            vlan_service_status: VlanServiceStatus::default(),
            vlan_service_busy: InFlightFlag::new(),
            vlan_service_refreshing: InFlightFlag::new(),
            vlan_status_req_tx: None,
            vlan_service_delayed_refresh_at: None,
            vlan_service_modal_open: false,
            vlan_service_reboot_modal_open: false,
            vlan_service_reboot_error: None,
            vlan_service_consent_checked: false,
            vlan_service_pending_room_id: None,
            vlan_service_last_error: None,
            friend_modal_open: false,
            friend_modal_pubkey_hex: String::new(),
            friend_modal_reported_name: String::new(),
            friend_modal_nickname: String::new(),
            friend_modal_trusted: false,
            friend_modal_error: None,
            new_friend_nickname: String::new(),
            new_friend_pubkey_hex: String::new(),
            friend_book_error: None,
            first_run_checklist_dismissed: false,
            uri_scheme_registered: deeplink::is_uri_scheme_registered(),
            auto_register_uri_scheme: true,
            profile_warning: None,
            desktop_notifications: true,
            notify_peer_approvals: true,
            notify_incoming_transfers: true,
            notify_room_chat: true,
            window_focused: !start_hidden,
            unread_alert_count: 0,
            last_chat_notify_at: None,
            close_to_tray: false,
            start_in_tray: false,
            launch_on_startup: autostart::is_autostart_enabled(),
            default_download_dir: String::new(),
            auto_accept_trusted_transfers: false,
            window_visible: !start_hidden,
            start_hidden_pending: if start_hidden { 2 } else { 0 },
            force_quit,
            tray,
            last_tray_status: (true, String::new(), false, 0),
            active_companion_groups: Vec::new(),
            last_published_vlan_state: None,
        };
        let _ = app.load_profile();
        app.queue_auto_connect_rooms_on_startup();
        if app.auto_register_uri_scheme && !deeplink::is_uri_scheme_registered() {
            if deeplink::set_uri_scheme_registered(true).is_ok() {
                app.uri_scheme_registered = true;
            }
        }
        if let Some(uri) = initial_deep_link {
            app.handle_deep_link(&uri);
        }
        if let Some(exe_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        {
            cleanup_old_update_files(&exe_dir);
        }
        app.refresh_vlan_service_status();
        app.trigger_scan_libraries();
        app.trigger_wrapper_sync();
        app.trigger_compat_db_sync();
        app.trigger_check_for_updates(false);
        app
    }

    pub fn is_any_task_busy(&self) -> bool {
        self.compat_db_syncing.is_busy()
            || self.wrapper_syncing.is_busy()
            || self.wrapper_dl_busy.is_busy()
            || self.update_checking.is_busy()
            || self.update_applying.is_busy()
            || self.vlan_service_busy.is_busy()
            || self.scanning_libraries.is_busy()
            || self.patching_game.is_busy()
            || self.nat_diagnosing.is_busy()
            || self.benchmark_running.is_busy()
            || self.inspector_in_flight_idx.is_some()
            || self.picking_send_file.is_busy()
            || self
                .rooms
                .iter()
                .any(|r| r.query_in_flight.is_busy() || r.chat_send_in_flight.is_busy())
    }

    pub fn trigger_compat_db_sync(&self) {
        let Some(guard) = self.compat_db_syncing.try_acquire() else {
            return;
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let db = fetch_compat_db(DEFAULT_WRAPPER_REPO);
            drop(guard);
            if let Ok(db) = db {
                let _ = tx.send(WorkerEvent::CompatDbLoaded(db));
            }
        });
    }

    pub fn report_selected(&mut self, idx: usize, ctx: &egui::Context) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        let mut flags = Vec::new();
        if let Some(cache) = &self.inspector_cache {
            if cache.idx == idx {
                for w in &cache.warnings {
                    flags.push(w.label.clone());
                }
            }
        }
        let os = std::env::consts::OS;
        let md = build_report_markdown(&game.name, game.appid, os, &flags);
        ctx.copy_text(md.clone());

        let title = url_encode_simple(&format!("[Compat] {} ({})", game.name, game.appid));
        let body = url_encode_simple(&md);
        let url = format!(
            "https://github.com/{DEFAULT_WRAPPER_REPO}/issues/new?labels=compat-report&title={title}&body={body}"
        );
        #[cfg(target_os = "windows")]
        unsafe {
            use windows_sys::Win32::UI::Shell::ShellExecuteW;
            use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
            let op: Vec<u16> = "open\0".encode_utf16().collect();
            let target: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
        #[cfg(target_os = "linux")]
        let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&url).spawn();

        self.set_status(format!("OPENED REPORT + COPIED MARKDOWN FOR {}", game.name));
    }

    pub fn trigger_wrapper_sync(&self) {
        let Some(guard) = self.wrapper_syncing.try_acquire() else {
            return;
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let dest = default_wrapper_dest_dir();
            let assets = wrapper_assets(&dest);
            let res = sync_wrappers(DEFAULT_WRAPPER_REPO, "latest", &dest, &assets, false);
            drop(guard);
            let _ = tx.send(WorkerEvent::WrappersSynced(res));
        });
    }

    pub fn wrapper_selection_for_asset(asset_name: &str) -> Option<[bool; 5]> {
        let idx = all_wrapper_assets(Path::new("."))
            .iter()
            .position(|a| a.asset_name == asset_name)?;
        if idx >= 5 {
            return None;
        }
        let mut sel = [false; 5];
        sel[idx] = true;
        Some(sel)
    }

    pub fn patch_unavailable_reason(
        game: &DiscoveredGame,
        has_local_handler: bool,
    ) -> Option<&'static str> {
        if game.has_steam_api || has_local_handler {
            None
        } else if game.has_eos_sdk {
            Some("EOSSDK-only game: requires a local handler (see HANDLER_HINT below)")
        } else {
            Some("Unsupported: no Steamworks library (steam_api) or local handler found")
        }
    }

    pub fn open_wrapper_download_modal(&mut self) {
        if self.wrapper_dl_dest.trim().is_empty() {
            self.wrapper_dl_dest = default_wrapper_dest_dir().display().to_string();
        }
        self.wrapper_dl_reason = None;
        self.pending_patch_after_wrapper_dl = None;
        self.wrapper_dl_open = true;
    }

    pub fn open_wrapper_download_modal_for(&mut self, pending: PendingWrapperPatch) {
        if self.wrapper_dl_dest.trim().is_empty() {
            self.wrapper_dl_dest = default_wrapper_dest_dir().display().to_string();
        }
        if let Some(sel) = Self::wrapper_selection_for_asset(pending.target_asset) {
            self.wrapper_dl_selected = sel;
        }
        self.wrapper_dl_last_result = None;
        self.wrapper_dl_reason = Some(format!(
            "Wrapper '{}' is required to patch '{}'. Click [DOWNLOAD & PATCH] below to download it and finish patching automatically.",
            pending.target_asset, pending.game_name
        ));
        self.set_status(format!(
            "WRAPPER MISSING ({}) — CLICK [DOWNLOAD & PATCH] FOR {}",
            pending.target_asset, pending.game_name
        ));
        self.pending_patch_after_wrapper_dl = Some(pending);
        self.wrapper_dl_open = true;
    }

    pub fn start_selected_wrapper_download(&mut self, ctx: &egui::Context) {
        let Some(guard) = self.wrapper_dl_busy.try_acquire() else {
            return;
        };
        let dest = PathBuf::from(self.wrapper_dl_dest.trim());
        let all = all_wrapper_assets(&dest);
        let selected: Vec<_> = all
            .into_iter()
            .enumerate()
            .filter_map(|(i, asset)| self.wrapper_dl_selected.get(i).copied().filter(|&b| b).map(|_| asset))
            .collect();
        if selected.is_empty() {
            self.wrapper_dl_last_result = Some("SELECT AT LEAST ONE WRAPPER.".to_string());
            return;
        }
        self.wrapper_dl_last_result = Some(format!(
            "DOWNLOADING {} WRAPPER(S) TO {}...",
            selected.len(),
            dest.display()
        ));
        self.set_status(format!("DOWNLOADING WRAPPERS -> {}", dest.display()));
        let tx = self.tx.clone();
        let repaint_ctx = ctx.clone();
        let repo = self.wrapper_dl_repo.trim().to_string();
        let tag = self.wrapper_dl_tag.trim().to_string();
        std::thread::spawn(move || {
            let repo = if repo.is_empty() { DEFAULT_WRAPPER_REPO } else { repo.as_str() };
            let tag = if tag.is_empty() { "latest" } else { tag.as_str() };
            let res = sync_wrappers(repo, tag, &dest, &selected, false);
            drop(guard);
            let _ = tx.send(WorkerEvent::WrapperDownloadDone { dest, result: res });
            repaint_ctx.request_repaint();
        });
    }

    pub fn clear_selected_wrappers(&mut self) {
        let dest = PathBuf::from(self.wrapper_dl_dest.trim());
        let all = all_wrapper_assets(&dest);
        let mut removed = Vec::new();
        let mut errors = Vec::new();
        for (i, asset) in all.into_iter().enumerate() {
            if self.wrapper_dl_selected.get(i).copied().unwrap_or(false) && asset.local_path.is_file()
            {
                match fs::remove_file(&asset.local_path) {
                    Ok(()) => removed.push(asset.asset_name.to_string()),
                    Err(e) => errors.push(format!("{}: {e}", asset.asset_name)),
                }
            }
        }
        if removed.is_empty() && errors.is_empty() {
            self.wrapper_dl_last_result = Some("NO SELECTED FILES FOUND TO CLEAR.".to_string());
        } else {
            let mut lines = Vec::new();
            if !removed.is_empty() {
                lines.push(format!("CLEARED: {}", removed.join(", ")));
            }
            if !errors.is_empty() {
                lines.push(format!("ERRORS: {}", errors.join("; ")));
            }
            self.wrapper_dl_last_result = Some(lines.join("\n"));
            self.refresh_wrapper_availability();
            self.set_status(format!("CLEARED {} WRAPPER FILE(S)", removed.len()));
        }
    }

    pub fn refresh_wrapper_availability(&mut self) {
        self.wrappers_ready_regular = any_wrapper_available_for(false);
        self.wrappers_ready_experimental = any_wrapper_available_for(true);
    }

    pub fn has_wrapper_for_active_mode(&self) -> bool {
        if self.experimental {
            self.wrappers_ready_experimental || self.wrappers_ready_regular
        } else {
            self.wrappers_ready_regular
        }
    }

    pub fn effective_player_name(&self) -> String {
        let trimmed = self.player_name.trim();
        if trimmed.is_empty() {
            generate_guest_player_name(&self.local_pubkey_hex)
        } else {
            trimmed.to_string()
        }
    }

    pub fn clear_pending_deeplink(&mut self) {
        self.pending_deeplink = None;
        self.pending_deeplink_save_permanent = false;
        self.pending_deeplink_passphrase.zeroize();
        self.pending_deeplink_passphrase.clear();
        self.pending_deeplink_show_pass = false;
        self.pending_deeplink_error = None;
        self.pending_deeplink_focus_pass = false;
        self.pending_deeplink_opened_at = None;
        self.pending_deeplink_replaced = false;
    }

    pub fn open_deeplink_confirm(&mut self, invite: deeplink::OsfInviteLink) {
        let replaced = self
            .pending_deeplink
            .as_ref()
            .is_some_and(|prev| prev != &invite);
        let code = invite.room_code.clone();
        self.clear_pending_deeplink();
        self.tab = Tab::Room;
        self.pending_deeplink_focus_pass = invite.requires_passphrase && !replaced;
        self.pending_deeplink_opened_at = Some(Instant::now());
        self.pending_deeplink_replaced = replaced;
        self.pending_deeplink = Some(invite);
        self.set_status(format!("CONFIRM INVITE LINK TO JOIN ROOM {code}"));
    }

    fn sanitize_invite_passphrase(passphrase: Option<String>) -> Result<Option<String>, String> {
        let Some(mut raw) = passphrase else {
            return Ok(None);
        };
        let trimmed = raw.trim();
        let res = if trimmed.is_empty() {
            Ok(None)
        } else if trimmed.len() > modals::invite_confirm::MAX_PASSPHRASE_BYTES {
            Err(format!(
                "PASSPHRASE MUST BE AT MOST {} BYTES",
                modals::invite_confirm::MAX_PASSPHRASE_BYTES
            ))
        } else {
            Ok(Some(trimmed.to_string()))
        };
        raw.zeroize();
        res
    }

    pub fn apply_passphrase_to_open_room(
        &mut self,
        room_id: &str,
        new_passphrase: Option<String>,
    ) {
        let changed = if let Some(room) = self.room_by_id_mut(room_id) {
            if room.passphrase != new_passphrase {
                if let Some(ref mut old_p) = room.passphrase {
                    old_p.zeroize();
                }
                room.passphrase = new_passphrase;
                room.stop_listener();
                room.members.clear();
                room.peer_last_seen.clear();
                if room.is_vlan_running() {
                    room.vlan_restart_pending = Some(room.is_userspace_only());
                    room.stop_vlan();
                }
                true
            } else {
                false
            }
        } else {
            false
        };
        if changed || self.room_by_id(room_id).is_some() {
            self.ensure_room_listener_for(room_id);
        }
    }

    pub fn handle_deep_link(&mut self, raw_uri: &str) {
        if let Some(invite) = deeplink::parse_osf_join_link(raw_uri) {
            self.open_deeplink_confirm(invite);
        } else {
            let redacted = deeplink::redact_uri_for_display(raw_uri);
            self.set_status(format!(
                "INVALID INVITE LINK: {}",
                sanitize_display_text(&redacted)
            ));
        }
    }

    pub fn paste_and_join_from_clipboard(&mut self) {
        let Some(text) = deeplink::read_clipboard_text() else {
            self.set_status("CLIPBOARD IS EMPTY OR UNAVAILABLE");
            return;
        };
        let Some(invite) = deeplink::extract_invite_from_text(&text) else {
            self.set_status("NO VALID ROOM CODE OR OSF:// LINK FOUND IN CLIPBOARD");
            return;
        };
        self.open_deeplink_confirm(invite);
    }

    pub fn format_owner_identity(&self, pubkey_hex: &str) -> String {
        let Ok(pk) = osf_vlan::parse_pubkey_hex(pubkey_hex) else {
            return "INVALID KEY".to_string();
        };
        let canonical = hex::encode(pk);
        let fp = osf_vlan::pubkey_fingerprint(&pk);
        if canonical.eq_ignore_ascii_case(&self.local_pubkey_hex) {
            format!("YOU [{fp}]")
        } else if let Some(friend) = self.friend_by_pubkey(&canonical) {
            format!("{} [{fp}]", sanitize_display_text(&friend.nickname))
        } else {
            format!("[{fp}] (not in Friends)")
        }
    }

    /// Returns the saved room if `invite` specifies an `owner_pubkey` that differs from
    /// the saved room's current `owner_pubkey` (including unbound -> bound transitions).
    pub fn find_saved_owner_conflict(
        &self,
        invite: &deeplink::OsfInviteLink,
    ) -> Option<&SavedRoomProfile> {
        let inv_owner = invite.owner_pubkey.as_deref()?;
        let saved = self
            .saved_rooms
            .iter()
            .find(|s| s.room_code.eq_ignore_ascii_case(&invite.room_code))?;
        match saved.owner_pubkey.as_deref() {
            Some(saved_owner) if saved_owner.eq_ignore_ascii_case(inv_owner) => None,
            _ => Some(saved),
        }
    }

    fn try_fill_missing_saved_passphrase(
        &mut self,
        saved_id: &str,
        invite_owner: Option<&str>,
        new_pass: Option<String>,
    ) {
        let Some(p) = new_pass else {
            return;
        };
        let Some(saved_idx) = self.saved_rooms.iter().position(|s| s.id == saved_id) else {
            return;
        };
        // SA-2: Never overwrite an existing saved passphrase from an invite link, and do not let
        // an unbound link mutate an owner-bound keyless saved room.
        if self.saved_rooms[saved_idx].has_passphrase() {
            return;
        }
        let owner_allows_fill = match self.saved_rooms[saved_idx].owner_pubkey.as_deref() {
            None => true,
            Some(so) => invite_owner.is_some_and(|io| so.eq_ignore_ascii_case(io)),
        };
        if !owner_allows_fill {
            return;
        }
        self.saved_rooms[saved_idx].passphrase = Some(p.clone());
        self.save_profile();
        if let Some(open_id) = self
            .rooms
            .iter()
            .find(|r| r.saved_room_id.as_deref() == Some(saved_id))
            .map(|r| r.id.clone())
        {
            self.apply_passphrase_to_open_room(&open_id, Some(p));
        }
    }

    pub fn join_room_from_invite(
        &mut self,
        invite: deeplink::OsfInviteLink,
        passphrase: Option<String>,
        require_confirm_if_risky: bool,
    ) {
        let code = match normalize_room_code(&invite.room_code) {
            Ok(c) => c,
            Err(err) => {
                self.set_status(format!("INVALID ROOM CODE: {err}"));
                return;
            }
        };
        let clean_pass = match Self::sanitize_invite_passphrase(passphrase) {
            Ok(p) => p,
            Err(err) => {
                self.set_status(err);
                return;
            }
        };
        let invite = deeplink::OsfInviteLink {
            room_code: code.clone(),
            ..invite
        };
        let matched_saved_id = self
            .saved_rooms
            .iter()
            .find(|s| s.room_code.eq_ignore_ascii_case(&code))
            .map(|s| s.id.clone());
        let matched_saved_has_pass = matched_saved_id.as_deref().is_some_and(|sid| {
            self.saved_rooms
                .iter()
                .find(|s| s.id == sid)
                .is_some_and(|s| s.has_passphrase())
        });
        if require_confirm_if_risky
            && (invite.has_custom_servers()
                || self.find_saved_owner_conflict(&invite).is_some()
                || (invite.requires_passphrase
                    && !matched_saved_has_pass
                    && clean_pass.is_none()))
        {
            self.open_deeplink_confirm(invite);
            return;
        }
        // Check saved rooms first so a saved room's passphrase/binding is always authoritative (SA-2).
        if let Some(saved_id) = matched_saved_id {
            self.try_fill_missing_saved_passphrase(
                &saved_id,
                invite.owner_pubkey.as_deref(),
                clean_pass,
            );
            self.open_saved_room(&saved_id);
            return;
        }
        if let Some(existing_id) = self
            .rooms
            .iter()
            .find(|r| r.room_code.eq_ignore_ascii_case(&code))
            .map(|r| r.id.clone())
        {
            if let Some(ref inv_owner) = invite.owner_pubkey {
                if let Some(r) = self.room_by_id_mut(&existing_id) {
                    if r.is_ephemeral && r.owner_pubkey.is_none() {
                        r.owner_pubkey = Some(inv_owner.clone());
                    }
                }
            }
            if clean_pass.is_some() {
                self.apply_passphrase_to_open_room(&existing_id, clean_pass);
            }
            self.switch_active_room(&existing_id);
            self.ensure_room_listener_for(&existing_id);
            self.set_status(format!("SWITCHED TO OPEN ROOM {code}"));
            return;
        }
        if self.rooms.len() >= MAX_OPEN_ROOMS {
            self.set_status(format!(
                "MAX OPEN ROOMS REACHED ({MAX_OPEN_ROOMS}) — CLOSE A ROOM FIRST"
            ));
            return;
        }
        let seq = self.next_quick_seq;
        self.next_quick_seq += 1;
        let mut session = RoomSession::new_quick(seq, code.clone());
        session.label = invite
            .name
            .unwrap_or_else(|| format!("Room {}", &code[..code.len().min(6)]));
        session.owner_pubkey = invite.owner_pubkey;
        session.signal_server_override = invite.signal_server;
        session.relay_server_override = invite.relay_server;
        session.passphrase = clean_pass;
        // SA-1: Keep require_manual_approval=true on all invite joins (owner-bound rooms still
        // auto-handshake with Host + vouchered peers via signed VlanRoster).
        session.require_manual_approval = true;
        let id = session.id.clone();
        self.active_room_id = id.clone();
        self.room_code = session.room_code.clone();
        self.rooms.push(session);
        self.ensure_room_listener_for(&id);
        self.set_status(format!("JOINED ROOM {code} (EPHEMERAL)"));
    }

    pub fn join_and_save_permanent_from_invite(
        &mut self,
        invite: deeplink::OsfInviteLink,
        passphrase: Option<String>,
    ) {
        let code = match normalize_room_code(&invite.room_code) {
            Ok(c) => c,
            Err(err) => {
                self.set_status(format!("INVALID ROOM CODE: {err}"));
                return;
            }
        };
        let clean_pass = match Self::sanitize_invite_passphrase(passphrase) {
            Ok(p) => p,
            Err(err) => {
                self.set_status(err);
                return;
            }
        };
        if let Some(saved_id) = self
            .saved_rooms
            .iter()
            .find(|s| s.room_code.eq_ignore_ascii_case(&code))
            .map(|s| s.id.clone())
        {
            self.try_fill_missing_saved_passphrase(
                &saved_id,
                invite.owner_pubkey.as_deref(),
                clean_pass,
            );
            self.open_saved_room(&saved_id);
            return;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let id = format!("room-{nanos:x}");
        let label = invite
            .name
            .unwrap_or_else(|| format!("Room {}", &code[..code.len().min(8)]));
        let saved = SavedRoomProfile {
            id: id.clone(),
            label: label.clone(),
            room_code: code.clone(),
            passphrase: clean_pass,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: invite.owner_pubkey,
            // SA-1: Keep manual approval enabled by default on invite joins.
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: invite.signal_server,
            relay_server: invite.relay_server,
            auto_connect_on_startup: false,
        };
        self.saved_rooms.push(saved);
        self.save_profile();
        self.open_saved_room(&id);
        self.set_status(format!("SAVED & JOINED PERMANENT ROOM {label} ({code})"));
    }

    pub fn apply_deeplink_update_saved_owner(
        &mut self,
        invite: deeplink::OsfInviteLink,
        passphrase: Option<String>,
    ) {
        let Some(new_owner) = invite.owner_pubkey.clone() else {
            return;
        };
        let clean_pass = match Self::sanitize_invite_passphrase(passphrase) {
            Ok(p) => p,
            Err(err) => {
                self.set_status(err);
                return;
            }
        };
        let Some(saved_idx) = self
            .saved_rooms
            .iter()
            .position(|s| s.room_code.eq_ignore_ascii_case(&invite.room_code))
        else {
            self.join_room_from_invite(invite, clean_pass, false);
            return;
        };
        let saved_id = self.saved_rooms[saved_idx].id.clone();
        let code = self.saved_rooms[saved_idx].room_code.clone();
        self.saved_rooms[saved_idx].owner_pubkey = Some(new_owner.clone());
        let newly_set_pass = if !self.saved_rooms[saved_idx].has_passphrase() {
            if let Some(p) = clean_pass {
                self.saved_rooms[saved_idx].passphrase = Some(p.clone());
                Some(p)
            } else {
                None
            }
        } else {
            None
        };
        let open_id = self
            .rooms
            .iter()
            .find(|r| r.saved_room_id.as_deref() == Some(saved_id.as_str()))
            .map(|r| r.id.clone());
        if let Some(ref oid) = open_id {
            if let Some(open_room) = self.room_by_id_mut(oid) {
                open_room.owner_pubkey = Some(new_owner);
            }
            if let Some(p) = newly_set_pass {
                self.apply_passphrase_to_open_room(oid, Some(p));
            }
        }
        self.save_profile();
        self.open_saved_room(&saved_id);
        self.set_status(format!("UPDATED OWNER KEY FOR SAVED ROOM {code}"));
    }

    pub fn friend_by_pubkey(&self, pubkey_hex: &str) -> Option<&FriendEntry> {
        let trimmed = pubkey_hex.trim();
        if trimmed.is_empty() {
            return None;
        }
        self.friends
            .iter()
            .find(|f| f.pubkey_hex.eq_ignore_ascii_case(trimmed))
    }

    pub fn is_trusted_friend(&self, pubkey_hex: &str) -> bool {
        self.friend_by_pubkey(pubkey_hex)
            .is_some_and(|f| f.trusted)
    }

    pub fn resolve_peer_display_name(&self, pubkey_hex: &str, reported_name: &str) -> String {
        if let Some(f) = self.friend_by_pubkey(pubkey_hex) {
            let nick = f.nickname.trim();
            if !nick.is_empty() {
                return nick.to_string();
            }
        }
        reported_name.to_string()
    }

    pub fn upsert_friend(
        &mut self,
        pubkey_hex: &str,
        nickname: &str,
        trusted: bool,
    ) -> Result<String, String> {
        self.upsert_friend_inner(pubkey_hex, nickname, trusted, true)
    }

    fn upsert_friend_inner(
        &mut self,
        pubkey_hex: &str,
        nickname: &str,
        trusted: bool,
        sync_configs: bool,
    ) -> Result<String, String> {
        let pk = osf_vlan::parse_pubkey_hex(pubkey_hex).map_err(|e| e.to_string())?;
        let canonical = hex::encode(pk);
        let fp = osf_vlan::pubkey_fingerprint(&pk);
        let clean_nick = nickname.trim();
        let effective_nick = if clean_nick.is_empty() {
            fp
        } else {
            clean_nick.to_string()
        };
        let trust_changed = if let Some(existing) = self
            .friends
            .iter_mut()
            .find(|f| f.pubkey_hex.eq_ignore_ascii_case(&canonical))
        {
            let changed = existing.trusted != trusted;
            existing.pubkey_hex = canonical;
            existing.nickname = effective_nick.clone();
            existing.trusted = trusted;
            changed
        } else {
            self.friends.push(FriendEntry {
                pubkey_hex: canonical,
                nickname: effective_nick.clone(),
                trusted,
            });
            trusted
        };
        self.save_profile();
        if sync_configs && trust_changed {
            let res = self.sync_all_patched_game_room_keys();
            self.report_ini_sync_result("FRIEND TRUST UPDATED", &res);
        }
        Ok(effective_nick)
    }

    pub fn remove_friend(&mut self, pubkey_hex: &str) {
        let before = self.friends.len();
        let trimmed = pubkey_hex.trim();
        let was_trusted = self
            .friends
            .iter()
            .any(|f| f.pubkey_hex.eq_ignore_ascii_case(trimmed) && f.trusted);
        self.friends
            .retain(|f| !f.pubkey_hex.eq_ignore_ascii_case(trimmed));
        if self.friends.len() != before {
            self.save_profile();
            self.set_status("REMOVED FRIEND FROM ADDRESS BOOK");
            if was_trusted {
                let res = self.sync_all_patched_game_room_keys();
                self.report_ini_sync_result("FRIEND REMOVED", &res);
            }
        }
    }

    pub fn open_friend_edit_modal(&mut self, pubkey_hex: &str, reported_name: &str) {
        let canonical = osf_vlan::parse_pubkey_hex(pubkey_hex)
            .map(|pk| hex::encode(pk))
            .unwrap_or_else(|_| pubkey_hex.trim().to_string());
        let existing = self.friend_by_pubkey(&canonical).cloned();
        self.friend_modal_pubkey_hex = canonical;
        self.friend_modal_reported_name = reported_name.trim().to_string();
        self.friend_modal_nickname = existing
            .as_ref()
            .map(|f| f.nickname.clone())
            .unwrap_or_else(|| reported_name.trim().to_string());
        self.friend_modal_trusted = existing.as_ref().is_some_and(|f| f.trusted);
        self.friend_modal_error = None;
        self.friend_modal_open = true;
    }

    pub fn trust_and_allowlist_peer(
        &mut self,
        room_id: &str,
        peer_id: &str,
        reported_name: &str,
        pubkey_hex: &str,
    ) {
        let Ok(pubkey) = osf_vlan::parse_pubkey_hex(pubkey_hex) else {
            self.set_status(format!("INVALID PEER PUBLIC KEY ({peer_id})"));
            return;
        };
        let canonical = hex::encode(pubkey);
        let fp = osf_vlan::pubkey_fingerprint(&pubkey);
        let preserved_nick = self
            .friend_by_pubkey(&canonical)
            .map(|f| f.nickname.trim().to_string())
            .filter(|n| !n.is_empty());
        let label = preserved_nick.unwrap_or_else(|| {
            if reported_name.trim().is_empty() {
                if peer_id.trim().is_empty() {
                    fp.clone()
                } else {
                    peer_id.to_string()
                }
            } else {
                reported_name.trim().to_string()
            }
        });
        let _ = self.upsert_friend_inner(&canonical, &label, true, false);

        let entry = AllowedPeerEntry {
            label: label.clone(),
            pubkey_hex: canonical.clone(),
        };
        let mut saved_id_to_update = None;
        let mut room_code_to_sync = String::new();
        let mut send_ctrl = false;
        if let Some(room) = self.room_by_id_mut(room_id) {
            if !room
                .allowed_pubkeys
                .iter()
                .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
            {
                room.allowed_pubkeys.push(entry.clone());
            }
            if !room
                .approved_pubkeys
                .iter()
                .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
            {
                room.approved_pubkeys.push(entry.clone());
            }
            if let Some(ref ctrl) = room.vlan_ctrl_tx {
                if room.vlan_stats.can_approve.load(Ordering::Relaxed) {
                    let _ = ctrl.send(VlanControlCommand::ApprovePeer {
                        pubkey,
                        add_to_allowlist: true,
                    });
                    send_ctrl = true;
                }
            }
            room_code_to_sync = room.room_code.clone();
            saved_id_to_update = room.saved_room_id.clone();
        }
        if let Some(sid) = saved_id_to_update {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                if !saved
                    .allowed_pubkeys
                    .iter()
                    .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
                {
                    saved.allowed_pubkeys.push(entry.clone());
                }
                if !saved
                    .approved_pubkeys
                    .iter()
                    .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
                {
                    saved.approved_pubkeys.push(entry);
                }
            }
        }
        self.save_profile();
        let res = self.sync_patched_game_room_keys(&room_code_to_sync);
        let _ = send_ctrl;
        self.set_status(format!("TRUSTED & ALLOWLISTED {label} [{fp}]"));
        self.report_ini_sync_result(&format!("TRUSTED & ALLOWLISTED {label}"), &res);
    }

    fn maybe_notify_background_event(
        &mut self,
        category_enabled: bool,
        is_chat: bool,
        title: &str,
        body: &str,
    ) {
        if self.window_visible && self.window_focused {
            return;
        }
        self.unread_alert_count = self.unread_alert_count.saturating_add(1);
        if !self.desktop_notifications || !category_enabled {
            return;
        }
        if is_chat {
            let now = Instant::now();
            if let Some(prev) = self.last_chat_notify_at {
                if now.duration_since(prev) < Duration::from_secs(3) {
                    return;
                }
            }
            self.last_chat_notify_at = Some(now);
        }
        self.tray.show_notification(title, body);
    }

    pub fn set_status(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        self.status_line = msg.clone();
        self.console_log.push(msg);
        if self.console_log.len() > 500 {
            let drain = self.console_log.len() - 500;
            self.console_log.drain(..drain);
        }
    }

    pub fn show_toast(&mut self, msg: impl Into<String>, is_error: bool) {
        let msg = msg.into();
        self.status_toast = Some(StatusToast {
            message: msg.clone(),
            is_error,
            created_at: Instant::now(),
            duration: Duration::from_millis(4500),
        });
        self.set_status(msg);
    }

    pub fn report_ini_sync_result(
        &mut self,
        context: &str,
        result: &modals::ini_sync_confirm::IniSyncResult,
    ) {
        if result.updated_files == 0 && result.failed_files == 0 {
            return;
        }
        let cfg_word = if result.updated_files == 1 {
            "GAME CONFIG"
        } else {
            "GAME CONFIGS"
        };
        let msg = if result.failed_files > 0 {
            format!(
                "{context}: UPDATED {} {cfg_word} ({} FAILED)",
                result.updated_files, result.failed_files
            )
        } else {
            format!("{context}: UPDATED {} {cfg_word}", result.updated_files)
        };
        self.show_toast(msg, result.failed_files > 0);
    }

    fn render_status_toast(&mut self, ctx: &egui::Context) {
        let Some(toast) = self.status_toast.clone() else {
            return;
        };
        let elapsed = toast.created_at.elapsed();
        if elapsed >= toast.duration {
            self.status_toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(200));
        let mut dismissed = false;
        let (border, pill_bg, pill_fg) = if toast.is_error {
            (
                theme::STATUS_RED,
                Color32::from_rgb(48, 16, 16),
                theme::STATUS_RED,
            )
        } else {
            (
                theme::STATUS_GREEN,
                Color32::from_rgb(16, 36, 22),
                theme::STATUS_GREEN,
            )
        };
        egui::Area::new(egui::Id::new("osf_status_toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-14.0, -44.0))
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(Color32::from_rgb(18, 22, 26))
                    .stroke(egui::Stroke::new(1.0_f32, border))
                    .rounding(egui::Rounding::same(4.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                    .show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.horizontal(|ui| {
                            theme::status_pill(ui, "INI SYNC", pill_fg, pill_bg);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&toast.message)
                                        .color(Color32::WHITE)
                                        .small(),
                                )
                                .wrap(),
                            );
                            if ui
                                .small_button("×")
                                .on_hover_text("Dismiss notification")
                                .clicked()
                            {
                                dismissed = true;
                            }
                        });
                    });
            });
        if dismissed {
            self.status_toast = None;
        }
    }

    pub fn active_room(&self) -> Option<&RoomSession> {
        self.rooms
            .iter()
            .find(|r| r.id == self.active_room_id)
            .or_else(|| self.rooms.first())
    }

    pub fn room_by_id(&self, room_id: &str) -> Option<&RoomSession> {
        self.rooms.iter().find(|r| r.id == room_id)
    }

    pub fn room_by_id_mut(&mut self, room_id: &str) -> Option<&mut RoomSession> {
        self.rooms.iter_mut().find(|r| r.id == room_id)
    }

    pub fn sync_active_room_code(&mut self) {
        if let Some(code) = self.active_room().map(|r| r.room_code.clone()) {
            self.room_code = code;
        }
    }

    fn create_quick_room_silent(&mut self) -> String {
        let seq = self.next_quick_seq;
        self.next_quick_seq += 1;
        let code = generate_room_code();
        let mut session = RoomSession::new_quick(seq, code);
        if !self.local_pubkey_hex.is_empty() {
            session.owner_pubkey = Some(self.local_pubkey_hex.clone());
        }
        let id = session.id.clone();
        self.active_room_id = id.clone();
        self.room_code = session.room_code.clone();
        self.rooms.push(session);
        id
    }

    /// 1-click ephemeral 6-char Quick Room (never saved on restart), keeping existing rooms open.
    pub fn create_quick_room(&mut self) {
        if self.rooms.len() >= MAX_OPEN_ROOMS {
            self.set_status(format!(
                "MAX OPEN ROOMS REACHED ({MAX_OPEN_ROOMS}) — CLOSE A ROOM FIRST"
            ));
            return;
        }
        let id = self.create_quick_room_silent();
        let code = self
            .room_by_id(&id)
            .map(|r| r.room_code.clone())
            .unwrap_or_default();
        self.ensure_room_listener_for(&id);
        self.set_status(format!("QUICK ROOM {code} CREATED (EPHEMERAL, MANUAL APPROVAL)"));
    }

    pub fn switch_active_room(&mut self, room_id: &str) {
        if let Some(room) = self.room_by_id_mut(room_id) {
            room.unread_chat = 0;
            let code = room.room_code.clone();
            self.active_room_id = room_id.to_string();
            self.room_code = code;
        }
        self.sync_active_vlan_state();
    }

    pub fn open_saved_room(&mut self, saved_id: &str) {
        if let Some(existing_id) = self
            .rooms
            .iter()
            .find(|r| r.saved_room_id.as_deref() == Some(saved_id))
            .map(|r| r.id.clone())
        {
            self.switch_active_room(&existing_id);
            self.ensure_room_listener_for(&existing_id);
            self.save_profile();
            return;
        }
        let Some(saved) = self
            .saved_rooms
            .iter()
            .find(|s| s.id == saved_id)
            .cloned()
        else {
            return;
        };
        if self.rooms.len() >= MAX_OPEN_ROOMS {
            self.set_status(format!(
                "MAX OPEN ROOMS REACHED ({MAX_OPEN_ROOMS}) — CLOSE A ROOM FIRST"
            ));
            return;
        }
        let session = RoomSession::from_saved(&saved, &self.firewall_profiles);
        let id = session.id.clone();
        let label = session.label.clone();
        let code = session.room_code.clone();
        self.active_room_id = id.clone();
        self.room_code = code.clone();
        self.rooms.push(session);
        self.ensure_room_listener_for(&id);
        self.save_profile();
        self.set_status(format!("CONNECTED PERMANENT ROOM {label} ({code})"));
    }

    pub fn close_room(&mut self, room_id: &str) {
        let Some(pos) = self.rooms.iter().position(|r| r.id == room_id) else {
            return;
        };
        let mut removed = self.rooms.remove(pos);
        removed.stop_all();
        if self.rooms.is_empty() {
            self.active_room_id.clear();
            self.room_code.clear();
        } else if self.active_room_id == room_id {
            let next_idx = pos.min(self.rooms.len() - 1);
            self.active_room_id = self.rooms[next_idx].id.clone();
            self.rooms[next_idx].unread_chat = 0;
            self.sync_active_room_code();
        }
        self.save_profile();
        self.sync_active_vlan_state();
        self.set_status(format!("LEFT ROOM {}", removed.label));
    }

    pub fn ensure_all_room_listeners(&mut self) {
        let ids: Vec<String> = self.rooms.iter().map(|r| r.id.clone()).collect();
        for id in ids {
            self.ensure_room_listener_for(&id);
        }
    }

    pub fn restart_all_room_listeners(&mut self) {
        for r in &mut self.rooms {
            r.chat_room.clear();
        }
        self.ensure_all_room_listeners();
    }

    pub fn ensure_room_listener_for(&mut self, room_id: &str) {
        let global_sig = self.signal_server.clone();
        let hide_presence = self.hide_gui_presence;
        let player_name = self.player_name.trim().to_string();

        let Some(room) = self.room_by_id_mut(room_id) else {
            return;
        };
        let code = room.room_code.trim().to_ascii_uppercase();
        if !is_valid_room_code(&code) {
            room.stop_listener();
            return;
        }
        let sig = room.effective_signal(&global_sig).to_string();
        if !is_mqtt_signaling(&sig) {
            room.stop_listener();
            room.conn = ConnStatus::Degraded;
            return;
        }
        if room.chat_room == code && room.chat_stop.is_some() {
            return;
        }
        if let Some(old) = room.chat_stop.take() {
            old.store(true, Ordering::Relaxed);
        }
        if room.chat_room != code {
            room.members.clear();
            room.peer_last_seen.clear();
        }
        room.listener_gen = room.listener_gen.wrapping_add(1);
        let listener_gen = room.listener_gen;
        room.conn = ConnStatus::Degraded;
        let stop = Arc::new(AtomicBool::new(false));
        room.chat_stop = Some(stop.clone());
        room.chat_room = code.clone();

        let gui_presence = if hide_presence {
            None
        } else {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write(self.local_pubkey_hex.as_bytes());
            let pid = format!("gui{:05x}", h.finish() & 0xFFFFF);
            let name = if player_name.is_empty() {
                generate_guest_player_name(&self.local_pubkey_hex)
            } else {
                player_name
            };
            Some((pid, name))
        };
        let rid = room_id.to_string();
        let tx = self.tx.clone();
        let room_passphrase = self
            .room_by_id(room_id)
            .and_then(|r| r.passphrase.clone());
        let identity_seed = self.local_identity.secret_seed_bytes();
        std::thread::spawn(move || {
            let room_key = crate::rooms::derive_room_key_opt(&code, room_passphrase.as_deref());
            if let Err(err) = listen_mqtt_room_with_identity(
                &sig,
                &code,
                room_key.as_ref(),
                gui_presence,
                Some(identity_seed),
                false,
                stop,
                |ev| match ev {
                RoomEvent::Connected => {
                    let _ = tx.send(WorkerEvent::RoomConnChanged {
                        room_id: rid.clone(),
                        listener_gen,
                        connected: true,
                    });
                }
                RoomEvent::Disconnected => {
                    let _ = tx.send(WorkerEvent::RoomConnChanged {
                        room_id: rid.clone(),
                        listener_gen,
                        connected: false,
                    });
                }
                RoomEvent::Chat {
                    from,
                    text,
                    verified_pubkey_hex,
                } => {
                    let _ = tx.send(WorkerEvent::ChatReceived {
                        room_id: rid.clone(),
                        listener_gen,
                        line: format!("[{from}] {text}"),
                        verified_pubkey_hex,
                        sender_name: Some(from),
                        body: Some(text),
                    });
                }
                RoomEvent::Peer(member) => {
                    let _ = tx.send(WorkerEvent::PeerSeen {
                        room_id: rid.clone(),
                        listener_gen,
                        member,
                    });
                }
                RoomEvent::Bye(peer_id) => {
                    let _ = tx.send(WorkerEvent::PeerLeft {
                        room_id: rid.clone(),
                        listener_gen,
                        peer_id,
                    });
                }
            },
            ) {
                let _ = tx.send(WorkerEvent::RoomConnChanged {
                    room_id: rid.clone(),
                    listener_gen,
                    connected: false,
                });
                let _ = tx.send(WorkerEvent::ChatReceived {
                    room_id: rid.clone(),
                    listener_gen,
                    line: format!("[SYSTEM] MQTT listener stopped: {err}"),
                    verified_pubkey_hex: None,
                    sender_name: None,
                    body: None,
                });
            }
        });
    }

    pub fn load_profile(&mut self) -> Option<String> {
        let path = profile_path()?;
        let p = match load_profile_from_path(&path) {
            ProfileLoadResult::Loaded(p) => p,
            ProfileLoadResult::Missing => return None,
            ProfileLoadResult::CorruptBackedUp { backup_path, error } => {
                let msg = format!(
                    "profile.json failed to parse ({error}) — backed up intact to {}",
                    backup_path.display()
                );
                self.profile_warning = Some(msg.clone());
                self.set_status(format!("PROFILE PARSE ERROR — BACKED UP TO {}", backup_path.display()));
                return None;
            }
            ProfileLoadResult::IoError(err) => {
                self.profile_warning = Some(format!("Failed to read profile.json: {err}"));
                return None;
            }
        };
        let saved_name = p.player_name.trim();
        if !saved_name.is_empty() && !saved_name.eq_ignore_ascii_case("Player") {
            self.player_name = saved_name.to_string();
        }
        self.mode_idx = p.mode_idx.min(MODES.len().saturating_sub(1));
        if !p.signal_server.is_empty() {
            self.signal_server = if p.signal_server.trim().eq_ignore_ascii_case("mqtt://broker.emqx.io:1883") {
                "mqtts://broker.emqx.io:8883".to_string()
            } else {
                p.signal_server
            };
        }
        if !p.relay_server.is_empty() {
            self.relay_server = p.relay_server;
        }
        self.last_committed_signal_server = self.signal_server.clone();
        self.last_committed_relay_server = self.relay_server.clone();
        self.experimental = p.experimental;
        self.auto_accept_invites = p.auto_accept_invites;
        self.auto_send_invites = p.auto_send_invites;
        self.auto_invite_delay_ms = p
            .auto_invite_delay_ms
            .min(osf_core::config::MAX_AUTO_INVITE_DELAY_MS);
        self.auto_invite_retry_cooldown_ms = p
            .auto_invite_retry_cooldown_ms
            .min(osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
        self.auto_invite_max_retries = p
            .auto_invite_max_retries
            .min(osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES);
        self.enable_ipv6 = p.enable_ipv6;
        self.hide_gui_presence = p.hide_gui_presence;
        self.steam_api_only = p.steam_api_only;
        self.game_search = p.game_search;
        self.game_status_filter = p.game_status_filter;
        self.game_source_filter = p.game_source_filter;
        self.custom_game_dirs = p.custom_game_dirs;
        self.launch_overrides = p.launch_overrides;
        self.permanent_room_code_length = p
            .permanent_room_code_length
            .clamp(MIN_ROOM_CODE_LEN, MAX_ROOM_CODE_LEN);
        self.saved_rooms = p
            .saved_rooms
            .into_iter()
            .map(|mut s| {
                s.vlan_preset_idx = s.vlan_preset_idx.min(VLAN_PRESETS.len().saturating_sub(1));
                s
            })
            .collect();
        self.firewall_profiles = p.firewall_profiles;
        self.friends = p.friends;
        self.close_to_tray = p.close_to_tray;
        self.start_in_tray = p.start_in_tray;
        self.launch_on_startup = autostart::is_autostart_enabled();
        self.default_download_dir = p.default_download_dir;
        self.auto_accept_trusted_transfers = p.auto_accept_trusted_transfers;
        self.first_run_checklist_dismissed = p.first_run_checklist_dismissed;
        self.desktop_notifications = p.desktop_notifications;
        self.notify_peer_approvals = p.notify_peer_approvals;
        self.notify_incoming_transfers = p.notify_incoming_transfers;
        self.notify_room_chat = p.notify_room_chat;
        self.auto_register_uri_scheme = p.auto_register_uri_scheme;
        p.last_permanent_room_id
    }

    pub fn save_profile(&self) {
        let Some(path) = profile_path() else { return };
        let p = OsfGuiProfile::from_app(self);
        if let Err(err) = save_profile_to_path(&path, &p) {
            eprintln!("failed to save profile: {err}");
        }
    }

    pub fn apply_autostart_setting(&mut self) {
        match autostart::set_autostart(self.launch_on_startup, self.start_in_tray) {
            Ok(()) => {
                self.save_profile();
                self.set_status(if self.launch_on_startup {
                    if self.start_in_tray {
                        "STARTUP ENTRY ENABLED (START IN TRAY)"
                    } else {
                        "STARTUP ENTRY ENABLED"
                    }
                } else {
                    "STARTUP ENTRY REMOVED"
                });
            }
            Err(e) => {
                self.launch_on_startup = autostart::is_autostart_enabled();
                self.set_status(format!("STARTUP ERR: {e}"));
            }
        }
    }

    pub fn hide_to_tray(&mut self, ctx: &egui::Context) {
        self.window_visible = false;
        self.tray.hide_main_window();
        #[cfg(not(target_os = "windows"))]
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        self.set_status("MINIMIZED TO SYSTEM TRAY");
    }

    pub fn show_from_tray(&mut self, ctx: &egui::Context) {
        self.window_visible = true;
        self.tray.show_main_window();
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    pub fn quit_application(&mut self, ctx: &egui::Context) {
        self.force_quit.store(true, Ordering::Release);
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    pub fn trigger_check_for_updates(&mut self, manual: bool) {
        if self.update_applying.is_busy() {
            return;
        }
        let Some(guard) = self.update_checking.try_acquire() else {
            return;
        };
        if manual {
            self.update_status_msg = Some("Checking for updates...".to_string());
        }
        let tx = self.tx.clone();
        let ver = current_version();
        std::thread::spawn(move || {
            let result = check_for_update(DEFAULT_WRAPPER_REPO, ver);
            drop(guard);
            let _ = tx.send(WorkerEvent::UpdateCheckDone { manual, result });
        });
    }

    pub fn trigger_apply_update(&mut self) {
        let Some(guard) = self.update_applying.try_acquire() else {
            return;
        };
        let Some(release) = self.available_update.clone() else {
            return;
        };
        let Some(install_dir) = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
        else {
            self.set_status("UPDATE ERR: could not locate executable directory");
            return;
        };
        self.update_status_msg = Some(format!("Downloading & verifying v{}...", release.version));
        self.set_status(format!("UPDATING TO v{}...", release.version));
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let result = download_and_apply_update(DEFAULT_WRAPPER_REPO, &release, &install_dir);
            drop(guard);
            let _ = tx.send(WorkerEvent::UpdateApplyDone(result));
        });
    }

    pub fn refresh_vlan_service_status(&mut self) {
        let Some(guard) = self.vlan_service_refreshing.try_acquire() else {
            return;
        };
        if self.vlan_status_req_tx.is_none() {
            let (req_tx, req_rx) = mpsc::channel::<InFlightGuard>();
            let tx = self.tx.clone();
            let _ = std::thread::Builder::new()
                .name("osf-vlan-status".to_string())
                .spawn(move || {
                    while let Ok(guard) = req_rx.recv() {
                        let status = detect_service_status();
                        drop(guard);
                        if tx.send(WorkerEvent::VlanServiceStatusUpdated(status)).is_err() {
                            break;
                        }
                    }
                });
            self.vlan_status_req_tx = Some(req_tx);
        }
        if let Some(ref req_tx) = self.vlan_status_req_tx {
            let _ = req_tx.send(guard);
        }
    }

    pub fn open_vlan_service_modal(&mut self, pending_room_id: Option<String>) {
        self.vlan_service_pending_room_id = pending_room_id;
        self.vlan_service_consent_checked = false;
        self.vlan_service_last_error = None;
        self.vlan_service_modal_open = true;
        self.refresh_vlan_service_status();
    }

    pub fn trigger_install_vlan_service(&mut self) {
        let Some(guard) = self.vlan_service_busy.try_acquire() else {
            return;
        };
        self.vlan_service_last_error = None;
        let auto_start_room_id = self.vlan_service_pending_room_id.take();
        let tx = self.tx.clone();
        self.set_status("INSTALLING OPT-IN VIRTUAL LAN SERVICE...");
        std::thread::spawn(move || {
            let result = install_service_interactive(true).map_err(|e| format!("{e:#}"));
            let new_status = detect_service_status();
            drop(guard);
            let _ = tx.send(WorkerEvent::VlanServiceActionDone {
                action: "INSTALL".to_string(),
                result,
                new_status,
                auto_start_room_id,
            });
        });
    }

    pub fn trigger_linux_system_reboot(&mut self) {
        self.vlan_service_reboot_error = None;
        #[cfg(target_os = "linux")]
        {
            let tx = self.tx.clone();
            self.set_status("REQUESTING SYSTEM REBOOT...");
            std::thread::spawn(move || {
                let systemctl = if Path::new("/usr/bin/systemctl").is_file() {
                    "/usr/bin/systemctl"
                } else if Path::new("/bin/systemctl").is_file() {
                    "/bin/systemctl"
                } else {
                    "systemctl"
                };
                match std::process::Command::new(systemctl).arg("reboot").output() {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        let msg = if stderr.is_empty() {
                            format!("systemctl reboot exited with {}", out.status)
                        } else {
                            stderr
                        };
                        let _ = tx.send(WorkerEvent::LinuxRebootFailed(msg));
                    }
                    Err(err) => {
                        let _ = tx.send(WorkerEvent::LinuxRebootFailed(format!(
                            "failed to run systemctl reboot: {err}"
                        )));
                    }
                }
            });
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.vlan_service_reboot_error =
                Some("System reboot is only supported on Linux.".to_string());
            self.set_status("SYSTEM REBOOT IS ONLY SUPPORTED ON LINUX");
        }
    }

    pub fn trigger_download_wintun(&mut self) {
        let Some(guard) = self.vlan_service_busy.try_acquire() else {
            return;
        };
        self.vlan_service_last_error = None;
        let tx = self.tx.clone();
        self.set_status("DOWNLOADING WINTUN.DLL (SHA-256 VERIFIED)...");
        std::thread::spawn(move || {
            let result = download_wintun_dll().map_err(|e| format!("{e:#}"));
            let new_status = detect_service_status();
            drop(guard);
            let _ = tx.send(WorkerEvent::WintunDownloadDone { result, new_status });
        });
    }

    pub fn trigger_start_vlan_service(&mut self) {
        let Some(guard) = self.vlan_service_busy.try_acquire() else {
            return;
        };
        self.vlan_service_last_error = None;
        let auto_start_room_id = self.vlan_service_pending_room_id.take();
        let tx = self.tx.clone();
        self.set_status("STARTING VIRTUAL LAN SERVICE...");
        std::thread::spawn(move || {
            let result = start_service_interactive(true).map_err(|e| format!("{e:#}"));
            let new_status = detect_service_status();
            drop(guard);
            let _ = tx.send(WorkerEvent::VlanServiceActionDone {
                action: "START".to_string(),
                result,
                new_status,
                auto_start_room_id,
            });
        });
    }

    pub fn trigger_uninstall_vlan_service(&mut self) {
        let Some(guard) = self.vlan_service_busy.try_acquire() else {
            return;
        };
        for r in &mut self.rooms {
            r.stop_vlan();
        }
        self.sync_active_vlan_state();
        self.vlan_service_last_error = None;
        self.vlan_service_pending_room_id = None;
        let tx = self.tx.clone();
        self.set_status("REMOVING VIRTUAL LAN SERVICE...");
        std::thread::spawn(move || {
            let result = uninstall_service_interactive(true).map_err(|e| format!("{e:#}"));
            let new_status = detect_service_status();
            drop(guard);
            let _ = tx.send(WorkerEvent::VlanServiceActionDone {
                action: "REMOVE".to_string(),
                result,
                new_status,
                auto_start_room_id: None,
            });
        });
    }

    pub fn start_vlan_for(&mut self, room_id: &str) {
        self.start_transport_session_for(room_id, false);
    }

    pub fn start_userspace_file_share_for(&mut self, room_id: &str) {
        self.start_transport_session_for(room_id, true);
    }

    fn start_transport_session_for(&mut self, room_id: &str, userspace_only: bool) {
        let ipc_endpoint = if userspace_only {
            None
        } else {
            let ep = self.vlan_service_status.preferred_ipc_endpoint();
            if ep.is_none() && !has_tun_privileges() {
                if matches!(
                    self.vlan_service_status.state,
                    VlanServiceState::ServiceInstalledStopped
                ) {
                    self.set_status("VIRTUAL LAN SERVICE IS STOPPED — CLICK [START SERVICE]");
                } else {
                    self.set_status("VIRTUAL LAN NEEDS OPT-IN SERVICE SETUP");
                }
                self.open_vlan_service_modal(Some(room_id.to_string()));
                return;
            }
            ep
        };
        let used_subnets: Vec<Ipv4Addr> = self
            .rooms
            .iter()
            .filter(|r| r.id != room_id && r.is_vlan_running())
            .map(|r| r.vlan_subnet_base)
            .collect();
        let used_adapters: Vec<String> = self
            .rooms
            .iter()
            .filter(|r| r.id != room_id && r.is_vlan_running())
            .map(|r| r.vlan_adapter_name.clone())
            .collect();

        let global_signal = self.signal_server.clone();
        let global_relay = self.relay_server.clone();
        let stun_raw = self.stun_server.trim().to_string();
        let enable_ipv6 = self.enable_ipv6;
        let player_name = self.effective_player_name();
        let fw_profiles = self.firewall_profiles.clone();

        let (code, relay_raw, signal_raw, security, filter, stats, adapter_name, is_ephemeral, lan_bridge, accepted_bridge_routes) = {
            let Some(room) = self.room_by_id_mut(room_id) else {
                return;
            };
            if room.vlan_stop.is_some() || room.vlan_stopping {
                if room.vlan_stopping {
                    self.set_status("VIRTUAL LAN IS STOPPING — PLEASE WAIT...");
                }
                return;
            }
            let code = match normalize_room_code(&room.room_code) {
                Ok(c) => c,
                Err(e) => {
                    self.set_status(format!("VLAN ERROR: {e}"));
                    return;
                }
            };
            let security = match room.build_security_config() {
                Ok(s) => s,
                Err(e) => {
                    self.set_status(format!("VLAN SECURITY ERROR: {e}"));
                    return;
                }
            };
            let (subnet, adapter) = allocate_non_overlapping_vlan_target(
                &code,
                room.is_ephemeral,
                &used_subnets,
                &used_adapters,
            );
            room.vlan_subnet_base = subnet;
            room.vlan_adapter_name = adapter.clone();
            room.sync_vlan_filter(&fw_profiles);
            (
                code,
                room.effective_relay(&global_relay).to_string(),
                room.effective_signal(&global_signal).to_string(),
                security,
                Arc::clone(&room.vlan_filter),
                Arc::clone(&room.vlan_stats),
                adapter,
                room.is_ephemeral,
                room.lan_bridge.clone(),
                room.accepted_bridge_routes.clone(),
            )
        };

        let configured_mode = vlan_transport_mode_for(MODES[self.mode_idx].1);
        let endpoints = match resolve_vlan_endpoints(&signal_raw, &relay_raw, configured_mode) {
            Ok(ep) => ep,
            Err(err) => {
                *stats.last_error.lock().unwrap() = Some(err.clone());
                self.set_status(format!("VLAN ERROR: {err}"));
                return;
            }
        };
        *stats.last_error.lock().unwrap() = None;
        let (signal_addr, signal_url, mqtt_signal, relay_addr, effective_mode, sig_tag) =
            match endpoints {
                ResolvedVlanEndpoints::Relay {
                    signal_addr,
                    relay_addr,
                } => (
                    Some(signal_addr),
                    None,
                    None,
                    Some(relay_addr),
                    configured_mode,
                    "OSF-RELAY",
                ),
                ResolvedVlanEndpoints::RelayTls {
                    signal_url,
                    relay_addr,
                } => (
                    None,
                    Some(signal_url),
                    None,
                    Some(relay_addr),
                    configured_mode,
                    "OSF-RELAY TLS",
                ),
                ResolvedVlanEndpoints::MqttP2p {
                    mqtt_server,
                    relay_addr,
                } => {
                    let eff = if relay_addr.is_none() {
                        VlanTransportMode::P2pOnly
                    } else {
                        configured_mode
                    };
                    (None, None, Some(mqtt_server), relay_addr, eff, "MQTT P2P")
                }
            };
        let stun_server = if stun_raw.is_empty() {
            None
        } else {
            Some(stun_raw)
        };

        let stop = Arc::new(AtomicBool::new(false));
        let (ctrl_tx, ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = tokio::sync::mpsc::unbounded_channel();

        let vlan_gen = if let Some(room) = self.room_by_id_mut(room_id) {
            room.vlan_gen = room.vlan_gen.wrapping_add(1);
            room.userspace_net = None;
            room.vlan_stats.clear_session_endpoints();
            room.vlan_stats
                .userspace_only
                .store(userspace_only, Ordering::Relaxed);
            room.vlan_stop = Some(Arc::clone(&stop));
            room.vlan_ctrl_tx = Some(ctrl_tx);
            if !userspace_only {
                room.vlan_user_stopped = false;
                room.vlan_next_reconnect_at = None;
                room.vlan_started_at = Some(Instant::now());
            }
            room.vlan_gen
        } else {
            return;
        };

        let rid = room_id.to_string();
        let tx_worker = self.tx.clone();
        let tx_events = self.tx.clone();
        let tx_ready = self.tx.clone();
        let rid_events = rid.clone();
        let rid_ready = rid.clone();
        let local_identity = self.local_identity.clone();

        let mode_note = if is_ephemeral { "QUICK" } else { "E2EE" };
        let transport_label = effective_mode.as_str().to_ascii_uppercase();
        let backend_tag = if userspace_only {
            "NO-TUN"
        } else if ipc_endpoint.is_some() {
            "SERVICE IPC"
        } else {
            "DIRECT"
        };
        let starting_noun = if userspace_only {
            "FILE SHARE (NO TUN)"
        } else {
            "VIRTUAL LAN"
        };
        self.set_status(format!(
            "STARTING {starting_noun} ({code} [{mode_note} | {sig_tag} | {transport_label} | {backend_tag}])..."
        ));

        std::thread::spawn(move || {
            let res = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt.block_on(async move {
                    let rid_for_ev = rid_events.clone();
                    let forward_handle = tokio::spawn(async move {
                        while let Some(event) = ev_rx.recv().await {
                            let _ = tx_events.send(WorkerEvent::VlanEventReceived {
                                room_id: rid_for_ev.clone(),
                                vlan_gen,
                                event,
                            });
                        }
                    });
                    let mut cfg = VlanSessionConfig {
                        room_code: code,
                        signal_addr,
                        signal_url,
                        mqtt_signal,
                        relay_addr,
                        stun_server,
                        player_name,
                        peer_id_override: None,
                        adapter_name,
                        transport_mode: effective_mode,
                        enable_ipv6,
                        security,
                        bridge: lan_bridge,
                        accepted_bridge_routes,
                        ..Default::default()
                    };
                    cfg.security.identity_override = Some(local_identity.clone());
                    let run_res = if userspace_only {
                        let (net_tx, net_rx) = tokio::sync::oneshot::channel();
                        let rid_net = rid_ready.clone();
                        let tx_net = tx_ready.clone();
                        let net_forward = tokio::spawn(async move {
                            if let Ok(net) = net_rx.await {
                                let _ = tx_net.send(WorkerEvent::UserspaceNetReady {
                                    room_id: rid_net,
                                    vlan_gen,
                                    net,
                                });
                            }
                        });
                        let r = run_userspace_session_with_channels(
                            cfg,
                            filter,
                            stop,
                            stats,
                            Some(ctrl_rx),
                            Some(ev_tx),
                            net_tx,
                        )
                        .await
                        .map_err(|e| format!("{e:#}"));
                        let _ = net_forward.await;
                        r
                    } else if let Some(endpoint) = ipc_endpoint {
                        let filter_snapshot = filter.read().unwrap().clone();
                        let start_cfg = IpcSessionStartConfig::from_session(
                            &cfg,
                            &filter_snapshot,
                            Some(&local_identity),
                        );
                        let session_id = format!("gui-{rid_events}-{}", std::process::id());
                        run_vlan_session_via_ipc(
                            endpoint,
                            session_id,
                            start_cfg,
                            stop,
                            stats,
                            Some(ctrl_rx),
                            Some(ev_tx),
                        )
                        .await
                        .map_err(|e| format!("{e:#}"))
                    } else {
                        run_vlan_session_with_channels(
                            cfg,
                            filter,
                            stop,
                            stats,
                            Some(ctrl_rx),
                            Some(ev_tx),
                        )
                        .await
                        .map_err(|e| format!("{e:#}"))
                    };
                    let _ = forward_handle.await;
                    run_res
                }),
                Err(e) => Err(format!("tokio runtime error: {e}")),
            };
            let _ = tx_worker.send(WorkerEvent::VlanStopped {
                room_id: rid,
                vlan_gen,
                userspace_only,
                result: res,
            });
        });
    }

    pub fn stop_vlan_for(&mut self, room_id: &str) {
        let stopped_info = if let Some(room) = self.room_by_id_mut(room_id) {
            let was_userspace = room.is_userspace_only();
            room.vlan_user_stopped = true;
            room.vlan_restart_pending = None;
            room.vlan_next_reconnect_at = None;
            room.vlan_reconnect_attempts = 0;
            room.stop_vlan();
            Some((room.label.clone(), was_userspace))
        } else {
            None
        };
        if let Some((label, was_userspace)) = stopped_info {
            self.sync_active_vlan_state();
            if was_userspace {
                self.set_status(format!("STOPPING FILE SHARE (NO TUN) ({label})..."));
            } else {
                self.set_status(format!("STOPPING VIRTUAL LAN ({label})..."));
            }
        }
    }

    pub fn queue_auto_connect_rooms_on_startup(&mut self) {
        let auto_ids: Vec<String> = self
            .saved_rooms
            .iter()
            .filter(|s| s.auto_connect_on_startup)
            .map(|s| s.id.clone())
            .take(MAX_OPEN_ROOMS)
            .collect();
        for sid in auto_ids {
            if self.rooms.len() >= MAX_OPEN_ROOMS {
                break;
            }
            self.open_saved_room(&sid);
            if let Some(rid) = self
                .rooms
                .iter()
                .find(|r| r.saved_room_id.as_deref() == Some(sid.as_str()))
                .map(|r| r.id.clone())
            {
                if !self.pending_auto_vlan_room_ids.contains(&rid) {
                    self.pending_auto_vlan_room_ids.push(rid);
                }
            }
        }
    }

    pub fn process_pending_auto_vlan_starts(&mut self) {
        if self.pending_auto_vlan_room_ids.is_empty() {
            return;
        }
        let room_ids = std::mem::take(&mut self.pending_auto_vlan_room_ids);
        if self.vlan_service_status.can_start_vlan() || has_tun_privileges() {
            for rid in room_ids {
                self.start_vlan_for(&rid);
            }
        } else {
            self.set_status(
                "AUTO-CONNECT ROOMS WAITING — SET UP VIRTUAL LAN SERVICE IN CONFIG",
            );
            if !self.window_visible {
                self.unread_alert_count = self.unread_alert_count.saturating_add(1);
                if self.desktop_notifications {
                    self.tray.show_notification(
                        "OpenSpaceFix Virtual LAN",
                        "Auto-connect rooms waiting — open OpenSpaceFix to set up Virtual LAN Service.",
                    );
                }
            }
        }
    }

    pub fn tick_auto_reconnect_rooms(&mut self) -> Option<Duration> {
        let now = Instant::now();
        let mut due: Vec<String> = Vec::new();
        let mut earliest: Option<Duration> = None;
        for room in &mut self.rooms {
            let Some(next_at) = room.vlan_next_reconnect_at else {
                continue;
            };
            if room.vlan_stop.is_some()
                || !room.auto_connect_on_startup
                || room.vlan_user_stopped
                || room.vlan_stats.snapshot().ownership_mismatch.is_some()
            {
                room.vlan_next_reconnect_at = None;
                continue;
            }
            if next_at <= now {
                room.vlan_next_reconnect_at = None;
                due.push(room.id.clone());
            } else {
                let rem = next_at.duration_since(now);
                earliest = Some(match earliest {
                    Some(cur) => cur.min(rem),
                    None => rem,
                });
            }
        }
        for rid in due {
            self.start_vlan_for(&rid);
        }
        earliest
    }

    pub fn set_saved_room_auto_connect(&mut self, saved_id: &str, enabled: bool) {
        let mut label = None;
        if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == saved_id) {
            saved.auto_connect_on_startup = enabled;
            label = Some(saved.label.clone());
        }
        if let Some(room) = self
            .rooms
            .iter_mut()
            .find(|r| r.saved_room_id.as_deref() == Some(saved_id))
        {
            room.auto_connect_on_startup = enabled;
            if !enabled {
                room.vlan_next_reconnect_at = None;
            }
        }
        self.save_profile();
        if let Some(lbl) = label {
            self.set_status(if enabled {
                format!("ALWAYS-ON ENABLED FOR {lbl}")
            } else {
                format!("ALWAYS-ON DISABLED FOR {lbl}")
            });
        }
    }

    pub fn export_headless_ini_for_saved(
        &mut self,
        saved: &SavedRoomProfile,
        include_passphrase: bool,
    ) {
        let safe_name: String = saved
            .label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let default_file = if safe_name.trim_matches('-').is_empty() {
            "osf-vlan.ini".to_string()
        } else {
            format!("{}.ini", safe_name.trim_matches('-'))
        };
        let Some(path) = rfd::FileDialog::new()
            .set_title("Export headless osf-vlan room configuration")
            .set_file_name(&default_file)
            .add_filter("INI config", &["ini"])
            .save_file()
        else {
            return;
        };
        let transport_mode = vlan_transport_mode_for(MODES[self.mode_idx].1);
        let mut cfg = saved.to_headless_vlan_config(
            &self.signal_server,
            &self.relay_server,
            &self.stun_server,
            &self.effective_player_name(),
            transport_mode,
            &self.firewall_profiles,
            include_passphrase,
        );
        cfg.enable_ipv6 = self.enable_ipv6;
        if let Err(err) = cfg.save_to_file(&path) {
            self.set_status(format!("EXPORT ERR: {err}"));
            return;
        }
        if !include_passphrase && saved.has_passphrase() {
            let note = "\n# passphrase = <set on target server or use allowed_pubkeys>\n";
            if let Ok(mut existing) = std::fs::read_to_string(&path) {
                existing.push_str(note);
                let _ = std::fs::write(&path, existing);
            }
        }
        self.set_status(format!(
            "EXPORTED HEADLESS .INI -> run: osf-vlan --daemon --config \"{}\"",
            path.display()
        ));
    }

    pub fn ensure_transfer_listeners(&mut self) {
        enum ListenerAction {
            Start { room_id: String, ip: Ipv4Addr },
            Stop { room_id: String },
        }

        let mut actions = Vec::new();
        for room in &self.rooms {
            if room.is_userspace_only() {
                continue;
            }
            // Never spawn a new TCP listener while a session is tearing down (`vlan_stopping`):
            // `stop_vlan()` clears `transfer_listener_ip` while signaling the old listener thread
            // asynchronously, so re-binding on the next frame would collide with `WSAEADDRINUSE`.
            let local_ip = if room.is_vlan_running() && !room.vlan_stopping && room.vlan_stop.is_some()
            {
                room.vlan_stats.snapshot().local_ip
            } else {
                None
            };
            match (local_ip, room.transfer_listener_ip) {
                (Some(ip), cur) if cur != Some(ip) => {
                    actions.push(ListenerAction::Start {
                        room_id: room.id.clone(),
                        ip,
                    });
                }
                (None, Some(_)) => {
                    actions.push(ListenerAction::Stop {
                        room_id: room.id.clone(),
                    });
                }
                _ => {}
            }
        }

        for act in actions {
            match act {
                ListenerAction::Stop { room_id } => {
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        room.stop_transfer_listener();
                    }
                }
                ListenerAction::Start { room_id, ip } => {
                    let stop = Arc::new(AtomicBool::new(false));
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        room.stop_transfer_listener();
                        room.transfer_listener_ip = Some(ip);
                        room.transfer_listener_stop = Some(Arc::clone(&stop));
                    }
                    let bind_addr = SocketAddr::new(IpAddr::V4(ip), OSF_FILE_TRANSFER_PORT);
                    let room_code = self
                        .room_by_id(&room_id)
                        .map(|r| r.room_code.clone())
                        .unwrap_or_default();
                    Self::spawn_transfer_listener_thread(
                        self.tx.clone(),
                        room_id,
                        room_code,
                        ip,
                        stop,
                        None,
                        Some(bind_addr),
                    );
                }
            }
        }
    }

    fn spawn_transfer_listener_thread(
        tx: Sender<WorkerEvent>,
        room_id: String,
        room_code: String,
        ip: Ipv4Addr,
        stop: Arc<AtomicBool>,
        userspace_net: Option<Arc<UserspaceNetHandle>>,
        bind_addr: Option<SocketAddr>,
    ) {
        let tx_inc = tx.clone();
        let tx_prog = tx.clone();
        let tx_done = tx.clone();
        let tx_stop = tx;
        let rid_inc = room_id.clone();
        let rid_prog = room_id.clone();
        let rid_done = room_id.clone();
        let rid_stop = room_id;
        let stop_c = Arc::clone(&stop);

        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt
                    .block_on(async move {
                        let on_incoming = move |request| {
                            let _ = tx_inc.send(WorkerEvent::TransferIncoming {
                                room_id: rid_inc.clone(),
                                request,
                            });
                        };
                        let on_progress = move |progress| {
                            let _ = tx_prog.send(WorkerEvent::TransferProgress {
                                room_id: rid_prog.clone(),
                                progress,
                            });
                        };
                        if let Some(net) = userspace_net {
                            run_userspace_transfer_listener_with_room(
                                net,
                                room_code,
                                stop_c,
                                on_incoming,
                                on_progress,
                                move |transfer_id, result| {
                                    let _ = tx_done.send(WorkerEvent::TransferDone {
                                        room_id: rid_done.clone(),
                                        transfer_id,
                                        result: result.map_err(|e| format!("{e:#}")),
                                    });
                                },
                            )
                            .await
                        } else if let Some(addr) = bind_addr {
                            run_transfer_listener_with_room(
                                addr,
                                room_code,
                                stop_c,
                                on_incoming,
                                on_progress,
                                move |transfer_id, result| {
                                    let _ = tx_done.send(WorkerEvent::TransferDone {
                                        room_id: rid_done.clone(),
                                        transfer_id,
                                        result: result.map_err(|e| format!("{e:#}")),
                                    });
                                },
                            )
                            .await
                        } else {
                            Ok(())
                        }
                    })
                    .map_err(|e| format!("{e:#}")),
                Err(e) => Err(format!("tokio runtime error: {e}")),
            };
            let err = if stop.load(Ordering::Relaxed) {
                None
            } else {
                res.err()
            };
            let _ = tx_stop.send(WorkerEvent::TransferListenerStopped {
                room_id: rid_stop,
                ip,
                error: err,
            });
        });
    }

    pub fn pick_and_send_transfer(
        &mut self,
        room_id: &str,
        peer_name: String,
        peer_ip: Ipv4Addr,
        is_folder: bool,
    ) {
        let Some(guard) = self.picking_send_file.try_acquire() else {
            return;
        };
        if let Some(room) = self.room_by_id_mut(room_id) {
            room.send_target_picker_is_folder = None;
        }
        let tx = self.tx.clone();
        let rid = room_id.to_string();
        std::thread::spawn(move || {
            let picked = if is_folder {
                rfd::FileDialog::new()
                    .set_title(&format!("Select folder to send to {peer_name} ({peer_ip})"))
                    .pick_folder()
            } else {
                rfd::FileDialog::new()
                    .set_title(&format!("Select file to send to {peer_name} ({peer_ip})"))
                    .pick_file()
            };
            drop(guard);
            if let Some(path) = picked {
                let _ = tx.send(WorkerEvent::FilePickedForSend {
                    room_id: rid,
                    peer_name,
                    peer_ip,
                    path,
                    is_folder,
                });
            }
        });
    }

    pub fn start_outgoing_transfer(
        &mut self,
        room_id: &str,
        peer_name: String,
        peer_ip: Ipv4Addr,
        path: PathBuf,
        is_folder: bool,
    ) {
        let item_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| path.display().to_string());

        let is_duplicate = self.rooms.iter().any(|r| {
            r.transfers.iter().any(|t| {
                t.direction == TransferDirection::Outgoing
                    && t.status.is_active()
                    && t.peer_ip == peer_ip
                    && t.source_path.as_deref() == Some(path.as_path())
            })
        });
        if is_duplicate {
            self.set_status(format!("ALREADY SENDING {item_name} TO {peer_name}"));
            return;
        }

        let active_outgoing_count = self
            .rooms
            .iter()
            .flat_map(|r| r.transfers.iter())
            .filter(|t| t.direction == TransferDirection::Outgoing && t.status.is_active())
            .count();
        if active_outgoing_count >= MAX_CONCURRENT_OUTGOING_TRANSFERS {
            self.set_status(format!(
                "TRANSFER LIMIT REACHED (MAX {MAX_CONCURRENT_OUTGOING_TRANSFERS} ACTIVE OUTGOING)"
            ));
            return;
        }

        let seq = self.next_transfer_seq;
        self.next_transfer_seq += 1;
        let transfer_id = format!("tx-{}-{seq}", std::process::id());
        let cancel = Arc::new(AtomicBool::new(false));
        let sender_name = self.effective_player_name();

        let Some(room) = self.room_by_id_mut(room_id) else {
            return;
        };
        if !room.is_vlan_running() {
            self.set_status("VIRTUAL LAN IS NOT RUNNING");
            return;
        }
        let userspace_net = room.userspace_net.clone();
        room.transfers.insert(
            0,
            ActiveTransfer {
                id: transfer_id.clone(),
                direction: TransferDirection::Outgoing,
                peer_name: peer_name.clone(),
                peer_ip,
                item_name: item_name.clone(),
                source_path: Some(path.clone()),
                is_folder,
                bytes_transferred: 0,
                total_bytes: 0,
                files_completed: 0,
                total_files: if is_folder { 0 } else { 1 },
                current_item: item_name.clone(),
                bytes_per_sec: 0.0,
                status: TransferStatus::WaitingAccept,
                cancel: Arc::clone(&cancel),
            },
        );
        self.set_status(format!("OFFERING {item_name} TO {peer_name} ({peer_ip})..."));

        let sender_auth = TransferSenderAuth {
            room_code: self
                .room_by_id(room_id)
                .map(|r| r.room_code.clone())
                .unwrap_or_default(),
            identity: self.local_identity.clone(),
        };
        let target_addr = SocketAddr::new(IpAddr::V4(peer_ip), OSF_FILE_TRANSFER_PORT);
        let tx_prog = self.tx.clone();
        let tx_done = self.tx.clone();
        let rid_prog = room_id.to_string();
        let rid_done = room_id.to_string();
        let tid_done = transfer_id.clone();

        std::thread::spawn(move || {
            let res = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt
                    .block_on(async move {
                        let on_progress = move |progress| {
                            let _ = tx_prog.send(WorkerEvent::TransferProgress {
                                room_id: rid_prog.clone(),
                                progress,
                            });
                        };
                        if let Some(net) = userspace_net {
                            let stream = net.connect(peer_ip, OSF_FILE_TRANSFER_PORT).await?;
                            send_path_over_stream_authenticated(
                                stream,
                                transfer_id,
                                sender_name,
                                path,
                                sender_auth,
                                cancel,
                                on_progress,
                            )
                            .await
                        } else {
                            send_path_to_peer_authenticated(
                                target_addr,
                                transfer_id,
                                sender_name,
                                path,
                                sender_auth,
                                cancel,
                                on_progress,
                            )
                            .await
                        }
                    })
                    .map_err(|e| format!("{e:#}")),
                Err(e) => Err(format!("tokio runtime error: {e}")),
            };
            let _ = tx_done.send(WorkerEvent::TransferDone {
                room_id: rid_done,
                transfer_id: tid_done,
                result: res,
            });
        });
    }

    pub fn configured_download_dir(&self) -> Option<PathBuf> {
        let trimmed = self.default_download_dir.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(PathBuf::from(trimmed))
        }
    }

    pub fn finalize_accept_incoming_transfer(
        &mut self,
        room_id: &str,
        transfer_id: &str,
        save_path: PathBuf,
    ) -> Option<String> {
        let room = self.room_by_id_mut(room_id)?;
        let pos = room
            .pending_incoming_transfers
            .iter()
            .position(|p| p.offer.transfer_id == transfer_id)?;
        let mut pending = room.pending_incoming_transfers.remove(pos);
        let item_name = pending.offer.item_name.clone();
        room.transfers.insert(
            0,
            ActiveTransfer {
                id: pending.offer.transfer_id.clone(),
                direction: TransferDirection::Incoming,
                peer_name: pending.peer_name.clone(),
                peer_ip: pending.peer_ip,
                item_name: item_name.clone(),
                source_path: None,
                is_folder: pending.offer.is_folder,
                bytes_transferred: 0,
                total_bytes: pending.offer.total_bytes,
                files_completed: 0,
                total_files: pending.offer.file_count,
                current_item: item_name.clone(),
                bytes_per_sec: 0.0,
                status: TransferStatus::InProgress,
                cancel: Arc::clone(&pending.cancel),
            },
        );
        if let Some(tx) = pending.decision_tx.take() {
            let _ = tx.send(TransferDecision::Accept { save_path });
        }
        Some(item_name)
    }

    pub fn accept_incoming_transfer_to_default_dir(&mut self, room_id: &str, transfer_id: &str) {
        let Some(dir) = self.configured_download_dir() else {
            self.accept_incoming_transfer(room_id, transfer_id);
            return;
        };
        if let Err(err) = fs::create_dir_all(&dir) {
            self.set_status(format!("DOWNLOAD DIR ERR ({}): {err}", dir.display()));
            return;
        }
        let offer_info = self
            .room_by_id(room_id)
            .and_then(|r| {
                r.pending_incoming_transfers
                    .iter()
                    .find(|p| p.offer.transfer_id == transfer_id)
            })
            .map(|p| (p.offer.item_name.clone(), p.offer.is_folder));
        let Some((item_name, is_folder)) = offer_info else {
            return;
        };
        let save_path = match resolve_download_destination(&dir, &item_name, is_folder) {
            Ok(p) => p,
            Err(err) => {
                self.set_status(format!("DOWNLOAD PATH ERR: {err}"));
                return;
            }
        };
        if let Some(name) = self.finalize_accept_incoming_transfer(room_id, transfer_id, save_path.clone()) {
            self.set_status(format!("RECEIVING {name} -> {}", save_path.display()));
        }
    }

    pub fn accept_incoming_transfer(&mut self, room_id: &str, transfer_id: &str) {
        let default_dir = self.configured_download_dir().filter(|p| p.is_dir());
        let Some(room) = self.room_by_id_mut(room_id) else {
            return;
        };
        let Some(pending) = room
            .pending_incoming_transfers
            .iter_mut()
            .find(|p| p.offer.transfer_id == transfer_id)
        else {
            return;
        };
        let Some(pick_guard) = pending.picking_save_path.try_acquire() else {
            return;
        };
        let is_folder = pending.offer.is_folder;
        let item_name = pending.offer.item_name.clone();
        let peer_name = pending.peer_name.clone();
        let tx = self.tx.clone();
        let rid = room_id.to_string();
        let tid = transfer_id.to_string();

        std::thread::spawn(move || {
            let mut dlg = rfd::FileDialog::new();
            if let Some(ref dir) = default_dir {
                dlg = dlg.set_directory(dir);
            }
            let save_path = if is_folder {
                dlg.set_title(&format!(
                    "Choose destination folder for '{item_name}' from {peer_name}"
                ))
                .pick_folder()
            } else {
                let safe_file_name: String = sanitize_display_text(&item_name)
                    .chars()
                    .filter(|c| !matches!(c, '/' | '\\' | ':'))
                    .collect();
                let safe_file_name = if safe_file_name.is_empty() {
                    "download".to_string()
                } else {
                    safe_file_name
                };
                dlg.set_title(&format!("Save file from {}", sanitize_display_text(&peer_name)))
                    .set_file_name(&safe_file_name)
                    .save_file()
            };
            drop(pick_guard);
            let _ = tx.send(WorkerEvent::SavePathPickedForReceive {
                room_id: rid,
                transfer_id: tid,
                save_path,
            });
        });
    }

    pub fn decline_incoming_transfer(&mut self, room_id: &str, transfer_id: &str) {
        let mut item_name = None;
        if let Some(room) = self.room_by_id_mut(room_id) {
            if let Some(pos) = room
                .pending_incoming_transfers
                .iter()
                .position(|p| p.offer.transfer_id == transfer_id)
            {
                let mut pending = room.pending_incoming_transfers.remove(pos);
                item_name = Some(pending.offer.item_name.clone());
                if let Some(tx) = pending.decision_tx.take() {
                    let _ = tx.send(TransferDecision::Decline {
                        reason: Some("Declined by user".to_string()),
                    });
                }
            }
        }
        if let Some(name) = item_name {
            self.set_status(format!("DECLINED INCOMING TRANSFER: {name}"));
        }
    }

    pub fn open_transfer_folder(&self, path: &Path) {
        #[cfg(target_os = "windows")]
        {
            let explorer = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
                .join("explorer.exe");
            let exe = if explorer.is_file() {
                explorer
            } else {
                PathBuf::from("explorer.exe")
            };
            if path.is_dir() {
                let _ = std::process::Command::new(exe).arg(path).spawn();
            } else {
                let arg = format!("/select,{}", path.display());
                let _ = std::process::Command::new(exe).arg(&arg).spawn();
            }
        }
        #[cfg(target_os = "linux")]
        {
            let dir = if path.is_dir() {
                path
            } else {
                path.parent().unwrap_or(path)
            };
            let _ = std::process::Command::new("xdg-open").arg(dir).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            if path.is_dir() {
                let _ = std::process::Command::new("open").arg(path).spawn();
            } else {
                let _ = std::process::Command::new("open")
                    .args(["-R"])
                    .arg(path)
                    .spawn();
            }
        }
    }

    pub fn approve_vlan_peer(
        &mut self,
        room_id: &str,
        peer_id: &str,
        peer_name: &str,
        pubkey_hex: &str,
        add_to_allowlist: bool,
    ) {
        let Ok(pubkey) = osf_vlan::parse_pubkey_hex(pubkey_hex) else {
            self.set_status(format!("INVALID PEER PUBLIC KEY ({peer_id})"));
            return;
        };
        let canonical_hex = hex::encode(pubkey);
        if let Some(room) = self.room_by_id(room_id) {
            if let Some(ref ctrl) = room.vlan_ctrl_tx {
                let _ = ctrl.send(VlanControlCommand::ApprovePeer {
                    pubkey,
                    add_to_allowlist,
                });
            }
        }
        let label = if peer_name.trim().is_empty() {
            if peer_id.trim().is_empty() {
                osf_vlan::pubkey_fingerprint(&pubkey)
            } else {
                peer_id.to_string()
            }
        } else {
            peer_name.trim().to_string()
        };
        let entry = AllowedPeerEntry {
            label,
            pubkey_hex: canonical_hex.clone(),
        };
        let mut saved_id_to_update = None;
        let mut room_code_to_sync = String::new();
        if let Some(room) = self.room_by_id_mut(room_id) {
            if !room
                .approved_pubkeys
                .iter()
                .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
            {
                room.approved_pubkeys.push(entry.clone());
            }
            if add_to_allowlist
                && !room
                    .allowed_pubkeys
                    .iter()
                    .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
            {
                room.allowed_pubkeys.push(entry.clone());
            }
            room_code_to_sync = room.room_code.clone();
            saved_id_to_update = room.saved_room_id.clone();
        }
        if let Some(sid) = saved_id_to_update {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                if !saved
                    .approved_pubkeys
                    .iter()
                    .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
                {
                    saved.approved_pubkeys.push(entry.clone());
                }
                if add_to_allowlist
                    && !saved
                        .allowed_pubkeys
                        .iter()
                        .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
                {
                    saved.allowed_pubkeys.push(entry);
                }
            }
            self.save_profile();
        }
        let res = self.sync_patched_game_room_keys(&room_code_to_sync);
        self.set_status(format!(
            "APPROVED PEER {} ({})",
            peer_id,
            osf_vlan::pubkey_fingerprint(&pubkey)
        ));
        self.report_ini_sync_result(&format!("APPROVED PEER {peer_id}"), &res);
    }

    pub fn reject_vlan_peer(&mut self, room_id: &str, pubkey_hex: &str) {
        let Ok(pubkey) = osf_vlan::parse_pubkey_hex(pubkey_hex) else {
            self.set_status("INVALID PEER PUBLIC KEY");
            return;
        };
        let canonical_hex = hex::encode(pubkey);
        let mut saved_id_to_update = None;
        let mut room_code_to_sync = String::new();
        if let Some(room) = self.room_by_id_mut(room_id) {
            if let Some(ref ctrl) = room.vlan_ctrl_tx {
                let _ = ctrl.send(VlanControlCommand::RejectPeer { pubkey });
            }
            room.approved_pubkeys
                .retain(|e| !e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex));
            room_code_to_sync = room.room_code.clone();
            saved_id_to_update = room.saved_room_id.clone();
        }
        if let Some(sid) = saved_id_to_update {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                saved
                    .approved_pubkeys
                    .retain(|e| !e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex));
            }
            self.save_profile();
        }
        let res = self.sync_patched_game_room_keys(&room_code_to_sync);
        let fp = osf_vlan::pubkey_fingerprint(&pubkey);
        self.set_status(format!("REVOKED PEER KEY {fp}"));
        self.report_ini_sync_result(&format!("REVOKED PEER KEY {fp}"), &res);
    }

    pub fn set_room_co_hosts(&mut self, room_id: &str, co_hosts: Vec<AllowedPeerEntry>) {
        let mut parsed_keys = Vec::with_capacity(co_hosts.len());
        for entry in &co_hosts {
            if let Ok(pk) = osf_vlan::parse_pubkey_hex(&entry.pubkey_hex) {
                if !parsed_keys.contains(&pk) {
                    parsed_keys.push(pk);
                }
            }
        }
        let mut saved_id_to_sync: Option<String> = None;
        let mut room_code_to_sync = String::new();
        if let Some(room) = self.rooms.iter_mut().find(|r| r.id == room_id) {
            room.co_hosts = co_hosts.clone();
            room_code_to_sync = room.room_code.clone();
            saved_id_to_sync = room.saved_room_id.clone();
            if let Some(ref ctrl) = room.vlan_ctrl_tx {
                let _ = ctrl.send(VlanControlCommand::SetCoHosts {
                    co_hosts: parsed_keys,
                });
            }
        }
        if let Some(sid) = saved_id_to_sync {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                saved.co_hosts = co_hosts;
            }
            self.save_profile();
        }
        let res = self.sync_patched_game_room_keys(&room_code_to_sync);
        self.set_status("UPDATED CO-HOST PRIORITY LIST");
        self.report_ini_sync_result("CO-HOSTS UPDATED", &res);
    }

    pub fn open_promote_room_modal(&mut self, room_id: &str) {
        let Some(r) = self.room_by_id(room_id) else {
            return;
        };
        let code = r.room_code.trim().to_ascii_uppercase();
        let label = if deeplink::is_generic_room_name(&r.label) {
            format!("Private Room {}", self.saved_rooms.len() + 1)
        } else {
            r.label.clone()
        };
        let owner = r
            .owner_pubkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.local_pubkey_hex.clone());
        let signal = r.signal_server_override.clone().unwrap_or_default();
        let relay = r.relay_server_override.clone().unwrap_or_default();
        let passphrase = r.passphrase.clone().unwrap_or_default();
        let manual_approval = r.require_manual_approval;
        let fw_sel = r.firewall_selection.clone();
        self.open_new_permanent_room_modal(Some(code));
        self.perm_modal_label = label;
        self.perm_modal_owner_pubkey = owner;
        self.perm_modal_passphrase = passphrase;
        self.perm_modal_manual_approval = if !self.perm_modal_passphrase.trim().is_empty() {
            manual_approval
        } else {
            false
        };
        self.perm_modal_firewall = fw_sel;
        self.perm_modal_signal_server = signal;
        self.perm_modal_relay_server = relay;
    }

    pub fn close_perm_modal(&mut self) {
        self.perm_modal_open = false;
        self.perm_modal_edit_id = None;
        self.perm_modal_passphrase.zeroize();
        self.perm_modal_passphrase.clear();
        self.perm_modal_show_pass = false;
        self.perm_modal_error = None;
    }

    pub fn has_patched_game_for_room_code(&self, lookup_room_code: &str) -> bool {
        let lookup_norm = lookup_room_code.trim();
        if lookup_norm.is_empty() {
            return false;
        }
        for game in &self.games {
            for ini_path in osf_core::patcher::resolve_config_paths(&game.install_dir) {
                if !ini_path.is_file() {
                    continue;
                }
                if let Ok(loaded) = OsfConfig::from_file(&ini_path) {
                    if loaded.room_code.trim().eq_ignore_ascii_case(lookup_norm) {
                        return true;
                    }
                }
            }
        }
        false
    }

    pub fn open_new_permanent_room_modal(&mut self, prefill_code: Option<String>) {
        self.perm_modal_edit_id = None;
        self.perm_modal_label = format!("Private Room {}", self.saved_rooms.len() + 1);
        self.perm_modal_code = prefill_code
            .unwrap_or_else(|| generate_room_code_with_len(self.permanent_room_code_length));
        self.perm_modal_passphrase.zeroize();
        self.perm_modal_passphrase.clear();
        self.perm_modal_show_pass = false;
        self.perm_modal_allowlist.clear();
        self.perm_modal_new_key_label.clear();
        self.perm_modal_new_key_hex.clear();
        self.perm_modal_co_hosts.clear();
        self.perm_modal_new_co_host_label.clear();
        self.perm_modal_new_co_host_hex.clear();
        self.perm_modal_owner_pubkey = self.local_pubkey_hex.clone();
        self.perm_modal_manual_approval = false;
        self.perm_modal_preset_idx = 0;
        self.perm_modal_firewall = RoomFirewallSelection::GeneralLan;
        self.perm_modal_signal_server.clear();
        self.perm_modal_relay_server.clear();
        self.perm_modal_auto_connect = false;
        self.perm_modal_export_include_pass = false;
        self.perm_modal_error = None;
        self.perm_modal_open = true;
    }

    pub fn open_edit_permanent_room_modal(&mut self, saved_id: &str) {
        let Some(saved) = self
            .saved_rooms
            .iter()
            .find(|s| s.id == saved_id)
            .cloned()
        else {
            return;
        };
        let fw_sel = saved.effective_firewall_selection();
        self.perm_modal_edit_id = Some(saved.id);
        self.perm_modal_label = saved.label;
        self.perm_modal_code = saved.room_code;
        self.perm_modal_passphrase.zeroize();
        self.perm_modal_passphrase = saved.passphrase.unwrap_or_default();
        self.perm_modal_show_pass = false;
        self.perm_modal_allowlist = saved.allowed_pubkeys;
        self.perm_modal_new_key_label.clear();
        self.perm_modal_new_key_hex.clear();
        self.perm_modal_co_hosts = saved.co_hosts;
        self.perm_modal_new_co_host_label.clear();
        self.perm_modal_new_co_host_hex.clear();
        self.perm_modal_owner_pubkey = saved.owner_pubkey.unwrap_or_default();
        self.perm_modal_manual_approval = saved.require_manual_approval;
        self.perm_modal_preset_idx = fw_sel.legacy_preset_idx();
        self.perm_modal_firewall = fw_sel;
        self.perm_modal_signal_server = saved.signal_server.unwrap_or_default();
        self.perm_modal_relay_server = saved.relay_server.unwrap_or_default();
        self.perm_modal_auto_connect = saved.auto_connect_on_startup;
        self.perm_modal_export_include_pass = false;
        self.perm_modal_error = None;
        self.perm_modal_open = true;
    }

    pub fn open_firewall_modal_for_room(&mut self, room_id: &str) {
        let Some(room) = self.room_by_id(room_id) else {
            return;
        };
        let selection = room.firewall_selection.clone();
        self.firewall_modal.open_for_target(
            modals::firewall_rules::FirewallModalTarget::Room(room_id.to_string()),
            &selection,
            &self.firewall_profiles,
        );
    }

    pub fn open_firewall_modal_for_perm_modal(&mut self) {
        let selection = self.perm_modal_firewall.clone();
        self.firewall_modal.open_for_target(
            modals::firewall_rules::FirewallModalTarget::PermanentRoomModal,
            &selection,
            &self.firewall_profiles,
        );
    }

    pub fn apply_firewall_selection_to_room(
        &mut self,
        room_id: &str,
        selection: RoomFirewallSelection,
    ) {
        let profiles = self.firewall_profiles.clone();
        let saved_id = {
            let Some(room) = self.room_by_id_mut(room_id) else {
                return;
            };
            room.vlan_preset_idx = selection.legacy_preset_idx();
            room.firewall_selection = selection.clone();
            room.sync_vlan_filter(&profiles);
            room.saved_room_id.clone()
        };
        let summary = selection.display_summary(&self.firewall_profiles);
        if let Some(sid) = saved_id {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                saved.vlan_preset_idx = selection.legacy_preset_idx();
                saved.firewall_selection = Some(selection);
            }
            self.save_profile();
        }
        self.set_status(format!("FIREWALL UPDATED: {summary}"));
    }

    pub fn sync_rooms_using_firewall_profile(&mut self, profile_id: &str) {
        let profiles = self.firewall_profiles.clone();
        for room in &self.rooms {
            if matches!(
                &room.firewall_selection,
                RoomFirewallSelection::SavedProfile { profile_id: pid } if pid == profile_id
            ) {
                room.sync_vlan_filter(&profiles);
            }
        }
    }

    pub fn open_lan_bridge_modal_for_room(&mut self, room_id: &str) {
        let Some(room) = self.room_by_id(room_id) else {
            return;
        };
        let cfg = room.lan_bridge.clone();
        self.lan_bridge_modal
            .open_for_room(room_id.to_string(), &cfg);
    }

    pub fn apply_lan_bridge_to_room(&mut self, room_id: &str, cfg: osf_vlan::LanBridgeConfig) {
        let count = cfg.active_rule_count();
        let saved_id = {
            let Some(room) = self.room_by_id_mut(room_id) else {
                return;
            };
            room.lan_bridge = cfg.clone();
            room.sync_lan_bridge();
            room.saved_room_id.clone()
        };
        if let Some(sid) = saved_id {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                saved.lan_bridge = cfg;
            }
            self.save_profile();
        }
        self.set_status(if count > 0 {
            format!("LAN BRIDGE UPDATED ({count} active rule(s))")
        } else {
            "LAN BRIDGE DISABLED".to_string()
        });
    }

    pub fn toggle_accepted_bridge_route(
        &mut self,
        room_id: &str,
        route: osf_vlan::AcceptedBridgeRoute,
    ) {
        let (enabled_now, saved_id, all_routes) = {
            let Some(room) = self.room_by_id_mut(room_id) else {
                return;
            };
            let enabled_now = if let Some(pos) = room
                .accepted_bridge_routes
                .iter()
                .position(|r| r == &route)
            {
                room.accepted_bridge_routes.remove(pos);
                false
            } else {
                room.accepted_bridge_routes.push(route.clone());
                true
            };
            room.sync_accepted_bridge_routes();
            (
                enabled_now,
                room.saved_room_id.clone(),
                room.accepted_bridge_routes.clone(),
            )
        };
        if let Some(sid) = saved_id {
            if let Some(saved) = self.saved_rooms.iter_mut().find(|s| s.id == sid) {
                saved.accepted_bridge_routes = all_routes;
            }
            self.save_profile();
        }
        self.set_status(if enabled_now {
            format!(
                "ENABLED SPLIT-TUNNEL ROUTE -> {}",
                route.target_cidr.format_cidr()
            )
        } else {
            format!(
                "DISABLED SPLIT-TUNNEL ROUTE -> {}",
                route.target_cidr.format_cidr()
            )
        });
    }

    pub fn delete_firewall_profile(&mut self, profile_id: &str) {
        let Some(pos) = self.firewall_profiles.iter().position(|p| p.id == profile_id) else {
            return;
        };
        let removed = self.firewall_profiles.remove(pos);
        let fallback = RoomFirewallSelection::InlineRules {
            rule_set: removed.rule_set,
        };
        for saved in &mut self.saved_rooms {
            if matches!(
                &saved.firewall_selection,
                Some(RoomFirewallSelection::SavedProfile { profile_id: pid }) if pid == profile_id
            ) {
                saved.firewall_selection = Some(fallback.clone());
                saved.vlan_preset_idx = fallback.legacy_preset_idx();
            }
        }
        let profiles = self.firewall_profiles.clone();
        for room in &mut self.rooms {
            if matches!(
                &room.firewall_selection,
                RoomFirewallSelection::SavedProfile { profile_id: pid } if pid == profile_id
            ) {
                room.firewall_selection = fallback.clone();
                room.vlan_preset_idx = fallback.legacy_preset_idx();
                room.sync_vlan_filter(&profiles);
            }
        }
        if matches!(
            &self.perm_modal_firewall,
            RoomFirewallSelection::SavedProfile { profile_id: pid } if pid == profile_id
        ) {
            self.perm_modal_firewall = fallback;
        }
        self.save_profile();
        self.set_status(format!(
            "DELETED FIREWALL PROFILE '{}' (REFERENCING ROOMS KEPT INLINE RULES)",
            removed.name
        ));
    }

    pub fn trigger_scan_libraries(&mut self) {
        let Some(guard) = self.scanning_libraries.try_acquire() else {
            return;
        };
        self.status_line = "SCANNING GAME LIBRARIES...".to_string();
        let custom_roots: Vec<PathBuf> = self
            .custom_game_dirs
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        let opts = LibraryDiscoveryOptions {
            custom_roots,
            ..LibraryDiscoveryOptions::default()
        };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let found = discover_all_games(&opts);
            drop(guard);
            let _ = tx.send(WorkerEvent::GamesScanned(found));
        });
    }

    pub fn add_custom_game_dir(&mut self, dir: PathBuf) -> bool {
        let normalized = dir.to_string_lossy().to_string();
        let dup = self
            .custom_game_dirs
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&normalized));
        if dup {
            return false;
        }
        self.custom_game_dirs.push(normalized);
        self.save_profile();
        true
    }

    fn find_room_security_source(&self, room_code: &str) -> Option<RoomSecuritySource<'_>> {
        let code = room_code.trim();
        if code.is_empty() {
            return None;
        }
        if let Some(r) = self
            .active_room()
            .filter(|r| r.room_code.trim().eq_ignore_ascii_case(code))
            .or_else(|| {
                self.rooms
                    .iter()
                    .find(|r| r.room_code.trim().eq_ignore_ascii_case(code))
            })
        {
            return Some(RoomSecuritySource {
                room_code: r.room_code.trim(),
                passphrase: r.passphrase.as_deref(),
                allowed_pubkeys: &r.allowed_pubkeys,
                approved_pubkeys: &r.approved_pubkeys,
                co_hosts: &r.co_hosts,
                owner_pubkey: r.owner_pubkey.as_deref(),
                signal_override: r.signal_server_override.as_deref(),
                relay_override: r.relay_server_override.as_deref(),
                effective_manual_approval: r.effective_manual_approval(),
                has_allowlist: r.has_allowlist(),
            });
        }
        self.saved_rooms
            .iter()
            .find(|s| s.room_code.trim().eq_ignore_ascii_case(code))
            .map(|s| RoomSecuritySource {
                room_code: s.room_code.trim(),
                passphrase: s.passphrase.as_deref(),
                allowed_pubkeys: &s.allowed_pubkeys,
                approved_pubkeys: &s.approved_pubkeys,
                co_hosts: &s.co_hosts,
                owner_pubkey: s.owner_pubkey.as_deref(),
                signal_override: s.signal_server.as_deref(),
                relay_override: s.relay_server.as_deref(),
                effective_manual_approval: s.effective_manual_approval(),
                has_allowlist: s.has_allowlist(),
            })
    }

    fn populate_non_disruptive_room_trust_from(
        &self,
        cfg: &mut OsfConfig,
        src: &RoomSecuritySource<'_>,
    ) {
        cfg.require_peer_approval = src.effective_manual_approval;
        let mut approved: Vec<String> = Vec::new();
        for e in src.approved_pubkeys.iter().chain(src.co_hosts.iter()) {
            if let Ok(pk) = osf_vlan::parse_pubkey_hex(&e.pubkey_hex) {
                let h = hex::encode(pk);
                if !approved.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                    approved.push(h);
                }
            }
        }
        cfg.approved_pubkeys = approved;
        if src.has_allowlist {
            let mut allowed: Vec<String> = Vec::new();
            for e in src.allowed_pubkeys.iter().chain(src.co_hosts.iter()) {
                if let Ok(pk) = osf_vlan::parse_pubkey_hex(&e.pubkey_hex) {
                    let h = hex::encode(pk);
                    if !allowed.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                        allowed.push(h);
                    }
                }
            }
            for f in &self.friends {
                if f.trusted {
                    if let Ok(pk) = osf_vlan::parse_pubkey_hex(&f.pubkey_hex) {
                        let h = hex::encode(pk);
                        if !allowed.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                            allowed.push(h);
                        }
                    }
                }
            }
            cfg.allowed_pubkeys = allowed;
        } else {
            cfg.allowed_pubkeys.clear();
        }
    }

    #[allow(dead_code)]
    pub fn populate_non_disruptive_room_trust(&self, cfg: &mut OsfConfig) {
        if let Some(src) = self.find_room_security_source(&cfg.room_code) {
            self.populate_non_disruptive_room_trust_from(cfg, &src);
        }
    }

    pub fn populate_room_security_for_config(&self, cfg: &mut OsfConfig) {
        let Some(src) = self.find_room_security_source(&cfg.room_code) else {
            return;
        };
        cfg.room_key =
            crate::rooms::derive_room_key_opt(src.room_code, src.passphrase).map(hex::encode);
        if cfg.room_key.is_some() {
            cfg.room_passphrase = None;
        }
        cfg.owner_pubkey = src
            .owner_pubkey
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        self.populate_non_disruptive_room_trust_from(cfg, &src);
    }

    pub fn sync_non_disruptive_trust_for_code_pair(
        &self,
        ini_match_code: &str,
        room_source_code: &str,
    ) -> modals::ini_sync_confirm::IniSyncResult {
        let mut result = modals::ini_sync_confirm::IniSyncResult::default();
        let match_code = ini_match_code.trim();
        if match_code.is_empty() {
            return result;
        }
        let Some(src) = self.find_room_security_source(room_source_code) else {
            return result;
        };
        for game in &self.games {
            let mut game_updated = false;
            for ini_path in osf_core::patcher::resolve_config_paths(&game.install_dir) {
                if !ini_path.is_file() {
                    continue;
                }
                if let Ok(mut loaded) = OsfConfig::from_file(&ini_path) {
                    if !loaded.room_code.trim().eq_ignore_ascii_case(match_code) {
                        continue;
                    }
                    let before_ini = loaded.to_ini();
                    self.populate_non_disruptive_room_trust_from(&mut loaded, &src);
                    if loaded.to_ini() != before_ini {
                        match loaded.save_to_file(&ini_path) {
                            Ok(()) => {
                                result.updated_files += 1;
                                game_updated = true;
                            }
                            Err(_) => {
                                result.failed_files += 1;
                            }
                        }
                    }
                }
            }
            if game_updated {
                result.updated_games += 1;
            }
        }
        result
    }

    pub fn sync_patched_game_room_keys(
        &self,
        room_code: &str,
    ) -> modals::ini_sync_confirm::IniSyncResult {
        self.sync_non_disruptive_trust_for_code_pair(room_code, room_code)
    }

    pub fn sync_all_patched_game_room_keys(&self) -> modals::ini_sync_confirm::IniSyncResult {
        let mut result = modals::ini_sync_confirm::IniSyncResult::default();
        for game in &self.games {
            let mut game_updated = false;
            for ini_path in osf_core::patcher::resolve_config_paths(&game.install_dir) {
                if !ini_path.is_file() {
                    continue;
                }
                if let Ok(mut loaded) = OsfConfig::from_file(&ini_path) {
                    let Some(src) = self.find_room_security_source(&loaded.room_code) else {
                        continue;
                    };
                    let before_ini = loaded.to_ini();
                    self.populate_non_disruptive_room_trust_from(&mut loaded, &src);
                    if loaded.to_ini() != before_ini {
                        match loaded.save_to_file(&ini_path) {
                            Ok(()) => {
                                result.updated_files += 1;
                                game_updated = true;
                            }
                            Err(_) => {
                                result.failed_files += 1;
                            }
                        }
                    }
                }
            }
            if game_updated {
                result.updated_games += 1;
            }
        }
        result
    }

    fn format_owner_pubkey_label(raw: Option<&str>) -> String {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => "unbound".to_string(),
            Some(h) => osf_vlan::parse_pubkey_hex(h)
                .map(|pk| osf_vlan::pubkey_fingerprint(&pk))
                .unwrap_or_else(|_| h.chars().take(12).collect()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn queue_room_disruptive_ini_sync(
        &mut self,
        lookup_room_code: &str,
        reason: String,
        target_code: &str,
        target_room_key: Option<String>,
        target_signal: &str,
        target_relay: &str,
        target_owner: Option<String>,
    ) {
        let lookup_norm = lookup_room_code.trim();
        if lookup_norm.is_empty() {
            return;
        }
        let target_code_norm = target_code.trim().to_ascii_uppercase();
        let target_key_norm = target_room_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let target_owner_norm = target_owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let patch = modals::ini_sync_confirm::IniDisruptivePatch {
            room_code: (!target_code_norm.is_empty()).then_some(target_code_norm),
            room_key: Some(target_key_norm),
            signaling_server: (!target_signal.trim().is_empty())
                .then(|| target_signal.trim().to_string()),
            relay_server: (!target_relay.trim().is_empty())
                .then(|| target_relay.trim().to_string()),
            owner_pubkey: Some(target_owner_norm),
        };

        let mut targets: Vec<modals::ini_sync_confirm::IniSyncGameTarget> = Vec::new();
        let mut changes: Vec<String> = Vec::new();
        let mut push_change = |msg: String| {
            if !changes.contains(&msg) {
                changes.push(msg);
            }
        };

        for game in &self.games {
            let mut matched_paths = Vec::new();
            for ini_path in osf_core::patcher::resolve_config_paths(&game.install_dir) {
                if !ini_path.is_file() {
                    continue;
                }
                if let Ok(loaded) = OsfConfig::from_file(&ini_path) {
                    if !loaded.room_code.trim().eq_ignore_ascii_case(lookup_norm) {
                        continue;
                    }
                    let mut candidate = loaded.clone();
                    if !patch.apply_to(&mut candidate) {
                        continue;
                    }
                    if !loaded.room_code.eq_ignore_ascii_case(&candidate.room_code) {
                        push_change(format!(
                            "RoomCode: {} -> {}",
                            loaded.room_code, candidate.room_code
                        ));
                    }
                    if loaded.room_key != candidate.room_key
                        || loaded.room_passphrase != candidate.room_passphrase
                    {
                        if candidate.room_key.is_some() {
                            push_change("Passphrase / RoomKey: updated".to_string());
                        } else {
                            push_change("Passphrase / RoomKey: cleared".to_string());
                        }
                    }
                    if loaded.signaling_server != candidate.signaling_server {
                        push_change(format!(
                            "SignalingServer: {} -> {}",
                            loaded.signaling_server, candidate.signaling_server
                        ));
                    }
                    if loaded.relay_server != candidate.relay_server {
                        push_change(format!(
                            "RelayServer: {} -> {}",
                            loaded.relay_server, candidate.relay_server
                        ));
                    }
                    if loaded.owner_pubkey != candidate.owner_pubkey {
                        push_change(format!(
                            "OwnerPubkey: {} -> {}",
                            Self::format_owner_pubkey_label(loaded.owner_pubkey.as_deref()),
                            Self::format_owner_pubkey_label(candidate.owner_pubkey.as_deref()),
                        ));
                    }
                    matched_paths.push(ini_path);
                }
            }
            if !matched_paths.is_empty() {
                targets.push(modals::ini_sync_confirm::IniSyncGameTarget {
                    game_name: game.name.clone(),
                    ini_paths: matched_paths,
                    selected: true,
                });
            }
        }

        if !targets.is_empty() {
            self.pending_ini_sync_confirm =
                Some(modals::ini_sync_confirm::PendingIniSyncConfirm {
                    reason,
                    changes,
                    patch,
                    targets,
                });
        }
    }

    pub fn queue_global_server_ini_sync(
        &mut self,
        is_signal: bool,
        old_val: &str,
        new_val: &str,
    ) {
        let old_trim = old_val.trim();
        let new_trim = new_val.trim();
        if new_trim.is_empty() || old_trim.eq_ignore_ascii_case(new_trim) {
            return;
        }
        let patch = if is_signal {
            modals::ini_sync_confirm::IniDisruptivePatch {
                signaling_server: Some(new_trim.to_string()),
                ..Default::default()
            }
        } else {
            modals::ini_sync_confirm::IniDisruptivePatch {
                relay_server: Some(new_trim.to_string()),
                ..Default::default()
            }
        };

        let mut targets: Vec<modals::ini_sync_confirm::IniSyncGameTarget> = Vec::new();
        for game in &self.games {
            let mut matched_paths = Vec::new();
            for ini_path in osf_core::patcher::resolve_config_paths(&game.install_dir) {
                if !ini_path.is_file() {
                    continue;
                }
                if let Ok(loaded) = OsfConfig::from_file(&ini_path) {
                    let current = if is_signal {
                        loaded.signaling_server.trim()
                    } else {
                        loaded.relay_server.trim()
                    };
                    if !current.eq_ignore_ascii_case(old_trim) {
                        continue;
                    }
                    let has_room_override = self
                        .find_room_security_source(&loaded.room_code)
                        .is_some_and(|src| {
                            let ov = if is_signal {
                                src.signal_override
                            } else {
                                src.relay_override
                            };
                            ov.is_some_and(|s| !s.trim().is_empty())
                        });
                    if has_room_override {
                        continue;
                    }
                    let mut candidate = loaded.clone();
                    if patch.apply_to(&mut candidate) {
                        matched_paths.push(ini_path);
                    }
                }
            }
            if !matched_paths.is_empty() {
                targets.push(modals::ini_sync_confirm::IniSyncGameTarget {
                    game_name: game.name.clone(),
                    ini_paths: matched_paths,
                    selected: true,
                });
            }
        }

        if !targets.is_empty() {
            let (reason, change) = if is_signal {
                (
                    "Global Signaling Server changed".to_string(),
                    format!("SignalingServer: {old_trim} -> {new_trim}"),
                )
            } else {
                (
                    "Global Relay Server changed".to_string(),
                    format!("RelayServer: {old_trim} -> {new_trim}"),
                )
            };
            self.pending_ini_sync_confirm =
                Some(modals::ini_sync_confirm::PendingIniSyncConfirm {
                    reason,
                    changes: vec![change],
                    patch,
                    targets,
                });
        }
    }

    pub fn apply_pending_ini_sync_confirm(
        &mut self,
    ) -> Option<(String, modals::ini_sync_confirm::IniSyncResult)> {
        let pending = self.pending_ini_sync_confirm.take()?;
        let mut result = modals::ini_sync_confirm::IniSyncResult::default();
        for target in pending.targets.into_iter().filter(|t| t.selected) {
            let mut game_updated = false;
            for ini_path in target.ini_paths {
                if !ini_path.is_file() {
                    continue;
                }
                match OsfConfig::from_file(&ini_path) {
                    Ok(mut loaded) => {
                        if pending.patch.apply_to(&mut loaded) {
                            match loaded.save_to_file(&ini_path) {
                                Ok(()) => {
                                    result.updated_files += 1;
                                    game_updated = true;
                                }
                                Err(_) => {
                                    result.failed_files += 1;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        result.failed_files += 1;
                    }
                }
            }
            if game_updated {
                result.updated_games += 1;
            }
        }
        Some((pending.reason, result))
    }

    fn build_config_for(&self, game: &DiscoveredGame) -> OsfConfig {
        let mut cfg = OsfConfig::default();
        cfg.real_app_id = game.appid;
        cfg.game_name = game.name.clone();
        cfg.mode = MODES[self.mode_idx].1;
        cfg.room_code = self.room_code.trim().to_ascii_uppercase();
        cfg.player_name = self.player_name.trim().to_string();
        if let Some(r) = self.active_room() {
            cfg.signaling_server = r.effective_signal(&self.signal_server).trim().to_string();
            cfg.relay_server = r.effective_relay(&self.relay_server).trim().to_string();
        } else {
            cfg.signaling_server = self.signal_server.trim().to_string();
            cfg.relay_server = self.relay_server.trim().to_string();
        }
        self.populate_room_security_for_config(&mut cfg);
        cfg.auto_accept_invites = self.auto_accept_invites;
        cfg.auto_send_invites = self.auto_send_invites;
        cfg.auto_invite_delay_ms = self
            .auto_invite_delay_ms
            .min(osf_core::config::MAX_AUTO_INVITE_DELAY_MS);
        cfg.auto_invite_retry_cooldown_ms = self
            .auto_invite_retry_cooldown_ms
            .min(osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
        cfg.auto_invite_max_retries = self
            .auto_invite_max_retries
            .min(osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES);
        cfg.enable_ipv6 = self.enable_ipv6;
        cfg
    }

    pub fn patch_selected(&mut self, idx: usize) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        let mode = MODES[self.mode_idx].1;
        if self.room_code.trim().is_empty()
            && !matches!(mode, NetworkingMode::Lan | NetworkingMode::Offline)
        {
            self.create_quick_room();
        }
        let cfg = self.build_config_for(&game);
        self.request_patch_with_cfg(idx, cfg, self.experimental);
    }

    pub fn active_vlan_state(&self) -> Option<ActiveVlanState> {
        let mut selected: Option<&RoomSession> = self
            .active_room()
            .filter(|r| r.is_vlan_running() && !r.vlan_stopping && !r.is_userspace_only());
        if selected.is_none() {
            selected = self
                .rooms
                .iter()
                .find(|r| r.is_vlan_running() && !r.vlan_stopping && !r.is_userspace_only());
        }
        let room = selected?;
        let snap = room.vlan_stats.snapshot();
        let local_ip = snap.local_ip?;
        let code = room.room_code.trim();
        Some(ActiveVlanState::new(
            local_ip.to_string(),
            snap.host_ip.map(|ip| ip.to_string()),
            snap.is_host,
            (!code.is_empty()).then(|| code.to_string()),
        ))
    }

    pub fn active_vlan_context(&self) -> (HandlerTemplateVars, bool) {
        let player_name = Some(self.player_name.trim())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        if let Some(state) = self.active_vlan_state() {
            let is_host = state.is_host;
            let mut vars = state.to_template_vars();
            vars.player_name = player_name;
            return (vars, is_host);
        }
        (
            HandlerTemplateVars {
                player_name,
                ..Default::default()
            },
            false,
        )
    }

    pub fn sync_active_vlan_state(&mut self) {
        let desired = self.active_vlan_state();
        let desired_key = desired.as_ref().map(ActiveVlanState::semantic_key);
        if desired_key == self.last_published_vlan_state {
            return;
        }
        if let Some(state) = desired {
            let _ = write_active_vlan_state(&state);
            self.last_published_vlan_state = desired_key;
            self.maybe_promote_starting_vlan_status(&state);
        } else {
            let _ = clear_active_vlan_state();
            self.last_published_vlan_state = None;
        }
    }

    #[cfg(test)]
    pub fn sync_active_vlan_state_to_paths(&mut self, paths: &[PathBuf]) {
        let desired = self.active_vlan_state();
        let desired_key = desired.as_ref().map(ActiveVlanState::semantic_key);
        if desired_key == self.last_published_vlan_state {
            return;
        }
        if let Some(state) = desired {
            let _ = write_active_vlan_state_to_paths(&state, paths);
            self.last_published_vlan_state = desired_key;
            self.maybe_promote_starting_vlan_status(&state);
        } else {
            let _ = clear_active_vlan_state_at_paths(paths);
            self.last_published_vlan_state = None;
        }
    }

    fn maybe_promote_starting_vlan_status(&mut self, state: &ActiveVlanState) {
        if self.status_line.starts_with("STARTING VIRTUAL LAN")
            || self.status_line.starts_with("STARTING FILE SHARE")
        {
            let room = state.room_code.as_deref().unwrap_or("VLAN");
            self.set_status(format!("VIRTUAL LAN UP ({room} — {})", state.local_vlan_ip));
        }
    }

    fn ensure_inspector_worker(&mut self) -> &Sender<InspectorRequest> {
        if self.inspector_req_tx.is_none() {
            let (req_tx, req_rx) = mpsc::channel::<InspectorRequest>();
            let tx = self.tx.clone();
            let _ = std::thread::Builder::new()
                .name("osf-inspector".to_string())
                .spawn(move || {
                    while let Ok(mut req) = req_rx.recv() {
                        // Coalesce: skip superseded requests queued while scanning.
                        while let Ok(newer) = req_rx.try_recv() {
                            req = newer;
                        }
                        let game = req.game;
                        let steam_libs = find_steam_api_libraries(&game.install_dir);
                        let eos_libs = find_eos_sdk_libraries(&game.install_dir);
                        let warnings = scan_pre_patch_warnings(&game.install_dir);
                        let active_cfg =
                            resolve_config_paths_from_libs(&game.install_dir, &steam_libs)
                                .into_iter()
                                .find(|p| p.is_file())
                                .and_then(|p| OsfConfig::from_file(&p).ok());
                        let cloud_dirs = if game.appid > 0 {
                            find_steam_cloud_save_dirs(game.appid)
                        } else {
                            Vec::new()
                        };
                        let local_handler_path = discover_handler_for_game(
                            game.appid,
                            game.external_id.as_deref(),
                            &game.install_dir,
                        );
                        let applied_handler_manifest =
                            read_applied_handler_manifest(&game.install_dir);
                        let patch_health =
                            inspect_patch_health_with_libs(&game.install_dir, &steam_libs);
                        let cache = GameInspectorCache {
                            idx: req.idx,
                            steam_libs,
                            eos_libs,
                            warnings,
                            active_cfg,
                            cloud_dirs,
                            local_handler_path,
                            applied_handler_manifest,
                            patch_health,
                        };
                        if tx
                            .send(WorkerEvent::InspectorReady {
                                gen: req.gen,
                                cache,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            self.inspector_req_tx = Some(req_tx);
        }
        self.inspector_req_tx.as_ref().unwrap()
    }

    pub fn ensure_inspector_for(&mut self, idx: usize) {
        if self.inspector_cache.as_ref().is_some_and(|c| c.idx == idx)
            || self.inspector_in_flight_idx == Some(idx)
        {
            return;
        }
        self.refresh_inspector(idx);
    }

    pub fn refresh_inspector(&mut self, idx: usize) {
        let Some(game) = self.games.get(idx).cloned() else {
            self.inspector_cache = None;
            self.inspector_in_flight_idx = None;
            return;
        };
        self.inspector_gen = self.inspector_gen.wrapping_add(1);
        let gen = self.inspector_gen;
        self.inspector_cache = None;
        self.inspector_in_flight_idx = Some(idx);
        let req = InspectorRequest { gen, idx, game };
        let req_tx = self.ensure_inspector_worker().clone();
        let _ = req_tx.send(req);
    }

    pub fn maybe_fetch_steam_mp(&mut self, appid: u32) {
        if appid == 0 || self.steam_mp_cache.contains_key(&appid) {
            return;
        }
        self.steam_mp_cache.insert(appid, None);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let info = fetch_steam_multiplayer_info(appid);
            let _ = tx.send(WorkerEvent::SteamMpInfo(appid, info));
        });
    }

    pub fn request_patch_with_cfg(
        &mut self,
        idx: usize,
        mut cfg: OsfConfig,
        mut experimental: bool,
    ) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        let mut warnings = scan_pre_patch_warnings(&game.install_dir);
        let mut pending_handler: Option<(LoadedHandler, HandlerPlan)> = None;

        if let Some(hpath) =
            discover_handler_for_game(game.appid, game.external_id.as_deref(), &game.install_dir)
        {
            match load_handler(&hpath).and_then(|loaded| {
                let plan = preview_handler_plan(&loaded, &game.install_dir)?;
                Ok((loaded, plan))
            }) {
                Ok((loaded, plan)) => {
                    if let Some(reason) = Self::patch_unavailable_reason(&game, pending_handler.is_some()) {
            self.set_status(format!("CANNOT PATCH {}: {reason}", game.name));
            return;
        }

        if cfg.mode != NetworkingMode::Offline {
                        if let Err(err) = apply_handler_networking_defaults(
                            &loaded.handler,
                            &mut cfg,
                            &mut experimental,
                        ) {
                            self.set_status(format!("HANDLER CONFIG ERR: {err}"));
                            return;
                        }
                    }
                    let dir_file_count: usize = plan.dir_copies.iter().map(|d| d.file_count).sum();
                    let proc_count = plan.companion_processes.len();
                    warnings.push(PrePatchWarning {
                        kind: PrePatchWarningKind::UnverifiedHandler,
                        label: "UNVERIFIED HANDLER".to_string(),
                        detail: format!(
                            "Local user-supplied handler '{}' (SHA-256: {}) will copy {} file(s), {} dir file(s), edit {} config(s), and configure {} companion process(es). Review before applying.",
                            plan.display_name,
                            &plan.sha256[..16],
                            plan.file_copies.len(),
                            dir_file_count,
                            plan.config_tweaks.len(),
                            proc_count,
                        ),
                        matched_path: hpath,
                    });
                    pending_handler = Some((loaded, plan));
                }
                Err(err) => {
                    self.set_status(format!("HANDLER ERR ({}): {err}", game.name));
                    return;
                }
            }
        }

        if let Some(reason) = Self::patch_unavailable_reason(&game, pending_handler.is_some()) {
            self.set_status(format!("CANNOT PATCH {}: {reason}", game.name));
            return;
        }

        if cfg.mode != NetworkingMode::Offline {
            if let Some(Some(info)) = self.steam_mp_cache.get(&game.appid) {
                if info.is_singleplayer_only {
                    warnings.push(PrePatchWarning {
                        kind: PrePatchWarningKind::SinglePlayerOnly,
                        label: "SOLO".to_string(),
                        detail: "Single-player game detected on Steam; networking will be unused unless patched in offline mode.".to_string(),
                        matched_path: game.install_dir.clone(),
                    });
                }
            }
        }
        if warnings.is_empty() && pending_handler.is_none() {
            self.patch_game_with_cfg(idx, cfg, experimental, None);
        } else {
            let labels: Vec<&str> = warnings.iter().map(|w| w.label.as_str()).collect();
            self.set_status(format!(
                "PRE-PATCH WARNING ({}): {}",
                game.name,
                labels.join(", ")
            ));
            self.pending_patch_confirm = Some(PendingPatchConfirm {
                idx,
                cfg,
                experimental,
                warnings,
                handler: pending_handler,
            });
        }
    }

    fn apply_steam_wrapper_patch(
        &mut self,
        idx: usize,
        game: &DiscoveredGame,
        wrapper: &Path,
        cfg: &OsfConfig,
        handler: Option<(LoadedHandler, HandlerPlan)>,
    ) -> Result<String, String> {
        let (vlan_vars, _) = self.active_vlan_context();
        let outcome = apply_patch(&game.install_dir, Some(wrapper), cfg)
            .map_err(|e| format!("ERR PATCHING {}: {e}", game.name))?;
        let handler_note = if let Some((loaded, plan)) = handler {
            match apply_handler_with_plan(&loaded, &game.install_dir, &vlan_vars, &plan) {
                Ok(h_out) => format!(
                    " + HANDLER ({} files, {} dir files, {} tweaks, {} companions)",
                    h_out.copied_files.len(),
                    h_out.copied_dir_files.len(),
                    h_out.tweaked_files.len(),
                    h_out.companion_processes.len()
                ),
                Err(err) => {
                    let st = inspect_patch_health(&game.install_dir).state;
                    self.games[idx].patch_state = st;
                    self.games[idx].is_patched = st == PatchState::Patched;
                    if self.selected_game == Some(idx) {
                        self.refresh_inspector(idx);
                    }
                    return Err(format!("PATCHED BUT HANDLER ERR ({}): {err}", game.name));
                }
            }
        } else {
            String::new()
        };
        self.games[idx].patch_state = PatchState::Patched;
        self.games[idx].is_patched = true;
        if self.selected_game == Some(idx) {
            self.refresh_inspector(idx);
        }
        Ok(format!(
            "PATCHED {} -> {}{handler_note}",
            game.name,
            outcome.config_path.display()
        ))
    }

    pub fn patch_game_with_cfg(
        &mut self,
        idx: usize,
        cfg: OsfConfig,
        experimental: bool,
        handler: Option<(LoadedHandler, HandlerPlan)>,
    ) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        let (vlan_vars, _) = self.active_vlan_context();
        if !game.has_steam_api {
            if let Some((loaded, plan)) = handler {
                match apply_handler_only_patch(&game.install_dir, &cfg, &loaded, &vlan_vars, &plan)
                {
                    Ok((cfg_path, h_out)) => {
                        self.games[idx].patch_state = PatchState::Patched;
                        self.games[idx].is_patched = true;
                        if self.selected_game == Some(idx) {
                            self.refresh_inspector(idx);
                        }
                        self.set_status(format!(
                            "PATCHED {} (HANDLER ONLY) -> {} ({} files, {} dir files, {} tweaks, {} companions)",
                            game.name,
                            cfg_path.display(),
                            h_out.copied_files.len(),
                            h_out.copied_dir_files.len(),
                            h_out.tweaked_files.len(),
                            h_out.companion_processes.len()
                        ));
                    }
                    Err(e) => {
                        self.set_status(format!("ERR PATCHING {}: {e}", game.name));
                    }
                }
            } else if let Some(reason) = Self::patch_unavailable_reason(&game, false) {
                self.set_status(format!("CANNOT PATCH {}: {reason}", game.name));
            }
            return;
        }
        if let Some(wrapper) = discover_wrapper(&game.install_dir, experimental) {
            match self.apply_steam_wrapper_patch(idx, &game, &wrapper, &cfg, handler) {
                Ok(msg) | Err(msg) => self.set_status(msg),
            }
            return;
        }

        let dll_name = expected_wrapper_dll_name(&game.install_dir);
        let variant = if experimental { "experimental" } else { "regular" };
        let Some(target_asset) = asset_name_for_wrapper(&dll_name, experimental) else {
            self.set_status(format!("ERR: {dll_name} NOT FOUND ({variant})"));
            return;
        };
        self.open_wrapper_download_modal_for(PendingWrapperPatch {
            game_name: game.name,
            install_dir: game.install_dir,
            cfg,
            experimental,
            handler,
            target_asset,
        });
    }

    pub fn open_custom_patch(&mut self, idx: usize) {
        let Some(game) = self.games.get(idx) else {
            return;
        };
        let has_local_handler =
            discover_handler_for_game(game.appid, game.external_id.as_deref(), &game.install_dir)
                .is_some();
        if let Some(reason) = Self::patch_unavailable_reason(game, has_local_handler) {
            self.set_status(format!("CANNOT PATCH {}: {reason}", game.name));
            return;
        }
        let key = game.install_dir.to_string_lossy().to_string();
        self.custom_patch_game_idx = Some(idx);
        self.custom_patch_player_name = self.player_name.clone();
        self.custom_patch_room_code = self.room_code.clone();
        self.custom_patch_mode_idx = self.mode_idx;
        self.custom_patch_signal_server = self
            .active_room()
            .map(|r| r.effective_signal(&self.signal_server).to_string())
            .unwrap_or_else(|| self.signal_server.clone());
        self.custom_patch_relay_server = self
            .active_room()
            .map(|r| r.effective_relay(&self.relay_server).to_string())
            .unwrap_or_else(|| self.relay_server.clone());
        self.custom_patch_experimental = self.experimental;
        self.custom_patch_auto_accept_invites = self.auto_accept_invites;
        self.custom_patch_auto_send_invites = self.auto_send_invites;
        let existing_cfg = self
            .inspector_cache
            .as_ref()
            .filter(|c| c.idx == idx)
            .and_then(|c| c.active_cfg.as_ref());
        self.custom_patch_auto_invite_delay_ms = existing_cfg
            .map(|c| c.auto_invite_delay_ms)
            .unwrap_or(self.auto_invite_delay_ms);
        self.custom_patch_auto_invite_retry_cooldown_ms = existing_cfg
            .map(|c| c.auto_invite_retry_cooldown_ms)
            .unwrap_or(self.auto_invite_retry_cooldown_ms);
        self.custom_patch_auto_invite_max_retries = existing_cfg
            .map(|c| c.auto_invite_max_retries)
            .unwrap_or(self.auto_invite_max_retries);
        self.custom_patch_launch_exe = self
            .launch_overrides
            .get(&key)
            .cloned()
            .unwrap_or_default();
        self.custom_patch_open = true;
    }

    pub fn launch_selected(&mut self, idx: usize) {
        self.launch_selected_inner(idx, false);
    }

    pub fn launch_selected_inner(&mut self, idx: usize, skip_vlan_gate: bool) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        #[cfg(not(target_os = "windows"))]
        {
            let is_native = find_steam_api_libraries(&game.install_dir)
                .iter()
                .any(|p| p.file_name().and_then(|n| n.to_str()) == Some("libsteam_api.so"));
            if !is_native {
                self.linux_launch_game_idx = Some(idx);
                self.linux_launch_open = true;
                return;
            }
        }
        let key = game.install_dir.to_string_lossy().to_string();
        let handler_manifest = read_applied_handler_manifest(&game.install_dir);
        if !skip_vlan_gate
            && self.active_vlan_state().is_none()
            && handler_manifest
                .as_ref()
                .is_some_and(manifest_requires_vlan)
        {
            self.vlan_required_game_idx = Some(idx);
            self.vlan_required_open = true;
            return;
        }
        let (vlan_vars, is_host) = self.active_vlan_context();

        if let Some(ref m) = handler_manifest {
            let uses_any_tokens = !m.dynamic_config_tweaks.is_empty()
                || args_use_dynamic_tokens(&m.launch_args)
                || m.companion_processes
                    .iter()
                    .any(|cp| args_use_dynamic_tokens(&cp.args));
            if !m.dynamic_config_tweaks.is_empty() && !vlan_vars.is_empty() {
                match refresh_dynamic_handler_tweaks(&game.install_dir, &vlan_vars) {
                    Ok(updated) => {
                        if !updated.is_empty() {
                            self.console_log.push(format!(
                                "UPDATED {} DYNAMIC HANDLER CONFIG(S) WITH ACTIVE VLAN IPS",
                                updated.len()
                            ));
                        }
                    }
                    Err(err) => {
                        self.set_status(format!(
                            "ERR REFRESHING HANDLER CONFIGS FOR {}: {err}",
                            game.name
                        ));
                        return;
                    }
                }
            } else if uses_any_tokens && vlan_vars.is_empty() {
                self.console_log.push(format!(
                    "NOTE: {} handler uses VLAN IP tokens — start Virtual LAN to auto-bind IPs",
                    game.name
                ));
            }
        }

        let mut started_companions = if let Some(ref m) = handler_manifest {
            if m.companion_processes.is_empty() {
                Vec::new()
            } else {
                let cmds = match resolve_companion_commands(
                    &game.install_dir,
                    &m.companion_processes,
                    is_host,
                    &vlan_vars,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        self.set_status(format!(
                            "ERR RESOLVING COMPANION FOR {}: {err}",
                            game.name
                        ));
                        return;
                    }
                };
                match spawn_companion_processes(&cmds) {
                    Ok(procs) => procs,
                    Err(err) => {
                        self.set_status(format!(
                            "ERR STARTING COMPANION FOR {}: {err}",
                            game.name
                        ));
                        return;
                    }
                }
            }
        } else {
            Vec::new()
        };

        let override_exe = self
            .launch_overrides
            .get(&key)
            .map(PathBuf::from)
            .filter(|p| p.is_file());
        let handler_exe = handler_manifest
            .as_ref()
            .and_then(|m| m.launch_exe.as_ref())
            .and_then(|rel| {
                resolve_safe_dest(&game.install_dir, &rel.to_string_lossy())
                    .ok()
                    .map(|(_, full)| full)
            })
            .filter(|p| p.is_file());
        let manifest_exe = game.launch_exe.clone().filter(|p| p.is_file());
        let exe = override_exe
            .or(handler_exe)
            .or(manifest_exe)
            .or_else(|| detect_launch_exe(&game.install_dir, &game.name));
        let Some(exe) = exe else {
            let _ = terminate_companions(&mut started_companions);
            self.set_status(format!("ERR: NO LAUNCH .EXE FOUND IN {}", game.name));
            return;
        };
        let mut cmd = std::process::Command::new(&exe);
        if let Some(parent) = exe.parent() {
            cmd.current_dir(parent);
        }
        if let Some(ref m) = handler_manifest {
            if !m.launch_args.is_empty() {
                let resolved_args = resolve_launch_args(&m.launch_args, &vlan_vars);
                cmd.args(&resolved_args);
            }
        }
        match cmd.spawn() {
            Ok(mut child) => {
                let name = exe
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("game.exe");
                let comp_count = started_companions.len();
                if comp_count > 0 {
                    self.active_companion_groups
                        .retain(|grp| grp.lock().is_ok_and(|g| !g.is_empty()));
                    let comp_arc = Arc::new(std::sync::Mutex::new(started_companions));
                    self.active_companion_groups.push(Arc::clone(&comp_arc));
                    let tx = self.tx.clone();
                    let gname = game.name.clone();
                    std::thread::spawn(move || {
                        let _ = child.wait();
                        let stopped = comp_arc
                            .lock()
                            .map(|mut g| terminate_companions(&mut g))
                            .unwrap_or(0);
                        let _ = tx.send(WorkerEvent::GameExited {
                            game_name: gname,
                            stopped_companions: stopped,
                        });
                    });
                    self.set_status(format!(
                        "LAUNCHED {} ({name}) + {comp_count} COMPANION(S)",
                        game.name
                    ));
                } else {
                    self.set_status(format!("LAUNCHED {} ({name})", game.name));
                }
            }
            Err(e) => {
                let _ = terminate_companions(&mut started_companions);
                self.set_status(format!("ERR LAUNCHING {}: {e}", game.name));
            }
        }
    }

    fn format_unpatch_summary(
        game_name: &str,
        outcome: &osf_core::patcher::UnpatchOutcome,
    ) -> String {
        let kept_newer = outcome
            .skipped_restores
            .iter()
            .filter(|s| s.reason == SkippedRestoreReason::ReplacedByNewerBinary)
            .count();
        let kept_orig = outcome
            .skipped_restores
            .iter()
            .filter(|s| s.reason == SkippedRestoreReason::AlreadyMatchesOriginal)
            .count();
        let skipped_missing = outcome
            .skipped_restores
            .iter()
            .filter(|s| s.reason == SkippedRestoreReason::TargetMissingOrPlatformSwitched)
            .count();
        let mut details = Vec::new();
        if !outcome.restored_files.is_empty() {
            details.push(format!("{} RESTORED", outcome.restored_files.len()));
        }
        if kept_newer > 0 {
            details.push(format!("{kept_newer} NEWER DLL(S) KEPT"));
        }
        if kept_orig > 0 {
            details.push(format!("{kept_orig} ALREADY ORIGINAL"));
        }
        if skipped_missing > 0 {
            details.push(format!("{skipped_missing} MISSING/PLATFORM-CHANGED SKIPPED"));
        }
        if outcome.cleaned_orphaned_only && !outcome.removed_artifacts.is_empty() {
            details.push(format!("{} ARTIFACT(S) CLEANED", outcome.removed_artifacts.len()));
        }
        let head = if outcome.cleaned_orphaned_only || (outcome.restored_files.is_empty() && !outcome.skipped_restores.is_empty()) {
            format!("CLEANED {game_name}")
        } else {
            format!("UNPATCHED {game_name}")
        };
        let suffix = if details.is_empty() {
            String::new()
        } else {
            format!(" ({})", details.join(", "))
        };
        if !outcome.live_wrapper_without_backup.is_empty() {
            format!("{head}{suffix} — RUN STEAM VERIFY TO RESTORE ORIGINAL DLL")
        } else {
            format!("{head}{suffix}")
        }
    }

    pub fn unpatch_selected(&mut self, idx: usize) {
        let Some(game) = self.games.get(idx).cloned() else {
            return;
        };
        match remove_patch_smart(&game.install_dir) {
            Ok(outcome) => {
                let st = inspect_patch_health(&game.install_dir).state;
                self.games[idx].patch_state = st;
                self.games[idx].is_patched = st == PatchState::Patched;
                if self.selected_game == Some(idx) {
                    self.refresh_inspector(idx);
                }
                let msg = Self::format_unpatch_summary(&game.name, &outcome);
                self.set_status(msg);
            }
            Err(e) => {
                self.set_status(format!("ERR UNPATCHING {}: {e}", game.name));
            }
        }
    }

    pub fn unpatch_all_patched(&mut self) {
        let patched_indices: Vec<usize> = self
            .games
            .iter()
            .enumerate()
            .filter_map(|(i, g)| if g.has_osf_artifacts() { Some(i) } else { None })
            .collect();
        if patched_indices.is_empty() {
            self.set_status("NO PATCHED GAMES TO REVERT");
            return;
        }
        let total = patched_indices.len();
        let mut reverted = 0usize;
        let mut failed = 0usize;
        let mut selected_affected = false;
        for idx in patched_indices {
            let game = self.games[idx].clone();
            match remove_patch_smart(&game.install_dir) {
                Ok(outcome) => {
                    let st = inspect_patch_health(&game.install_dir).state;
                    self.games[idx].patch_state = st;
                    self.games[idx].is_patched = st == PatchState::Patched;
                    reverted += 1;
                    if self.selected_game == Some(idx) {
                        selected_affected = true;
                    }
                    self.console_log
                        .push(Self::format_unpatch_summary(&game.name, &outcome));
                }
                Err(e) => {
                    failed += 1;
                    self.console_log
                        .push(format!("ERR UNPATCHING {}: {e}", game.name));
                }
            }
        }
        if selected_affected {
            if let Some(sel) = self.selected_game {
                self.refresh_inspector(sel);
            }
        }
        if failed == 0 {
            self.set_status(format!("REVERTED ALL {reverted} GAME(S)"));
        } else {
            self.set_status(format!(
                "REVERTED {reverted}/{total} GAME(S) ({failed} ERROR(S) — SEE CONSOLE)"
            ));
        }
    }

    pub fn poll_delayed_tasks(&mut self, now: Instant) {
        if self
            .vlan_service_delayed_refresh_at
            .is_some_and(|at| now >= at)
        {
            self.vlan_service_delayed_refresh_at = None;
            self.refresh_vlan_service_status();
        }
    }

    fn poll_worker(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::UpdateCheckDone { manual, result } => match result {
                    Ok(Some(info)) => {
                        let msg = format!("UPDATE AVAILABLE: v{}", info.version);
                        self.update_status_msg = Some(msg.clone());
                        self.available_update = Some(info);
                        self.update_banner_dismissed = false;
                        if manual {
                            self.set_status(msg);
                        }
                    }
                    Ok(None) => {
                        self.available_update = None;
                        if manual {
                            let msg = format!("UP TO DATE (v{})", current_version());
                            self.update_status_msg = Some(msg.clone());
                            self.set_status(msg);
                        }
                    }
                    Err(e) => {
                        if manual {
                            let msg = format!("UPDATE CHECK ERR: {e}");
                            self.update_status_msg = Some(msg.clone());
                            self.set_status(msg);
                        }
                    }
                },
                WorkerEvent::UpdateApplyDone(result) => match result {
                    Ok(outcome) => {
                        self.update_status_msg =
                            Some(format!("UPDATED TO v{} — RESTARTING...", outcome.version));
                        self.set_status(format!(
                            "UPDATED TO v{} ({} file(s)) — RESTARTING...",
                            outcome.version,
                            outcome.updated_files.len()
                        ));
                        self.update_pending_relaunch = Some(outcome.relaunch_exe);
                    }
                    Err(e) => {
                        let msg = format!("UPDATE ERR: {e}");
                        self.update_status_msg = Some(msg.clone());
                        self.set_status(msg);
                    }
                },
                WorkerEvent::WrappersSynced(Ok(report)) => {
                    self.refresh_wrapper_availability();
                    if !report.updated.is_empty() {
                        self.set_status(format!(
                            "WRAPPERS UPDATED: {}",
                            report.updated.join(", ")
                        ));
                    } else if !report.errors.is_empty() {
                        self.set_status(format!(
                            "WRAPPER CHECK ERR: {}",
                            report.errors.join("; ")
                        ));
                    } else if report.used_manifest {
                        self.console_log.push("WRAPPERS UP TO DATE (SHA-256 VERIFIED)".to_string());
                    }
                }
                WorkerEvent::WrappersSynced(Err(e)) => {
                    self.refresh_wrapper_availability();
                    self.console_log.push(format!("WRAPPER SYNC SKIPPED: {e}"));
                }
                WorkerEvent::WrapperDownloadDone { dest, result } => {
                    self.refresh_wrapper_availability();
                    match result {
                    Ok(report) => {
                        let mut lines = vec![format!("DESTINATION: {}", dest.display())];
                        if !report.updated.is_empty() {
                            lines.push(format!("DOWNLOADED: {}", report.updated.join(", ")));
                        }
                        if !report.up_to_date.is_empty() {
                            lines.push(format!("UP TO DATE: {}", report.up_to_date.join(", ")));
                        }
                        if !report.skipped.is_empty() {
                            lines.push(format!("SKIPPED: {}", report.skipped.join(", ")));
                        }
                        if !report.errors.is_empty() {
                            lines.push(format!("ERRORS: {}", report.errors.join("\n")));
                        }
                        self.wrapper_dl_last_result = Some(lines.join("\n"));
                        if !report.errors.is_empty() {
                            self.set_status(format!("WRAPPER DOWNLOAD ERR: {}", report.errors.join("; ")));
                        } else if let Some(pending) = self.pending_patch_after_wrapper_dl.take() {
                            let live_idx = self
                                .games
                                .iter()
                                .position(|g| g.install_dir == pending.install_dir);
                            let wrapper = discover_wrapper(&pending.install_dir, pending.experimental)
                                .or_else(|| {
                                    discover_wrapper_with_cache(
                                        None,
                                        None,
                                        Some(&dest),
                                        &pending.install_dir,
                                        pending.experimental,
                                    )
                                });
                            match (live_idx, wrapper) {
                                (Some(idx), Some(wrapper_path)) => {
                                    let game = self.games[idx].clone();
                                    match self.apply_steam_wrapper_patch(
                                        idx,
                                        &game,
                                        &wrapper_path,
                                        &pending.cfg,
                                        pending.handler,
                                    ) {
                                        Ok(msg) => {
                                            self.wrapper_dl_open = false;
                                            self.wrapper_dl_reason = None;
                                            self.set_status(format!(
                                                "DOWNLOADED {} & {msg}",
                                                pending.target_asset
                                            ));
                                        }
                                        Err(err) => {
                                            lines.push(format!("PATCH FAILED: {err}"));
                                            self.wrapper_dl_last_result = Some(lines.join("\n"));
                                            self.set_status(err);
                                        }
                                    }
                                }
                                (None, _) => {
                                    self.wrapper_dl_open = false;
                                    self.wrapper_dl_reason = None;
                                    self.set_status(format!(
                                        "WRAPPERS READY IN {} (GAME '{}' NO LONGER IN LIST)",
                                        dest.display(),
                                        pending.game_name
                                    ));
                                }
                                (_, None) => {
                                    lines.push(format!(
                                        "NOTE: Required wrapper '{}' was not found in {}. Select it and click [DOWNLOAD & PATCH].",
                                        pending.target_asset,
                                        dest.display()
                                    ));
                                    self.wrapper_dl_last_result = Some(lines.join("\n"));
                                    self.set_status(format!(
                                        "WRAPPER '{}' STILL MISSING — SELECT IT & CLICK [DOWNLOAD & PATCH]",
                                        pending.target_asset
                                    ));
                                    self.pending_patch_after_wrapper_dl = Some(pending);
                                }
                            }
                        } else if report.updated.is_empty() && report.up_to_date.is_empty() {
                            self.set_status("NO WRAPPERS DOWNLOADED (CHECK REPO/RELEASE)");
                        } else {
                            self.set_status(format!("WRAPPERS READY IN {}", dest.display()));
                        }
                    }
                    Err(e) => {
                        self.wrapper_dl_last_result = Some(format!("DOWNLOAD FAILED: {e}"));
                        self.set_status(format!("WRAPPER DOWNLOAD ERR: {e}"));
                    }
                    }
                }
                WorkerEvent::CompatDbLoaded(db) => {
                    self.compat_db = db;
                }
                WorkerEvent::SteamMpInfo(appid, info) => {
                    if let Some(ref i) = info {
                        if i.is_singleplayer_only {
                            self.console_log
                                .push(format!("STEAM APP {appid}: SINGLE-PLAYER ONLY"));
                        }
                    }
                    self.steam_mp_cache.insert(appid, info);
                }
                WorkerEvent::InspectorReady { gen, cache } => {
                    if gen == self.inspector_gen {
                        self.inspector_in_flight_idx = None;
                        if let Some(g) = self.games.get_mut(cache.idx) {
                            g.patch_state = cache.patch_health.state;
                            g.is_patched = cache.patch_health.state == PatchState::Patched;
                        }
                        if self.selected_game == Some(cache.idx) {
                            self.inspector_cache = Some(cache);
                        }
                    }
                }
                WorkerEvent::VlanEventReceived {
                    room_id,
                    vlan_gen,
                    event,
                } => {
                    if self
                        .room_by_id(&room_id)
                        .is_none_or(|r| r.vlan_gen != vlan_gen || r.vlan_stopping)
                    {
                        continue;
                    }
                    match event {
                    VlanEvent::OwnershipVerified {
                        verified_by_peer_id,
                        ..
                    } => {
                        self.console_log.push(format!(
                            "[{room_id}] ROOM OWNERSHIP VERIFIED ({verified_by_peer_id})"
                        ));
                    }
                    VlanEvent::OwnershipMismatch { reason, .. } => {
                        self.set_status(format!(
                            "ROOM OWNERSHIP MISMATCH ({room_id}): {reason}"
                        ));
                    }
                    VlanEvent::PeerPendingApproval(info) => {
                        let display_name =
                            self.resolve_peer_display_name(&info.pubkey_hex, &info.name);
                        let room_label = self
                            .room_by_id(&room_id)
                            .map(|r| r.label.clone())
                            .unwrap_or_else(|| room_id.clone());
                        self.set_status(format!(
                            "APPROVAL NEEDED ({}): {} ({})",
                            room_id, display_name, info.fingerprint
                        ));
                        self.maybe_notify_background_event(
                            self.notify_peer_approvals,
                            false,
                            "Peer Approval Needed",
                            &format!(
                                "{display_name} ({}) wants to join {room_label}",
                                info.fingerprint
                            ),
                        );
                    }
                    VlanEvent::PeerApproved {
                        peer_id,
                        name,
                        pubkey_hex,
                        ..
                    } => {
                        if !pubkey_hex.is_empty()
                            && !pubkey_hex.eq_ignore_ascii_case(&self.local_pubkey_hex)
                        {
                            if let Ok(pk) = osf_vlan::parse_pubkey_hex(&pubkey_hex) {
                                let canonical_hex = hex::encode(pk);
                                let mut saved_id_to_update = None;
                                let mut added_entry = None;
                                if let Some(room) = self.room_by_id_mut(&room_id) {
                                    if room.vlan_stats.can_approve.load(Ordering::Relaxed)
                                        && !room
                                            .approved_pubkeys
                                            .iter()
                                            .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
                                    {
                                        let label = if name.trim().is_empty() {
                                            if peer_id.trim().is_empty() {
                                                osf_vlan::pubkey_fingerprint(&pk)
                                            } else {
                                                peer_id
                                            }
                                        } else {
                                            name.trim().to_string()
                                        };
                                        let entry = AllowedPeerEntry {
                                            label,
                                            pubkey_hex: canonical_hex.clone(),
                                        };
                                        room.approved_pubkeys.push(entry.clone());
                                        saved_id_to_update = room.saved_room_id.clone();
                                        added_entry = Some(entry);
                                    }
                                }
                                if let (Some(sid), Some(entry)) = (saved_id_to_update, added_entry) {
                                    if let Some(saved) =
                                        self.saved_rooms.iter_mut().find(|s| s.id == sid)
                                    {
                                        if !saved
                                            .approved_pubkeys
                                            .iter()
                                            .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical_hex))
                                        {
                                            saved.approved_pubkeys.push(entry);
                                        }
                                    }
                                    self.save_profile();
                                }
                            }
                        }
                    }
                    VlanEvent::PeerAuthFailed { peer_id, reason } => {
                        self.set_status(format!("VLAN AUTH REJECTED ({peer_id}): {reason}"));
                    }
                    VlanEvent::PeerSessionEstablished { peer_id, .. } => {
                        self.console_log
                            .push(format!("[{room_id}] E2EE SESSION READY: {peer_id}"));
                    }
                    _ => {}
                }
                }
                WorkerEvent::VlanStopped {
                    room_id,
                    vlan_gen,
                    userspace_only: stopped_userspace,
                    result,
                } => {
                    if self
                        .room_by_id(&room_id)
                        .is_none_or(|r| r.vlan_gen != vlan_gen)
                    {
                        continue;
                    }
                    let mut was_userspace = stopped_userspace;
                    let mut restart_userspace: Option<bool> = None;
                    let mut scheduled_retry: Option<Duration> = None;
                    let mut mismatch_alert = false;
                    let can_retry_priv =
                        self.vlan_service_status.can_start_vlan() || has_tun_privileges();
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        was_userspace = was_userspace || room.is_userspace_only();
                        room.vlan_stopping = false;
                        restart_userspace = room.vlan_restart_pending.take();
                        room.stop_transfer_listener();
                        room.userspace_net = None;
                        room.vlan_stop = None;
                        room.vlan_ctrl_tx = None;
                        room.vlan_stats
                            .userspace_only
                            .store(false, Ordering::Relaxed);
                        if restart_userspace.is_none()
                            && !was_userspace
                            && result.is_err()
                            && room.auto_connect_on_startup
                            && !room.vlan_user_stopped
                        {
                            if room.vlan_stats.snapshot().ownership_mismatch.is_some() {
                                room.vlan_next_reconnect_at = None;
                                mismatch_alert = true;
                            } else if can_retry_priv {
                                if room
                                    .vlan_started_at
                                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(60))
                                {
                                    room.vlan_reconnect_attempts = 0;
                                }
                                let delay = crate::rooms::compute_gui_reconnect_backoff(
                                    room.vlan_reconnect_attempts,
                                );
                                room.vlan_reconnect_attempts =
                                    room.vlan_reconnect_attempts.saturating_add(1);
                                room.vlan_next_reconnect_at = Some(Instant::now() + delay);
                                scheduled_retry = Some(delay);
                            }
                        }
                    }
                    if let Some(userspace_only) = restart_userspace {
                        if userspace_only {
                            self.set_status(format!("RECONNECTING FILE SHARE ({room_id})..."));
                        } else {
                            self.set_status(format!("RECONNECTING VIRTUAL LAN ({room_id})..."));
                        }
                        self.start_transport_session_for(&room_id, userspace_only);
                    } else {
                        match (was_userspace, result) {
                            (true, Ok(())) => {
                                self.set_status(format!("FILE SHARE (NO TUN) STOPPED ({room_id})"))
                            }
                            (false, Ok(())) => {
                                self.set_status(format!("VIRTUAL LAN STOPPED ({room_id})"))
                            }
                            (_, Err(err)) => {
                                if let Some(delay) = scheduled_retry {
                                    self.set_status(format!(
                                        "VLAN ERROR ({room_id}): {err} — RECONNECTING IN {}s",
                                        delay.as_secs()
                                    ));
                                } else if mismatch_alert {
                                    self.set_status(format!(
                                        "VLAN BLOCKED ({room_id}): OWNERSHIP MISMATCH — AUTO-RECONNECT PAUSED"
                                    ));
                                    if !self.window_visible {
                                        self.unread_alert_count =
                                            self.unread_alert_count.saturating_add(1);
                                        if self.desktop_notifications {
                                            self.tray.show_notification(
                                                "OpenSpaceFix Security Alert",
                                                &format!(
                                                    "Room {room_id}: ownership mismatch — auto-reconnect paused."
                                                ),
                                            );
                                        }
                                    }
                                } else {
                                    self.set_status(format!("VLAN ERROR ({room_id}): {err}"));
                                }
                            }
                        }
                    }
                    if !was_userspace && restart_userspace.is_none() {
                        self.sync_active_vlan_state();
                        // Refresh status now and again after the 5s idle auto-shutdown window.
                        self.refresh_vlan_service_status();
                        self.vlan_service_delayed_refresh_at =
                            Some(Instant::now() + Duration::from_secs(6));
                    }
                }
                WorkerEvent::UserspaceNetReady {
                    room_id,
                    vlan_gen,
                    net,
                } => {
                    let ip = net.local_ip();
                    let stop = Arc::new(AtomicBool::new(false));
                    let should_spawn = if let Some(room) = self.room_by_id_mut(&room_id) {
                        if room.vlan_gen == vlan_gen
                            && !room.vlan_stopping
                            && room.vlan_stop.is_some()
                        {
                            room.stop_transfer_listener();
                            room.userspace_net = Some(Arc::clone(&net));
                            room.transfer_listener_ip = Some(ip);
                            room.transfer_listener_stop = Some(Arc::clone(&stop));
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if should_spawn {
                        if self.status_line.starts_with("STARTING FILE SHARE") {
                            self.set_status(format!("FILE SHARE UP (NO TUN — {ip})"));
                        }
                        let room_code = self
                            .room_by_id(&room_id)
                            .map(|r| r.room_code.clone())
                            .unwrap_or_default();
                        Self::spawn_transfer_listener_thread(
                            self.tx.clone(),
                            room_id,
                            room_code,
                            ip,
                            stop,
                            Some(net),
                            None,
                        );
                    }
                }
                WorkerEvent::TransferIncoming { room_id, request } => {
                    let mut status_msg = None;
                    let mut auto_accept_target: Option<(String, String, bool, String, String)> =
                        None;
                    let mut notify_info: Option<(String, String)> = None;
                    if let Some(room) = self.rooms.iter_mut().find(|r| r.id == room_id) {
                        let snap = room.vlan_stats.snapshot();
                        // Strictly require cryptographically verified OSFT v2 Ed25519 sender key
                        // matching an active approved peer and its virtual_ip — NEVER fall back
                        // to request.peer_ip (prevents OSFT v1 downgrade spoofing friend identity).
                        let Some(matched) = resolve_verified_incoming_transfer_sender(
                            request.verified_pubkey_hex.as_deref(),
                            request.peer_ip,
                            &snap.approved_peers,
                        ) else {
                            let _ = request.decision_tx.send(TransferDecision::Decline {
                                reason: Some(
                                    "Unverified or unapproved room sender rejected".to_string(),
                                ),
                            });
                            status_msg = Some(format!(
                                "BLOCKED UNVERIFIED TRANSFER OFFER FROM {}",
                                request.peer_ip
                            ));
                            if let Some(msg) = status_msg {
                                self.set_status(msg);
                            }
                            continue;
                        };
                        let verified_pubkey_hex = matched.pubkey_hex.trim().to_ascii_lowercase();
                        let raw_peer_name = if !matched.name.trim().is_empty() {
                            matched.name.trim().to_string()
                        } else if request.offer.sender_name.trim().is_empty() {
                            request.peer_ip.to_string()
                        } else {
                            request.offer.sender_name.trim().to_string()
                        };
                        let peer_fingerprint = osf_vlan::parse_pubkey_hex(&verified_pubkey_hex)
                            .map(|pk| osf_vlan::pubkey_fingerprint(&pk))
                            .unwrap_or_else(|_| matched.fingerprint.clone());
                        let peer_pubkey_hex = verified_pubkey_hex.clone();
                        let peer_name = self
                            .friends
                            .iter()
                            .find(|f| {
                                !peer_pubkey_hex.is_empty()
                                    && f.pubkey_hex.eq_ignore_ascii_case(&peer_pubkey_hex)
                            })
                            .map(|f| f.nickname.trim())
                            .filter(|n| !n.is_empty())
                            .map(ToString::to_string)
                            .unwrap_or(raw_peer_name);
                        let kind = if request.offer.is_folder {
                            "FOLDER"
                        } else {
                            "FILE"
                        };
                        let sanitized_item_name = sanitize_display_text(&request.offer.item_name);
                        let mut offer = request.offer;
                        offer.item_name = sanitized_item_name.clone();
                        let sanitized_peer_name = sanitize_display_text(&peer_name);
                        let size_str = format_bytes(offer.total_bytes);
                        status_msg = Some(format!(
                            "INCOMING {kind} FROM {sanitized_peer_name} ({}): {sanitized_item_name} ({size_str})",
                            request.peer_ip,
                        ));
                        let tid = offer.transfer_id.clone();
                        let item_name = sanitized_item_name.clone();
                        let is_folder = offer.is_folder;
                        let trusted_sender = !verified_pubkey_hex.is_empty()
                            && (room.is_trusted_transfer_pubkey(&verified_pubkey_hex)
                                || self.friends.iter().any(|f| {
                                    f.trusted
                                        && f.pubkey_hex.eq_ignore_ascii_case(&verified_pubkey_hex)
                                }));
                        notify_info = Some((
                            if is_folder {
                                "Incoming Folder Transfer".to_string()
                            } else {
                                "Incoming File Transfer".to_string()
                            },
                            format!("{sanitized_peer_name}: {item_name} ({size_str})"),
                        ));
                        room.pending_incoming_transfers.push(PendingIncomingTransfer {
                            offer,
                            peer_ip: request.peer_ip,
                            peer_name: sanitized_peer_name.clone(),
                            peer_fingerprint,
                            peer_pubkey_hex,
                            decision_tx: Some(request.decision_tx),
                            cancel: request.cancel,
                            picking_save_path: InFlightFlag::new(),
                        });
                        if self.auto_accept_trusted_transfers && trusted_sender {
                            auto_accept_target = Some((
                                tid,
                                item_name,
                                is_folder,
                                kind.to_string(),
                                sanitized_peer_name,
                            ));
                        }
                    }
                    if let Some((tid, item_name, is_folder, kind, peer_name)) = auto_accept_target {
                        if let Some(dir) = self.configured_download_dir() {
                            if fs::create_dir_all(&dir).is_ok() {
                                let folder_collision = is_folder
                                    && osf_vlan::transfer::sanitize_rel_path(&item_name)
                                        .is_ok_and(|safe| dir.join(safe).exists());
                                if folder_collision {
                                    status_msg = Some(format!(
                                        "INCOMING {kind} FROM {peer_name} ({item_name}) MATCHES EXISTING FOLDER — MANUAL APPROVAL REQUIRED"
                                    ));
                                } else if let Ok(dest) =
                                    resolve_download_destination(&dir, &item_name, is_folder)
                                {
                                    if self
                                        .finalize_accept_incoming_transfer(
                                            &room_id,
                                            &tid,
                                            dest.clone(),
                                        )
                                        .is_some()
                                    {
                                        status_msg = Some(format!(
                                            "AUTO-ACCEPTED {kind} FROM {peer_name}: {item_name} -> {}",
                                            dest.display()
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(msg) = status_msg {
                        self.set_status(msg);
                    }
                    if let Some((title, body)) = notify_info {
                        self.maybe_notify_background_event(
                            self.notify_incoming_transfers,
                            false,
                            &title,
                            &body,
                        );
                    }
                }
                WorkerEvent::FilePickedForSend {
                    room_id,
                    peer_name,
                    peer_ip,
                    path,
                    is_folder,
                } => {
                    self.start_outgoing_transfer(&room_id, peer_name, peer_ip, path, is_folder);
                }
                WorkerEvent::SavePathPickedForReceive {
                    room_id,
                    transfer_id,
                    save_path,
                } => {
                    let mut accepted_name = None;
                    if let Some(save_path) = save_path {
                        accepted_name = self.finalize_accept_incoming_transfer(
                            &room_id,
                            &transfer_id,
                            save_path,
                        );
                    } else if let Some(room) = self.room_by_id_mut(&room_id) {
                        let _ = room
                            .pending_incoming_transfers
                            .iter()
                            .find(|p| p.offer.transfer_id == transfer_id);
                    }
                    if let Some(name) = accepted_name {
                        self.set_status(format!("RECEIVING {name}..."));
                    }
                }
                WorkerEvent::TransferProgress { room_id, progress } => {
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        if let Some(t) = room
                            .transfers
                            .iter_mut()
                            .find(|t| t.id == progress.transfer_id)
                        {
                            if matches!(t.status, TransferStatus::WaitingAccept) {
                                t.status = TransferStatus::InProgress;
                            }
                            t.bytes_transferred = progress.bytes_transferred;
                            t.total_bytes = progress.total_bytes;
                            t.files_completed = progress.files_completed;
                            t.total_files = progress.total_files;
                            t.current_item = progress.current_item;
                            t.bytes_per_sec = progress.bytes_per_sec;
                        }
                    }
                }
                WorkerEvent::TransferDone {
                    room_id,
                    transfer_id,
                    result,
                } => {
                    let mut done_status = None;
                    let mut prune_prompt = None;
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        room.pending_incoming_transfers
                            .retain(|p| p.offer.transfer_id != transfer_id);
                        if let Some(t) = room.transfers.iter_mut().find(|t| t.id == transfer_id) {
                            match result {
                                Ok(outcome) => {
                                    t.bytes_transferred = outcome.bytes_transferred;
                                    if t.total_bytes == 0 {
                                        t.total_bytes = outcome.bytes_transferred;
                                    }
                                    t.files_completed = outcome.files_transferred;
                                    if t.total_files == 0 {
                                        t.total_files = outcome.files_transferred;
                                    }
                                    let short_sha = if outcome.overall_sha256_hex.len() >= 12 {
                                        &outcome.overall_sha256_hex[..12]
                                    } else {
                                        outcome.overall_sha256_hex.as_str()
                                    };
                                    if let Some(ref ds) = outcome.diff_summary {
                                        let total_saved = ds.skipped_bytes + ds.delta_reused_bytes;
                                        done_status = Some(format!(
                                            "SYNCED {}: {} updated, {} unchanged (saved {}) | SHA-256 {short_sha}",
                                            t.item_name,
                                            ds.updated_files,
                                            ds.skipped_files,
                                            format_bytes(total_saved),
                                        ));
                                        if t.direction == TransferDirection::Incoming
                                            && (!ds.extra_files.is_empty()
                                                || !ds.extra_dirs.is_empty())
                                        {
                                            if let Some(ref root_dir) = outcome.saved_path {
                                                prune_prompt = Some(
                                                    modals::transfer_prune::PendingPrunePrompt {
                                                        item_name: t.item_name.clone(),
                                                        root_dir: root_dir.clone(),
                                                        extra_files: ds.extra_files.clone(),
                                                        extra_dirs: ds.extra_dirs.clone(),
                                                    },
                                                );
                                            }
                                        }
                                    } else {
                                        done_status = Some(format!(
                                            "TRANSFER VERIFIED (SHA-256 {short_sha}): {}",
                                            t.item_name
                                        ));
                                    }
                                    t.status = TransferStatus::Verified {
                                        sha256_hex: outcome.overall_sha256_hex,
                                        saved_path: outcome.saved_path,
                                        diff_summary: outcome.diff_summary,
                                    };
                                }
                                Err(err) => {
                                    if t.cancel.load(Ordering::Relaxed)
                                        || err == "Transfer cancelled"
                                        || err.starts_with("Cancelled")
                                    {
                                        t.status = TransferStatus::Cancelled;
                                        done_status =
                                            Some(format!("TRANSFER CANCELLED: {}", t.item_name));
                                    } else if let Some(reason) = err.strip_prefix("Declined:") {
                                        let r = reason.trim().to_string();
                                        t.status = TransferStatus::Declined(r.clone());
                                        done_status =
                                            Some(format!("TRANSFER DECLINED ({r}): {}", t.item_name));
                                    } else {
                                        t.status = TransferStatus::Failed(err.clone());
                                        done_status =
                                            Some(format!("TRANSFER FAILED ({}): {err}", t.item_name));
                                    }
                                }
                            }
                        }
                    }
                    if let Some(prompt) = prune_prompt {
                        self.pending_prune_prompt = Some(prompt);
                    }
                    if let Some(msg) = done_status {
                        self.set_status(msg);
                    }
                }
                WorkerEvent::TransferListenerStopped { room_id, ip, error } => {
                    let mut err_msg = None;
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        if let Some(err) = error {
                            room.transfer_listener_stop = None;
                            // Keep transfer_listener_ip set to `ip` while VLAN is up so we don't respawn in a tight loop.
                            err_msg = Some(format!(
                                "FILE TRANSFER LISTENER ERROR ({ip}:{OSF_FILE_TRANSFER_PORT}): {err}"
                            ));
                        } else if room.transfer_listener_ip == Some(ip) {
                            room.transfer_listener_ip = None;
                            room.transfer_listener_stop = None;
                        }
                    }
                    if let Some(msg) = err_msg {
                        self.set_status(msg);
                    }
                }
                WorkerEvent::VlanServiceStatusUpdated(status) => {
                    self.vlan_service_status = status;
                    self.initial_vlan_service_checked = true;
                    self.process_pending_auto_vlan_starts();
                }
                WorkerEvent::VlanServiceActionDone {
                    action,
                    result,
                    new_status,
                    auto_start_room_id,
                } => {
                    self.vlan_service_status = new_status;
                    match result {
                        Ok(()) => {
                            self.vlan_service_last_error = None;
                            self.vlan_service_modal_open = false;
                            self.vlan_service_consent_checked = false;
                            if should_prompt_linux_reboot_after_install(
                                cfg!(target_os = "linux"),
                                &action,
                                &self.vlan_service_status,
                            ) {
                                self.vlan_service_reboot_modal_open = true;
                                self.vlan_service_reboot_error = None;
                                self.set_status(
                                    "HELPER INSTALLED — REBOOT REQUIRED TO ACTIVATE OSF-VLAN GROUP",
                                );
                            } else {
                                self.set_status(format!("VIRTUAL LAN SERVICE {action} SUCCEEDED"));
                                if let Some(rid) = auto_start_room_id {
                                    if self.vlan_service_status.can_start_vlan() {
                                        self.start_vlan_for(&rid);
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            self.vlan_service_last_error = Some(err.clone());
                            self.set_status(format!("SERVICE {action} ERROR: {err}"));
                        }
                    }
                }
                WorkerEvent::LinuxRebootFailed(err) => {
                    self.vlan_service_reboot_error = Some(err.clone());
                    self.set_status(format!("SYSTEM REBOOT FAILED: {err}"));
                }
                WorkerEvent::WintunDownloadDone { result, new_status } => {
                    self.vlan_service_status = new_status;
                    match result {
                        Ok(path) => {
                            self.vlan_service_last_error = None;
                            self.set_status(format!(
                                "WINTUN.DLL READY -> {} (SHA-256 VERIFIED)",
                                path.display()
                            ));
                        }
                        Err(err) => {
                            self.vlan_service_last_error = Some(err.clone());
                            self.set_status(format!("WINTUN DOWNLOAD ERROR: {err}"));
                        }
                    }
                }
                WorkerEvent::GameExited {
                    game_name,
                    stopped_companions,
                } => {
                    self.active_companion_groups
                        .retain(|grp| grp.lock().is_ok_and(|g| !g.is_empty()));
                    if stopped_companions > 0 {
                        self.set_status(format!(
                            "{game_name} EXITED — STOPPED {stopped_companions} COMPANION(S)"
                        ));
                    }
                }
                WorkerEvent::GamesScanned(found) => {
                    let count = found.len();
                    let steam_n = found.iter().filter(|g| g.source == GameSource::Steam).count();
                    let epic_n = found
                        .iter()
                        .filter(|g| {
                            matches!(
                                g.source,
                                GameSource::Epic | GameSource::Heroic | GameSource::Legendary
                            )
                        })
                        .count();
                    let custom_n = found
                        .iter()
                        .filter(|g| g.source == GameSource::Custom)
                        .count();
                    self.games = found;
                    self.selected_game = None;
                    self.inspector_cache = None;
                    self.inspector_in_flight_idx = None;
                    self.inspector_gen = self.inspector_gen.wrapping_add(1);
                    self.refresh_wrapper_availability();
                    if epic_n > 0 || custom_n > 0 {
                        self.set_status(format!(
                            "FOUND {count} GAME(S) ({steam_n} STEAM, {epic_n} EPIC/HEROIC, {custom_n} CUSTOM)"
                        ));
                    } else {
                        self.set_status(format!("FOUND {count} GAME(S)"));
                    }
                }
                WorkerEvent::RoomQueried { room_id, result } => match result {
                    Ok(members) => {
                        let now = Instant::now();
                        let unique: std::collections::HashSet<String> = members
                            .iter()
                            .map(|m| {
                                let n = m.name.trim().to_ascii_lowercase();
                                if n.is_empty() { m.peer_id.clone() } else { n }
                            })
                            .collect();
                        let mut code_display = String::new();
                        if let Some(room) = self.room_by_id_mut(&room_id) {
                            for m in &members {
                                room.peer_last_seen.insert(m.peer_id.clone(), now);
                            }
                            room.members = members;
                            code_display = room.room_code.trim().to_ascii_uppercase();
                        }
                        self.status_line =
                            format!("ROOM {code_display}: {} ACTIVE PEER(S)", unique.len());
                    }
                    Err(e) => {
                        self.status_line = format!("ROOM ERR: {e}");
                    }
                },
                WorkerEvent::RoomConnChanged {
                    room_id,
                    listener_gen,
                    connected,
                } => {
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        if listener_gen == room.listener_gen {
                            room.conn = if connected {
                                ConnStatus::Connected
                            } else {
                                ConnStatus::Disconnected
                            };
                        }
                    }
                }
                WorkerEvent::ChatSent { room_id, result } => match result {
                    Ok(_line) => {
                        let label = self
                            .room_by_id(&room_id)
                            .map(|r| r.label.as_str())
                            .unwrap_or("ROOM");
                        self.status_line = format!("CHAT MESSAGE SENT ({label})");
                    }
                    Err(e) => {
                        self.status_line = format!("CHAT ERR ({room_id}): {e}");
                    }
                },
                WorkerEvent::ChatReceived {
                    room_id,
                    listener_gen,
                    line,
                    verified_pubkey_hex,
                    sender_name,
                    body,
                } => {
                    if self
                        .room_by_id(&room_id)
                        .is_none_or(|r| r.listener_gen != listener_gen)
                    {
                        continue;
                    }
                    let is_active = self.active_room_id == room_id && self.tab == Tab::Room;
                    let is_self_msg = match (verified_pubkey_hex.as_deref(), sender_name.as_deref())
                    {
                        (Some(pk), _) => pk.eq_ignore_ascii_case(&self.local_pubkey_hex),
                        (None, Some(name)) => {
                            !self.player_name.trim().is_empty() && name == self.player_name.trim()
                        }
                        (None, None) => true,
                    };
                    let display_line = match (verified_pubkey_hex.as_deref(), sender_name, body) {
                        (Some(pk), Some(from), Some(text)) => {
                            let label = self
                                .friends
                                .iter()
                                .find(|f| f.pubkey_hex.eq_ignore_ascii_case(pk))
                                .map(|f| f.nickname.trim())
                                .filter(|n| !n.is_empty())
                                .unwrap_or(from.as_str());
                            let safe_label = crate::rooms::sanitize_display_text(label);
                            let safe_text = crate::rooms::sanitize_display_text(&text);
                            format!("[{safe_label}] {safe_text}")
                        }
                        (None, Some(from), Some(text)) => {
                            let safe_from = crate::rooms::sanitize_display_text(&from);
                            let safe_text = crate::rooms::sanitize_display_text(&text);
                            format!("[{safe_from} (unverified)] {safe_text}")
                        }
                        _ => crate::rooms::sanitize_display_text(&line),
                    };
                    let mut room_label = None;
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        const MAX_ROOM_CHAT_LOG: usize = 500;
                        room.chat_log.push(display_line.clone());
                        if room.chat_log.len() > MAX_ROOM_CHAT_LOG {
                            let excess = room.chat_log.len() - MAX_ROOM_CHAT_LOG;
                            room.chat_log.drain(0..excess);
                        }
                        if !is_active {
                            room.unread_chat = room.unread_chat.saturating_add(1);
                        }
                        room_label = Some(room.label.clone());
                    }
                    if !is_self_msg {
                        let lbl = room_label.unwrap_or_else(|| room_id.clone());
                        let snippet: String = display_line.chars().take(160).collect();
                        self.maybe_notify_background_event(
                            self.notify_room_chat,
                            true,
                            &format!("Room Chat ({lbl})"),
                            &snippet,
                        );
                    }
                }
                WorkerEvent::PeerSeen {
                    room_id,
                    listener_gen,
                    member,
                } => {
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        if room.listener_gen != listener_gen {
                            continue;
                        }
                        room.peer_last_seen
                            .insert(member.peer_id.clone(), Instant::now());
                        if let Some(existing) =
                            room.members.iter_mut().find(|m| m.peer_id == member.peer_id)
                        {
                            *existing = member;
                        } else {
                            room.members.push(member);
                        }
                    }
                }
                WorkerEvent::PeerLeft {
                    room_id,
                    listener_gen,
                    peer_id,
                } => {
                    if let Some(room) = self.room_by_id_mut(&room_id) {
                        if room.listener_gen != listener_gen {
                            continue;
                        }
                        room.peer_last_seen.remove(&peer_id);
                        room.members.retain(|m| m.peer_id != peer_id);
                    }
                }
                WorkerEvent::NatDiagnosed(rep) => {
                    self.last_nat_type = Some(rep.nat_type);
                    self.last_ipv6_available = Some(rep.ipv6_available);
                    let nat = match rep.nat_type {
                        NatType::Cone => "CONE_NAT (P2P OK)",
                        NatType::Symmetric if rep.ipv6_available => "SYMMETRIC IPv4 + IPv6 OK",
                        NatType::Symmetric => "SYMMETRIC_NAT (RELAY NEEDED)",
                        NatType::UdpBlocked if rep.ipv6_available => "IPv4 BLOCKED + IPv6 OK",
                        NatType::UdpBlocked => "UDP_BLOCKED",
                    };
                    let mut out = format!(
                        "NAT_TYPE: {nat}\nP2P_VIABLE: {}\nCGNAT_OR_MOBILE: {}\nIPV6_AVAILABLE: {}\n",
                        rep.p2p_viable, rep.likely_cgnat_or_mobile, rep.ipv6_available
                    );
                    for ep in &rep.public_endpoints {
                        out.push_str(&format!("ENDPOINT: {ep}\n"));
                    }
                    for ep in &rep.ipv6_endpoints {
                        out.push_str(&format!("IPV6_ENDPOINT: {ep}\n"));
                    }
                    out.push_str(&format!("NOTE: {}", rep.recommendation));
                    self.net_output = out;
                    self.status_line = format!("DIAGNOSIS COMPLETE: {nat}");
                }
                WorkerEvent::BenchmarkDone(Ok(r)) => {
                    let bench_status = if r.received == 0 || r.loss_pct >= 20.0 {
                        ConnStatus::Disconnected
                    } else if r.loss_pct > 0.0 {
                        ConnStatus::Degraded
                    } else {
                        ConnStatus::Connected
                    };
                    let summary = match r.avg_ms {
                        Some(avg) => format!("{:.1}% LOSS (AVG {:.1} MS)", r.loss_pct, avg),
                        None => format!("{:.1}% LOSS (NO REPLIES)", r.loss_pct),
                    };
                    self.last_bench_status = Some((bench_status, summary));
                    let rtt = match (r.min_ms, r.avg_ms, r.p95_ms, r.max_ms, r.jitter_ms) {
                        (Some(min), Some(avg), Some(p95), Some(max), Some(jit)) => format!(
                            "RTT_MS: min={min:.2} avg={avg:.2} p95={p95:.2} max={max:.2} jitter={jit:.2}"
                        ),
                        _ => "RTT_MS: NO REPLIES".to_string(),
                    };
                    self.net_output = format!(
                        "TARGET: {}\nPACKETS: sent={} recv={} lost={} ({:.1}% LOSS)\n{rtt}",
                        r.target, r.sent, r.received, r.lost, r.loss_pct
                    );
                    self.status_line = format!("BENCHMARK DONE: {:.1}% LOSS", r.loss_pct);
                }
                WorkerEvent::BenchmarkDone(Err(e)) => {
                    self.last_bench_status =
                        Some((ConnStatus::Disconnected, "BENCHMARK FAILED".to_string()));
                    self.net_output = format!("BENCHMARK ERROR: {e}");
                    self.status_line = format!("BENCHMARK ERR: {e}");
                }
            }
        }
        let now = Instant::now();
        for room in &mut self.rooms {
            room.peer_last_seen
                .retain(|_, t| now.duration_since(*t) < Duration::from_secs(25));
            room.members
                .retain(|m| room.peer_last_seen.contains_key(&m.peer_id));
        }
    }
}

impl eframe::App for OsfGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.window_focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if self.window_visible && self.window_focused && self.unread_alert_count > 0 {
            self.unread_alert_count = 0;
        }
        self.poll_worker();
        self.poll_delayed_tasks(Instant::now());
        self.ensure_transfer_listeners();
        self.sync_active_vlan_state();

        while let Some(cmd) = self.tray.try_recv() {
            match cmd {
                TrayCommand::Show => self.show_from_tray(ctx),
                TrayCommand::Hide => self.hide_to_tray(ctx),
                TrayCommand::Toggle => {
                    if self.window_visible {
                        self.hide_to_tray(ctx);
                    } else {
                        self.show_from_tray(ctx);
                    }
                }
                TrayCommand::StopAllVlans => {
                    let running_ids: Vec<String> = self
                        .rooms
                        .iter()
                        .filter(|r| r.is_vlan_running())
                        .map(|r| r.id.clone())
                        .collect();
                    for rid in running_ids {
                        self.stop_vlan_for(&rid);
                    }
                }
                TrayCommand::OpenDeepLink(uri) => {
                    self.show_from_tray(ctx);
                    self.handle_deep_link(&uri);
                }
                TrayCommand::Quit => self.quit_application(ctx),
            }
        }

        if self.start_hidden_pending > 0 {
            if !self.tray.is_active() {
                self.start_hidden_pending = 0;
                self.window_visible = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            } else if self.start_hidden_pending == 2 {
                self.start_hidden_pending = 1;
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                ctx.request_repaint();
            } else {
                self.start_hidden_pending = 0;
                self.hide_to_tray(ctx);
            }
        }

        if ctx.input(|i| i.viewport().close_requested())
            && should_hide_to_tray_on_close(
                self.close_to_tray,
                self.tray.is_active(),
                self.force_quit.load(Ordering::Relaxed),
            )
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.hide_to_tray(ctx);
        }

        let next_reconnect_wait = self.tick_auto_reconnect_rooms();
        let vlan_active = self.rooms.iter().any(|r| r.is_vlan_running());
        let vlan_reconnecting = self
            .rooms
            .iter()
            .any(|r| r.vlan_next_reconnect_at.is_some());
        let room_cnt = self.rooms.len();
        let tray_summary = if room_cnt == 0 && !vlan_active {
            "Idle".to_string()
        } else if vlan_active && vlan_reconnecting {
            format!("{room_cnt} Room(s) | VLAN UP / RECONNECTING")
        } else if vlan_active {
            format!("{room_cnt} Room(s) | VLAN UP")
        } else if vlan_reconnecting {
            format!("{room_cnt} Room(s) | RECONNECTING")
        } else {
            format!("{room_cnt} Room(s)")
        };
        let next_tray_key = (
            self.window_visible,
            tray_summary.clone(),
            vlan_active,
            self.unread_alert_count,
        );
        if next_tray_key != self.last_tray_status {
            self.last_tray_status = next_tray_key;
            self.tray.update_status(
                self.window_visible,
                &tray_summary,
                vlan_active,
                self.unread_alert_count,
            );
        }

        let any_room_active = self
            .rooms
            .iter()
            .any(|r| r.chat_stop.is_some() || r.is_vlan_running());
        let any_transfer_active = self
            .rooms
            .iter()
            .any(|r| r.transfers.iter().any(|t| t.status.is_active()));
        if let Some(relaunch_exe) = self.update_pending_relaunch.take() {
            match relaunch_self(&relaunch_exe) {
                Ok(()) => {
                    self.quit_application(ctx);
                    return;
                }
                Err(e) => {
                    self.set_status(format!("RELAUNCH ERR (please restart manually): {e}"));
                }
            }
        }

        if self.is_any_task_busy() {
            ctx.request_repaint_after(Duration::from_millis(80));
        } else if any_transfer_active {
            ctx.request_repaint_after(Duration::from_millis(120));
        } else if any_room_active {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
        if let Some(at) = self.vlan_service_delayed_refresh_at {
            ctx.request_repaint_after(
                at.saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(1)),
            );
        }
        if let Some(wait) = next_reconnect_wait {
            ctx.request_repaint_after(wait.min(Duration::from_secs(1)));
        }

        egui::TopBottomPanel::top("header")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0)),
            )
            .show(ctx, |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 26.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        theme::draw_osf_logo(ui, 20.0);
                        ui.label(egui::RichText::new("OPENSPACEFIX").color(Color32::WHITE).strong());
                        ui.separator();
                        for (tab, label) in [
                            (Tab::Room, "ROOM"),
                            (Tab::Games, "GAMES"),
                            (Tab::Net, "NET"),
                            (Tab::Config, "CONFIG"),
                        ] {
                            let selected = self.tab == tab;
                            let btn = if selected {
                                egui::Button::new(
                                    egui::RichText::new(label).color(Color32::BLACK).strong(),
                                )
                                .fill(Color32::WHITE)
                            } else {
                                egui::Button::new(label)
                            };
                            if ui.add(btn).clicked() {
                                self.tab = tab;
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.rooms.is_empty() {
                                let no_room_resp = ui
                                    .add(
                                        egui::Label::new(
                                            egui::RichText::new("NO ACTIVE ROOM")
                                                .color(theme::TEXT_MUTED),
                                        )
                                        .sense(egui::Sense::click()),
                                    )
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Host or join a room in the Room tab");
                                if no_room_resp.clicked() {
                                    self.tab = Tab::Room;
                                }
                            } else {
                                let code = self.room_code.trim().to_ascii_uppercase();
                                let short_code = if code.chars().count() > 10 {
                                    format!("{}...", code.chars().take(8).collect::<String>())
                                } else {
                                    code.clone()
                                };
                                let room_text = if short_code.is_empty() {
                                    "ROOM: -".to_string()
                                } else if self.rooms.len() > 1 {
                                    format!("ROOM: {short_code} ({})", self.rooms.len())
                                } else {
                                    format!("ROOM: {short_code}")
                                };
                                let resp = ui
                                    .add(egui::Label::new(room_text).sense(egui::Sense::click()))
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(if code.is_empty() {
                                        "No active room (click to open Room tab)".to_string()
                                    } else {
                                        format!("Active room code: {code} (click to copy)")
                                    });
                                if resp.clicked() {
                                    if code.is_empty() {
                                        self.tab = Tab::Room;
                                    } else {
                                        ctx.copy_text(code.clone());
                                        self.set_status(format!("COPIED ROOM CODE {code}"));
                                    }
                                }
                                ui.separator();

                                let active_conn = self
                                    .active_room()
                                    .map(|r| r.conn)
                                    .unwrap_or(ConnStatus::Disconnected);
                                let active_sig = self
                                    .active_room()
                                    .map(|r| r.effective_signal(&self.signal_server).to_string())
                                    .unwrap_or_else(|| self.signal_server.clone());
                                let room_status_label = match active_conn {
                                    ConnStatus::Connected => "ONLINE",
                                    ConnStatus::Degraded => {
                                        if is_mqtt_signaling(&active_sig) {
                                            "CONNECTING"
                                        } else {
                                            "CUSTOM"
                                        }
                                    }
                                    ConnStatus::Disconnected => "OFFLINE",
                                };
                                let room_hover = match active_conn {
                                    ConnStatus::Connected => {
                                        "Room signaling connected (click to open Room tab)"
                                    }
                                    ConnStatus::Degraded => {
                                        if is_mqtt_signaling(&active_sig) {
                                            "Connecting to MQTT room signaling (click to open Room tab)"
                                        } else {
                                            "Custom non-MQTT signaling server (click to open Room tab)"
                                        }
                                    }
                                    ConnStatus::Disconnected => {
                                        "Room signaling offline (click to open Room tab)"
                                    }
                                };
                                let status_resp = ui
                                    .scope(|ui| {
                                        theme::status_indicator(ui, active_conn, room_status_label);
                                    })
                                    .response
                                    .interact(egui::Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(room_hover);
                                if status_resp.clicked() {
                                    self.tab = Tab::Room;
                                }
                            }

                            let total_pending: usize =
                                self.rooms.iter().map(|r| r.pending_approval_count()).sum();
                            if total_pending > 0 {
                                ui.separator();
                                let pend_resp = ui
                                    .scope(|ui| {
                                        theme::status_indicator(
                                            ui,
                                            ConnStatus::Degraded,
                                            &format!("PENDING: {total_pending}"),
                                        );
                                    })
                                    .response
                                    .interact(egui::Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Pending peer approvals (click to open Room tab)");
                                if pend_resp.clicked() {
                                    self.tab = Tab::Room;
                                }
                            }

                            let vlan_rooms: Vec<(ConnStatus, &'static str)> = self
                                .rooms
                                .iter()
                                .filter(|r| r.is_vlan_running())
                                .map(|r| r.vlan_conn_status())
                                .collect();
                            if !vlan_rooms.is_empty() {
                                let agg_status = if vlan_rooms
                                    .iter()
                                    .any(|(s, _)| *s == ConnStatus::Connected)
                                {
                                    ConnStatus::Connected
                                } else {
                                    ConnStatus::Degraded
                                };
                                let vlan_badge = if vlan_rooms.len() > 1 {
                                    format!("VLAN ({})", vlan_rooms.len())
                                } else {
                                    "VLAN".to_string()
                                };
                                ui.separator();
                                let vlan_resp = ui
                                    .scope(|ui| {
                                        theme::status_indicator(ui, agg_status, &vlan_badge);
                                    })
                                    .response
                                    .interact(egui::Sense::click())
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text("Virtual LAN active (click to open Room tab)");
                                if vlan_resp.clicked() {
                                    self.tab = Tab::Room;
                                }
                            }
                        });
                    },
                );
            });

        if self.console_open {
            let max_console_h = (ctx.screen_rect().height() * 0.45).max(100.0);
            egui::TopBottomPanel::bottom("console_drawer")
                .resizable(true)
                .default_height(150.0)
                .min_height(80.0)
                .max_height(max_console_h)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("CONSOLE LOG").color(Color32::WHITE).strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("[CLEAR]").clicked() {
                                self.console_log.clear();
                            }
                            if ui.button("[COPY]").clicked() {
                                ctx.copy_text(self.console_log.join("\n"));
                                self.set_status("COPIED CONSOLE LOG");
                            }
                        });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical()
                        .id_salt("console_log_scroll")
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in &self.console_log {
                                ui.add(egui::Label::new(line).wrap());
                            }
                        });
                });
        }

        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::side_top_panel(&ctx.style())
                    .inner_margin(egui::Margin::symmetric(10.0, 5.0)),
            )
            .show(ctx, |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 24.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        let arrow = if self.console_open { "▼" } else { "▲" };
                        if ui.button(format!("CONSOLE {arrow}")).clicked() {
                            self.console_open = !self.console_open;
                        }
                        let lower = self.status_line.to_ascii_lowercase();
                        let status_kind = if lower.contains("err") || lower.contains("fail") || lower.contains("refused") {
                            ConnStatus::Disconnected
                        } else if self.is_any_task_busy() || lower.contains("warn") {
                            ConnStatus::Degraded
                        } else {
                            ConnStatus::Connected
                        };
                        let prefix = if self.is_any_task_busy() { "BUSY ·" } else { "" };
                        let status_text = if prefix.is_empty() {
                            self.status_line.clone()
                        } else {
                            format!("{prefix} {}", self.status_line)
                        };
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            theme::draw_status_dot(ui, status_kind);
                            ui.add(egui::Label::new(status_text).truncate())
                                .on_hover_text(&self.status_line);
                        });
                    },
                );
            });

        if let Some(warning) = self.profile_warning.clone() {
            let mut dismiss = false;
            egui::TopBottomPanel::top("profile_warning_banner")
                .frame(
                    egui::Frame::none()
                        .fill(Color32::from_rgb(42, 16, 12))
                        .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_RED))
                        .inner_margin(egui::Margin::symmetric(10.0, 5.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("PROFILE WARNING:")
                                .color(theme::STATUS_RED)
                                .strong()
                                .small(),
                        );
                        ui.label(egui::RichText::new(&warning).color(Color32::WHITE).small());
                        if ui.small_button("[DISMISS]").clicked() {
                            dismiss = true;
                        }
                    });
                });
            if dismiss {
                self.profile_warning = None;
            }
        }

        if let Some(release) = self
            .available_update
            .clone()
            .filter(|_| !self.update_banner_dismissed)
        {
            egui::TopBottomPanel::top("update_banner")
                .frame(
                    egui::Frame::side_top_panel(&ctx.style())
                        .fill(Color32::from_rgb(16, 36, 22))
                        .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_GREEN))
                        .inner_margin(egui::Margin::symmetric(10.0, 5.0)),
                )
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        theme::status_pill(
                            ui,
                            "UPDATE",
                            theme::STATUS_GREEN,
                            Color32::from_rgb(12, 28, 16),
                        );
                        ui.label(
                            egui::RichText::new(format!(
                                "OpenSpaceFix v{} is available (current: v{})",
                                release.version,
                                current_version()
                            ))
                            .color(Color32::WHITE)
                            .strong(),
                        );
                        let update_applying = self.update_applying.is_busy();
                        let btn_label = if update_applying {
                            "[UPDATING...]"
                        } else {
                            "[UPDATE & RESTART]"
                        };
                        if ui
                            .add_enabled(!update_applying, egui::Button::new(btn_label))
                            .clicked()
                        {
                            self.trigger_apply_update();
                        }
                        if ui.button("[RELEASE NOTES]").clicked() {
                            ctx.open_url(egui::OpenUrl::new_tab(&release.release_url));
                        }
                        if ui
                            .add_enabled(!update_applying, egui::Button::new("[DISMISS]"))
                            .clicked()
                        {
                            self.update_banner_dismissed = true;
                        }
                    });
                });
        }

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Games => tabs::games::render(self, ui),
            Tab::Room => tabs::room::render(self, ui),
            Tab::Net => tabs::net::render(self, ui),
            Tab::Config => tabs::config::render(self, ui),
        });
        modals::custom_patch::render(self, ctx);
        modals::firewall_rules::render(self, ctx);
        modals::lan_bridge::render(self, ctx);
        modals::friend_edit::render(self, ctx);
        modals::ini_sync_confirm::render(self, ctx);
        modals::linux_launch::render(self, ctx);
        modals::permanent_room::render(self, ctx);
        modals::wrapper_download::render(self, ctx);
        modals::pre_patch_warning::render(self, ctx);
        modals::transfer_prune::render(self, ctx);
        modals::vlan_required::render(self, ctx);
        modals::vlan_service::render(self, ctx);
        self.render_status_toast(ctx);
        modals::invite_confirm::render(self, ctx);
        let now = Instant::now();
        for room in &mut self.rooms {
            room.peer_last_seen
                .retain(|_, t| now.duration_since(*t) < Duration::from_secs(25));
            room.members
                .retain(|m| room.peer_last_seen.contains_key(&m.peer_id));
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.clear_pending_deeplink();
        self.perm_modal_passphrase.zeroize();
        for grp in self.active_companion_groups.drain(..) {
            if let Ok(mut g) = grp.lock() {
                let _ = terminate_companions(&mut g);
            }
        }
        for room in &mut self.rooms {
            room.stop_all();
        }
        let _ = clear_active_vlan_state();
        self.last_published_vlan_state = None;
        self.tray.shutdown();
    }
}

pub fn install_global_avatar(src: &Path) -> Result<PathBuf, String> {
    let settings_dir = osf_core::patcher::global_settings_dir()
        .ok_or_else(|| "could not resolve global GSE Saves/settings directory".to_string())?;
    osf_core::patcher::install_avatar_into_settings_dir(&settings_dir, src)
        .map_err(|e| e.to_string())
}

fn url_encode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn default_wrapper_dest_dir() -> PathBuf {
    if let Some(cache) = shared_wrapper_cache_dir() {
        return cache;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            return dir.to_path_buf();
        }
    }
    PathBuf::from("target/release")
}

fn should_prompt_linux_reboot_after_install(
    is_linux: bool,
    action: &str,
    new_status: &VlanServiceStatus,
) -> bool {
    is_linux && action == "INSTALL" && !new_status.can_start_vlan()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rooms::{AllowedPeerEntry, SavedRoomProfile};

    fn test_app_skeleton() -> OsfGuiApp {
        let (tx, rx) = mpsc::channel();
        let local_id = NodeIdentity::generate();
        let local_hex = local_id.public_key_hex();
        let local_fp = local_id.fingerprint();
        let guest_name = generate_guest_player_name(&local_hex);
        OsfGuiApp {
            tab: Tab::Room,
            config_subtab: ConfigSubTab::GeneralNetwork,
            games: Vec::new(),
            selected_game: None,
            selected_cloud_save_idx: 0,
            steam_api_only: true,
            game_search: String::new(),
            game_status_filter: GameStatusFilter::default(),
            game_source_filter: GameSourceFilter::default(),
            custom_game_dirs: Vec::new(),
            custom_folders_modal_open: false,
            revert_all_confirm_open: false,
            wrappers_ready_regular: false,
            wrappers_ready_experimental: false,
            room_code: String::new(),
            rooms: Vec::new(),
            active_room_id: String::new(),
            next_quick_seq: 1,
            next_transfer_seq: 1,
            saved_rooms: Vec::new(),
            firewall_profiles: Vec::new(),
            friends: Vec::new(),
            permanent_room_code_length: 16,
            join_code_input: String::new(),
            local_identity: local_id,
            local_pubkey_hex: local_hex,
            local_fingerprint: local_fp,
            net_output: String::new(),
            stun_server: String::new(),
            last_nat_type: None,
            last_ipv6_available: None,
            last_bench_status: None,
            player_name: guest_name,
            mode_idx: 0,
            signal_server: "public".to_string(),
            relay_server: "auto".to_string(),
            last_committed_signal_server: "public".to_string(),
            last_committed_relay_server: "auto".to_string(),
            experimental: false,
            auto_accept_invites: false,
            auto_send_invites: false,
            auto_invite_delay_ms: 0,
            auto_invite_retry_cooldown_ms: 0,
            auto_invite_max_retries: 0,
            enable_ipv6: true,
            hide_gui_presence: false,
            compat_db_syncing: InFlightFlag::new(),
            wrapper_syncing: InFlightFlag::new(),
            scanning_libraries: InFlightFlag::new(),
            patching_game: InFlightFlag::new(),
            nat_diagnosing: InFlightFlag::new(),
            benchmark_running: InFlightFlag::new(),
            picking_send_file: InFlightFlag::new(),
            status_line: String::new(),
            status_toast: None,
            console_open: false,
            console_log: Vec::new(),
            tx,
            rx,
            custom_patch_open: false,
            custom_patch_game_idx: None,
            custom_patch_player_name: String::new(),
            custom_patch_room_code: String::new(),
            custom_patch_mode_idx: 0,
            custom_patch_signal_server: String::new(),
            custom_patch_relay_server: String::new(),
            custom_patch_experimental: false,
            custom_patch_auto_accept_invites: false,
            custom_patch_auto_send_invites: false,
            custom_patch_auto_invite_delay_ms: 0,
            custom_patch_auto_invite_retry_cooldown_ms: 0,
            custom_patch_auto_invite_max_retries: 0,
            custom_patch_launch_exe: String::new(),
            launch_overrides: HashMap::new(),
            linux_launch_open: false,
            linux_launch_game_idx: None,
            linux_launch_tab: 0,
            vlan_required_open: false,
            vlan_required_game_idx: None,
            pending_prune_prompt: None,
            pending_ini_sync_confirm: None,
            available_update: None,
            update_banner_dismissed: false,
            update_checking: InFlightFlag::new(),
            update_applying: InFlightFlag::new(),
            update_status_msg: None,
            update_pending_relaunch: None,
            compat_db: CompatDb::embedded(),
            pending_patch_confirm: None,
            pending_deeplink: None,
            pending_deeplink_save_permanent: false,
            pending_deeplink_passphrase: String::new(),
            pending_deeplink_show_pass: false,
            pending_deeplink_error: None,
            pending_deeplink_focus_pass: false,
            pending_deeplink_opened_at: None,
            pending_deeplink_replaced: false,
            steam_mp_cache: HashMap::new(),
            inspector_cache: None,
            inspector_req_tx: None,
            inspector_gen: 0,
            inspector_in_flight_idx: None,
            perm_modal_open: false,
            perm_modal_edit_id: None,
            perm_modal_label: String::new(),
            perm_modal_code: String::new(),
            perm_modal_passphrase: String::new(),
            perm_modal_show_pass: false,
            perm_modal_allowlist: Vec::new(),
            perm_modal_new_key_label: String::new(),
            perm_modal_new_key_hex: String::new(),
            perm_modal_co_hosts: Vec::new(),
            perm_modal_new_co_host_label: String::new(),
            perm_modal_new_co_host_hex: String::new(),
            perm_modal_owner_pubkey: String::new(),
            perm_modal_manual_approval: false,
            perm_modal_preset_idx: 0,
            perm_modal_firewall: RoomFirewallSelection::GeneralLan,
            perm_modal_signal_server: String::new(),
            perm_modal_relay_server: String::new(),
            perm_modal_auto_connect: false,
            perm_modal_export_include_pass: false,
            perm_modal_error: None,
            pending_auto_vlan_room_ids: Vec::new(),
            initial_vlan_service_checked: false,
            firewall_modal: modals::firewall_rules::FirewallModalState::default(),
            lan_bridge_modal: modals::lan_bridge::LanBridgeModalState::default(),
            wrapper_dl_open: false,
            wrapper_dl_busy: InFlightFlag::new(),
            wrapper_dl_dest: String::new(),
            wrapper_dl_repo: String::new(),
            wrapper_dl_tag: String::new(),
            wrapper_dl_selected: [false; 5],
            wrapper_dl_reason: None,
            pending_patch_after_wrapper_dl: None,
            wrapper_dl_last_result: None,
            vlan_service_status: VlanServiceStatus::default(),
            vlan_service_busy: InFlightFlag::new(),
            vlan_service_refreshing: InFlightFlag::new(),
            vlan_status_req_tx: None,
            vlan_service_delayed_refresh_at: None,
            vlan_service_modal_open: false,
            vlan_service_reboot_modal_open: false,
            vlan_service_reboot_error: None,
            vlan_service_consent_checked: false,
            vlan_service_pending_room_id: None,
            vlan_service_last_error: None,
            friend_modal_open: false,
            friend_modal_pubkey_hex: String::new(),
            friend_modal_reported_name: String::new(),
            friend_modal_nickname: String::new(),
            friend_modal_trusted: false,
            friend_modal_error: None,
            new_friend_nickname: String::new(),
            new_friend_pubkey_hex: String::new(),
            friend_book_error: None,
            first_run_checklist_dismissed: false,
            uri_scheme_registered: false,
            auto_register_uri_scheme: true,
            profile_warning: None,
            desktop_notifications: true,
            notify_peer_approvals: true,
            notify_incoming_transfers: true,
            notify_room_chat: true,
            window_focused: true,
            unread_alert_count: 0,
            last_chat_notify_at: None,
            close_to_tray: false,
            start_in_tray: false,
            launch_on_startup: false,
            default_download_dir: String::new(),
            auto_accept_trusted_transfers: false,
            window_visible: true,
            start_hidden_pending: 0,
            force_quit: Arc::new(AtomicBool::new(false)),
            tray: TrayHandle::disabled(),
            last_tray_status: (true, String::new(), false, 0),
            active_companion_groups: Vec::new(),
            last_published_vlan_state: None,
        }
    }

    #[test]
    fn legacy_profile_deserializes_with_defaults() {
        let legacy_json = r#"{
            "room_code": "A3F91C",
            "player_name": "Alice",
            "mode_idx": 0,
            "signal_server": "mqtt://broker.emqx.io:1883",
            "relay_server": "auto",
            "experimental": false,
            "auto_accept_invites": false,
            "auto_send_invites": false,
            "hide_gui_presence": false,
            "steam_api_only": true
        }"#;
        let parsed: OsfGuiProfile =
            serde_json::from_str(legacy_json).expect("legacy profile should deserialize");
        assert_eq!(parsed.player_name, "Alice");
        assert_eq!(parsed.permanent_room_code_length, DEFAULT_PERMANENT_ROOM_CODE_LEN);
        assert!(parsed.saved_rooms.is_empty());
        assert!(parsed.friends.is_empty());
        assert_eq!(parsed.last_permanent_room_id, None);
        assert!(parsed.desktop_notifications);
        assert!(parsed.notify_peer_approvals);
        assert!(parsed.notify_incoming_transfers);
        assert!(parsed.notify_room_chat);
        assert!(!parsed.first_run_checklist_dismissed);
        assert_eq!(parsed.game_status_filter, GameStatusFilter::All);
        assert_eq!(parsed.game_source_filter, GameSourceFilter::All);
        assert!(parsed.custom_game_dirs.is_empty());
        assert_eq!(parsed.auto_invite_delay_ms, 0);
        assert_eq!(parsed.auto_invite_retry_cooldown_ms, 0);
        assert_eq!(parsed.auto_invite_max_retries, 0);
    }

    #[test]
    fn profile_roundtrips_auto_invite_timing_fields() {
        let mut app = test_app_skeleton();
        app.auto_accept_invites = true;
        app.auto_send_invites = true;
        app.auto_invite_delay_ms = 3000;
        app.auto_invite_retry_cooldown_ms = 5000;
        app.auto_invite_max_retries = 3;
        let profile = OsfGuiProfile::from_app(&app);
        let json = serde_json::to_string(&profile).unwrap();
        let decoded: OsfGuiProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.auto_invite_delay_ms, 3000);
        assert_eq!(decoded.auto_invite_retry_cooldown_ms, 5000);
        assert_eq!(decoded.auto_invite_max_retries, 3);
    }

    #[test]
    fn profile_roundtrips_enable_ipv6_with_true_default() {
        let legacy: OsfGuiProfile = serde_json::from_str("{}").unwrap();
        assert!(legacy.enable_ipv6);

        let mut app = test_app_skeleton();
        assert!(app.enable_ipv6);
        app.enable_ipv6 = false;
        let prof = OsfGuiProfile::from_app(&app);
        let json = serde_json::to_string(&prof).unwrap();
        let decoded: OsfGuiProfile = serde_json::from_str(&json).unwrap();
        assert!(!decoded.enable_ipv6);
    }

    #[test]
    fn profile_from_app_never_persists_ephemeral_quick_room_but_saves_permanent_rooms() {
        let saved = SavedRoomProfile {
            id: "home-1".to_string(),
            label: "Home VPN".to_string(),
            room_code: "LONGPERMANENTROOMCODE2026".to_string(),
            passphrase: Some("vault-pass".to_string()),
            allowed_pubkeys: vec![AllowedPeerEntry {
                label: "Server".to_string(),
                pubkey_hex: "00".repeat(32),
            }],
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 2,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let quick = RoomSession::new_quick(1, "EPHEM6".to_string());
        let perm = RoomSession::from_saved(&saved, &[]);

        let mut app = test_app_skeleton();
        app.player_name = "Alice".to_string();
        app.room_code = quick.room_code.clone();
        app.rooms = vec![quick, perm];
        app.active_room_id = "quick-1".to_string();
        app.next_quick_seq = 2;
        app.saved_rooms = vec![saved.clone()];
        app.permanent_room_code_length = 24;

        // Focused on ephemeral Quick Room -> room_code & last_permanent_room_id must NOT save "EPHEM6"
        let prof_quick = OsfGuiProfile::from_app(&app);
        assert_eq!(prof_quick.room_code, "");
        assert_eq!(prof_quick.last_permanent_room_id, None);
        assert_eq!(prof_quick.saved_rooms.len(), 1);
        assert_eq!(prof_quick.permanent_room_code_length, 24);

        // Switch focus to Permanent Room -> last_permanent_room_id is saved
        app.switch_active_room("perm-home-1");
        let prof_perm = OsfGuiProfile::from_app(&app);
        assert_eq!(prof_perm.last_permanent_room_id.as_deref(), Some("home-1"));
        assert_eq!(prof_perm.room_code, "LONGPERMANENTROOMCODE2026");
    }

    #[test]
    fn close_last_room_returns_to_host_join_start_screen() {
        let saved = SavedRoomProfile {
            id: "home-1".to_string(),
            label: "Home VPN".to_string(),
            room_code: "LONGPERMANENTROOMCODE2026".to_string(),
            passphrase: Some("vault-pass".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let quick = RoomSession::new_quick(1, "EPHEM6".to_string());
        let mut app = test_app_skeleton();
        app.room_code = quick.room_code.clone();
        app.rooms = vec![quick];
        app.active_room_id = "quick-1".to_string();
        app.next_quick_seq = 2;
        app.saved_rooms = vec![saved];

        app.close_room("quick-1");
        assert!(app.rooms.is_empty());
        assert_eq!(app.active_room_id, "");
        assert_eq!(app.room_code, "");
        assert_eq!(app.saved_rooms.len(), 1);
    }

    #[test]
    fn should_hide_to_tray_on_close_never_strands_when_tray_inactive_or_quitting() {
        assert!(should_hide_to_tray_on_close(true, true, false));
        assert!(!should_hide_to_tray_on_close(false, true, false));
        assert!(!should_hide_to_tray_on_close(true, false, false));
        assert!(!should_hide_to_tray_on_close(true, true, true));
    }

    #[test]
    fn profile_roundtrips_tray_and_startup_fields_with_legacy_defaults() {
        let legacy: OsfGuiProfile = serde_json::from_str("{}").unwrap();
        assert!(!legacy.close_to_tray);
        assert!(!legacy.start_in_tray);
        assert!(!legacy.launch_on_startup);
        assert_eq!(legacy.default_download_dir, "");
        assert!(!legacy.auto_accept_trusted_transfers);

        let mut updated = legacy;
        updated.close_to_tray = true;
        updated.start_in_tray = true;
        updated.launch_on_startup = true;
        updated.default_download_dir = "C:/Users/Alice/Downloads/OSF".to_string();
        updated.auto_accept_trusted_transfers = true;
        let json = serde_json::to_string(&updated).unwrap();
        let decoded: OsfGuiProfile = serde_json::from_str(&json).unwrap();
        assert!(decoded.close_to_tray);
        assert!(decoded.start_in_tray);
        assert!(decoded.launch_on_startup);
        assert_eq!(decoded.default_download_dir, "C:/Users/Alice/Downloads/OSF");
        assert!(decoded.auto_accept_trusted_transfers);
    }

    #[test]
    fn approve_and_reject_vlan_peer_persists_by_ed25519_key() {
        let peer_id_key = NodeIdentity::generate();
        let peer_pk = peer_id_key.public_key_bytes();
        let peer_hex = peer_id_key.public_key_hex();

        let saved = SavedRoomProfile {
            id: "perm-1".to_string(),
            label: "Perm Room".to_string(),
            room_code: "PERMKEYPERSIST2026".to_string(),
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
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };

        let mut quick = RoomSession::new_quick(1, "EPHEM6".to_string());
        let (q_ctrl_tx, mut q_ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
        quick.vlan_ctrl_tx = Some(q_ctrl_tx);

        let mut perm = RoomSession::from_saved(&saved, &[]);
        let (p_ctrl_tx, mut p_ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
        perm.vlan_ctrl_tx = Some(p_ctrl_tx);

        let mut app = test_app_skeleton();
        app.room_code = quick.room_code.clone();
        app.rooms = vec![quick, perm];
        app.active_room_id = "quick-1".to_string();
        app.next_quick_seq = 2;
        app.saved_rooms = vec![saved];

        // Quick Room: remembers approved key in memory and emits ApprovePeer { pubkey }
        app.approve_vlan_peer("quick-1", "peer1111", "Bob", &peer_hex, false);
        assert!(matches!(
            q_ctrl_rx.try_recv().unwrap(),
            VlanControlCommand::ApprovePeer { pubkey, add_to_allowlist: false } if pubkey == peer_pk
        ));
        assert_eq!(app.room_by_id("quick-1").unwrap().approved_pubkeys.len(), 1);
        assert_eq!(
            app.room_by_id("quick-1").unwrap().approved_pubkeys[0].pubkey_hex,
            peer_hex
        );

        app.reject_vlan_peer("quick-1", &peer_hex);
        assert!(matches!(
            q_ctrl_rx.try_recv().unwrap(),
            VlanControlCommand::RejectPeer { pubkey } if pubkey == peer_pk
        ));
        assert!(app.room_by_id("quick-1").unwrap().approved_pubkeys.is_empty());

        // Permanent Room: remembers approved key on RoomSession AND SavedRoomProfile, and revokes both
        app.approve_vlan_peer("perm-perm-1", "peer2222", "Bob", &peer_hex, false);
        assert!(matches!(
            p_ctrl_rx.try_recv().unwrap(),
            VlanControlCommand::ApprovePeer { pubkey, add_to_allowlist: false } if pubkey == peer_pk
        ));
        assert_eq!(app.room_by_id("perm-perm-1").unwrap().approved_pubkeys.len(), 1);
        assert_eq!(app.saved_rooms[0].approved_pubkeys.len(), 1);

        app.reject_vlan_peer("perm-perm-1", &peer_hex);
        assert!(matches!(
            p_ctrl_rx.try_recv().unwrap(),
            VlanControlCommand::RejectPeer { pubkey } if pubkey == peer_pk
        ));
        assert!(app.room_by_id("perm-perm-1").unwrap().approved_pubkeys.is_empty());
        assert!(app.saved_rooms[0].approved_pubkeys.is_empty());
        assert!(profile_path().is_none());
    }

    #[test]
    fn corrupt_profile_creates_bak_and_atomic_save_leaves_no_tmp() {
        let dir = std::env::temp_dir().join(format!("osf_gui_prof_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile.json");

        assert!(matches!(
            load_profile_from_path(&path),
            ProfileLoadResult::Missing
        ));

        let corrupt_bytes = b"{ not valid json !!!";
        fs::write(&path, corrupt_bytes).unwrap();
        match load_profile_from_path(&path) {
            ProfileLoadResult::CorruptBackedUp { backup_path, .. } => {
                assert_eq!(backup_path, dir.join("profile.json.bak"));
                assert_eq!(fs::read(&backup_path).unwrap(), corrupt_bytes);
            }
            other => panic!("expected CorruptBackedUp, got {other:?}"),
        }

        let app = test_app_skeleton();
        let profile = OsfGuiProfile::from_app(&app);
        save_profile_to_path(&path, &profile).unwrap();
        assert!(!dir.join("profile.json.tmp").exists());
        match load_profile_from_path(&path) {
            ProfileLoadResult::Loaded(loaded) => {
                assert_eq!(loaded.player_name, profile.player_name);
            }
            other => panic!("expected Loaded, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_player_name_generation_and_detection() {
        let g = generate_guest_player_name("A485a002ba98bb4a");
        assert_eq!(g, "guest-a485a0");
        assert!(is_default_guest_name(&g));
        assert!(is_default_guest_name(""));
        assert!(is_default_guest_name("Player"));
        assert!(!is_default_guest_name("Groog"));
    }

    #[test]
    fn friend_address_book_nickname_resolution_and_inline_trust() {
        let mut app = test_app_skeleton();
        let peer_id_key = NodeIdentity::generate();
        let peer_pk = peer_id_key.public_key_bytes();
        let peer_hex = peer_id_key.public_key_hex();

        let saved = SavedRoomProfile {
            id: "perm-trust".to_string(),
            label: "Team Room".to_string(),
            room_code: "TEAMROOM1234".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let mut perm = RoomSession::from_saved(&saved, &[]);
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::unbounded_channel();
        perm.vlan_ctrl_tx = Some(ctrl_tx);
        perm.vlan_stats.can_approve.store(true, Ordering::Relaxed);
        app.saved_rooms = vec![saved];
        app.rooms = vec![perm];

        app.upsert_friend(&peer_hex, "BestMate", false).unwrap();
        assert_eq!(
            app.resolve_peer_display_name(&peer_hex, "guest-999999"),
            "BestMate"
        );
        assert!(!app.is_trusted_friend(&peer_hex));

        // 1-click trust preserves saved nickname, marks friend trusted, and allowlists in room + saved room
        app.trust_and_allowlist_peer("perm-perm-trust", "peerabcd", "guest-999999", &peer_hex);
        assert!(app.is_trusted_friend(&peer_hex));
        assert_eq!(
            app.friend_by_pubkey(&peer_hex).unwrap().nickname,
            "BestMate"
        );
        assert_eq!(app.room_by_id("perm-perm-trust").unwrap().allowed_pubkeys.len(), 1);
        assert_eq!(app.saved_rooms[0].allowed_pubkeys.len(), 1);
        assert!(matches!(
            ctrl_rx.try_recv().unwrap(),
            VlanControlCommand::ApprovePeer { pubkey, add_to_allowlist: true } if pubkey == peer_pk
        ));

        app.remove_friend(&peer_hex);
        assert!(app.friends.is_empty());
    }

    #[test]
    fn games_status_classification_and_filters() {
        let patched = DiscoveredGame {
            source: GameSource::Steam,
            appid: 100,
            external_id: None,
            name: "Coop Game".to_string(),
            install_dir: PathBuf::from("C:/Games/Coop"),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: true,
            patch_state: PatchState::Patched,
        };
        let broken = DiscoveredGame {
            source: GameSource::Steam,
            appid: 150,
            external_id: None,
            name: "Updated Game".to_string(),
            install_dir: PathBuf::from("C:/Games/Updated"),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: false,
            patch_state: PatchState::PartialOrBroken,
        };
        let ready = DiscoveredGame {
            source: GameSource::Steam,
            appid: 200,
            external_id: None,
            name: "Vanilla Coop".to_string(),
            install_dir: PathBuf::from("C:/Games/Vanilla"),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: false,
            patch_state: PatchState::Vanilla,
        };
        let eos_game = DiscoveredGame {
            source: GameSource::Epic,
            appid: 0,
            external_id: Some("EpicAppXYZ".to_string()),
            name: "Epic EOS Title".to_string(),
            install_dir: PathBuf::from("C:/Games/EpicEOS"),
            launch_exe: None,
            has_steam_api: false,
            has_eos_sdk: true,
            is_patched: false,
            patch_state: PatchState::Vanilla,
        };
        let no_api = DiscoveredGame {
            source: GameSource::Custom,
            appid: 300,
            external_id: None,
            name: "Launcher Tool".to_string(),
            install_dir: PathBuf::from("C:/Games/Tool"),
            launch_exe: None,
            has_steam_api: false,
            has_eos_sdk: false,
            is_patched: false,
            patch_state: PatchState::Vanilla,
        };

        assert_eq!(classify_game_status(&patched, false), GameStatusPill::Patched);
        assert_eq!(
            classify_game_status(&broken, true),
            GameStatusPill::PatchBroken
        );
        assert_eq!(classify_game_status(&ready, true), GameStatusPill::Vanilla);
        assert_eq!(
            classify_game_status(&ready, false),
            GameStatusPill::NeedsWrapper
        );
        assert_eq!(classify_game_status(&eos_game, true), GameStatusPill::EosSdk);
        assert_eq!(classify_game_status(&no_api, true), GameStatusPill::NoApi);

        assert!(game_matches_filter(
            &broken,
            true,
            GameStatusFilter::Issues,
            GameSourceFilter::Steam,
            true,
            "updated"
        ));
        assert!(!game_matches_filter(
            &broken,
            true,
            GameStatusFilter::Patched,
            GameSourceFilter::All,
            true,
            ""
        ));
        assert!(!game_matches_filter(
            &patched,
            true,
            GameStatusFilter::Issues,
            GameSourceFilter::All,
            true,
            ""
        ));

        assert!(game_matches_filter(
            &patched,
            false,
            GameStatusFilter::Patched,
            GameSourceFilter::Steam,
            true,
            "coop"
        ));
        assert!(!game_matches_filter(
            &ready,
            true,
            GameStatusFilter::Patched,
            GameSourceFilter::All,
            true,
            ""
        ));
        assert!(game_matches_filter(
            &ready,
            false,
            GameStatusFilter::NeedsWrapper,
            GameSourceFilter::Steam,
            true,
            "200"
        ));
        assert!(!game_matches_filter(
            &no_api,
            true,
            GameStatusFilter::All,
            GameSourceFilter::All,
            true,
            ""
        ));
        assert!(game_matches_filter(
            &eos_game,
            true,
            GameStatusFilter::All,
            GameSourceFilter::EpicHeroic,
            false,
            "epicappxyz"
        ));
        assert!(!game_matches_filter(
            &eos_game,
            true,
            GameStatusFilter::All,
            GameSourceFilter::Steam,
            false,
            ""
        ));
        assert!(game_matches_filter(
            &no_api,
            true,
            GameStatusFilter::All,
            GameSourceFilter::Custom,
            false,
            ""
        ));
    }

    #[test]
    fn profile_roundtrip_preserves_custom_game_dirs_and_source_filter() {
        let mut app = test_app_skeleton();
        app.game_source_filter = GameSourceFilter::EpicHeroic;
        assert!(app.add_custom_game_dir(PathBuf::from("D:/StandaloneGames")));
        assert!(!app.add_custom_game_dir(PathBuf::from("d:/standalonegames")));
        let profile = OsfGuiProfile::from_app(&app);
        let json = serde_json::to_string(&profile).unwrap();
        let parsed: OsfGuiProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.game_source_filter, GameSourceFilter::EpicHeroic);
        assert_eq!(parsed.custom_game_dirs, vec!["D:/StandaloneGames"]);
    }

    #[test]
    fn sync_active_vlan_state_writes_switches_rooms_and_clears_on_stop() {
        use std::net::Ipv4Addr;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("osf_gui_vlan_sync_{nanos}"));
        let state_path = root.join("active_vlan.json");
        let paths = vec![state_path.clone()];

        let mut app = test_app_skeleton();
        let mut r1 = RoomSession::new_quick(1, "ROOM01".to_string());
        r1.vlan_stop = Some(Arc::new(AtomicBool::new(false)));
        *r1.vlan_stats.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        *r1.vlan_stats.host_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 66, 0, 2));
        r1.vlan_stats.is_host.store(true, Ordering::Relaxed);

        let mut r2 = RoomSession::new_quick(2, "ROOM02".to_string());
        r2.vlan_stop = Some(Arc::new(AtomicBool::new(false)));
        *r2.vlan_stats.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 69, 0, 14));
        *r2.vlan_stats.host_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 69, 0, 3));
        r2.vlan_stats.is_host.store(false, Ordering::Relaxed);

        let r1_id = r1.id.clone();
        let r2_id = r2.id.clone();
        app.rooms.push(r1);
        app.rooms.push(r2);
        app.active_room_id = r1_id.clone();

        app.sync_active_vlan_state_to_paths(&paths);
        let read1 = osf_core::handler::read_active_vlan_state_from_paths(&paths).unwrap();
        assert_eq!(read1.local_vlan_ip, "10.66.0.2");
        assert_eq!(read1.host_vlan_ip.as_deref(), Some("10.66.0.2"));
        assert!(read1.is_host);
        assert_eq!(read1.room_code.as_deref(), Some("ROOM01"));

        // Switch active room to r2 -> updates published VLAN state
        app.active_room_id = r2_id.clone();
        app.sync_active_vlan_state_to_paths(&paths);
        let read2 = osf_core::handler::read_active_vlan_state_from_paths(&paths).unwrap();
        assert_eq!(read2.local_vlan_ip, "10.69.0.14");
        assert_eq!(read2.host_vlan_ip.as_deref(), Some("10.69.0.3"));
        assert!(!read2.is_host);
        assert_eq!(read2.room_code.as_deref(), Some("ROOM02"));

        // Stop both VLANs -> clears active_vlan.json
        for r in &mut app.rooms {
            r.stop_vlan();
        }
        app.sync_active_vlan_state_to_paths(&paths);
        assert!(!state_path.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_active_vlan_state_clears_starting_status_line() {
        use std::net::Ipv4Addr;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("osf_gui_vlan_status_{nanos}"));
        let paths = vec![root.join("active_vlan.json")];

        let mut app = test_app_skeleton();
        app.status_line = "STARTING VIRTUAL LAN (32AADT [E2EE | MQTT P2P | P2P_ONLY])...".to_string();

        let mut r1 = RoomSession::new_quick(1, "32AADT".to_string());
        r1.vlan_stop = Some(Arc::new(AtomicBool::new(false)));
        *r1.vlan_stats.local_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 69, 207, 33));
        *r1.vlan_stats.host_ip.lock().unwrap() = Some(Ipv4Addr::new(10, 69, 207, 33));
        r1.vlan_stats.is_host.store(true, Ordering::Relaxed);
        app.active_room_id = r1.id.clone();
        app.rooms.push(r1);

        app.sync_active_vlan_state_to_paths(&paths);
        assert_eq!(app.status_line, "VIRTUAL LAN UP (32AADT — 10.69.207.33)");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn handle_deep_link_requires_confirmation_and_does_not_auto_join() {
        let mut app = test_app_skeleton();
        assert!(app.rooms.is_empty());
        let owner = "aa".repeat(32);
        app.handle_deep_link(&format!("osf://join/GRHEJ5?owner={owner}&name=Game%20Night"));
        assert!(app.rooms.is_empty(), "deep link must not auto-join");
        let pending = app.pending_deeplink.as_ref().expect("pending invite expected");
        assert_eq!(pending.room_code, "GRHEJ5");
        assert_eq!(pending.owner_pubkey.as_deref(), Some(owner.as_str()));
        assert_eq!(pending.name.as_deref(), Some("Game Night"));
        assert!(matches!(app.tab, Tab::Room));
    }

    #[test]
    fn quick_room_binds_local_owner_pubkey() {
        let mut app = test_app_skeleton();
        let expected_owner = app.local_pubkey_hex.clone();
        let id = app.create_quick_room_silent();
        let room = app.room_by_id(&id).expect("quick room exists");
        assert_eq!(room.owner_pubkey.as_deref(), Some(expected_owner.as_str()));
    }

    #[test]
    fn saved_room_owner_conflict_blocks_silent_overwrite_and_allows_explicit_update() {
        let mut app = test_app_skeleton();
        let saved_owner = "11".repeat(32);
        let invite_owner = "22".repeat(32);
        app.saved_rooms.push(SavedRoomProfile {
            id: "saved-1".to_string(),
            label: "Home VPN".to_string(),
            room_code: "HOME2026".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(saved_owner.clone()),
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        });

        let invite = deeplink::OsfInviteLink {
            room_code: "HOME2026".to_string(),
            owner_pubkey: Some(invite_owner.clone()),
            name: None,
            signal_server: None,
            relay_server: None,
            requires_passphrase: false,
        };
        assert!(app.find_saved_owner_conflict(&invite).is_some());
        app.join_room_from_invite(invite.clone(), None, true);
        assert!(app.pending_deeplink.is_some());
        assert_eq!(
            app.saved_rooms[0].owner_pubkey.as_deref(),
            Some(saved_owner.as_str())
        );

        app.clear_pending_deeplink();
        app.apply_deeplink_update_saved_owner(invite, None);
        assert_eq!(
            app.saved_rooms[0].owner_pubkey.as_deref(),
            Some(invite_owner.as_str())
        );
    }

    #[test]
    fn join_and_save_permanent_from_invite_persists_metadata() {
        let mut app = test_app_skeleton();
        let owner = "55".repeat(32);
        let invite = deeplink::OsfInviteLink {
            room_code: "PERM2026".to_string(),
            owner_pubkey: Some(owner.clone()),
            name: Some("Clan Server".to_string()),
            signal_server: Some("tls://relay.example.com:39660".to_string()),
            relay_server: Some("relay.example.com:39661".to_string()),
            requires_passphrase: true,
        };
        app.join_and_save_permanent_from_invite(invite, Some("my-secret-pw".to_string()));
        assert_eq!(app.saved_rooms.len(), 1);
        let saved = &app.saved_rooms[0];
        assert_eq!(saved.room_code, "PERM2026");
        assert_eq!(saved.label, "Clan Server");
        assert_eq!(saved.owner_pubkey.as_deref(), Some(owner.as_str()));
        assert_eq!(saved.passphrase.as_deref(), Some("my-secret-pw"));
        assert_eq!(
            saved.signal_server.as_deref(),
            Some("tls://relay.example.com:39660")
        );
        assert_eq!(saved.relay_server.as_deref(), Some("relay.example.com:39661"));
        // SA-1: Manual approval remains true on invite joins even with a passphrase.
        assert!(saved.require_manual_approval);
        let room = app.active_room().expect("active room should be open");
        assert!(!room.is_ephemeral);
        assert_eq!(room.passphrase.as_deref(), Some("my-secret-pw"));
        assert!(room.require_manual_approval);
        assert_eq!(room.saved_room_id.as_deref(), Some(saved.id.as_str()));
    }

    #[test]
    fn promote_room_modal_preserves_invite_metadata() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let remote_owner = "44".repeat(32);
        let invite = deeplink::OsfInviteLink {
            room_code: "TEAMROOM".to_string(),
            owner_pubkey: Some(remote_owner.clone()),
            name: Some("Team Squad".to_string()),
            signal_server: Some("tls://relay.example.com:39660".to_string()),
            relay_server: Some("relay.example.com:39661".to_string()),
            requires_passphrase: true,
        };
        app.join_room_from_invite(invite, Some("ephem-pass".to_string()), false);
        let rid = app.active_room_id.clone();
        assert_eq!(
            app.room_by_id(&rid).unwrap().passphrase.as_deref(),
            Some("ephem-pass")
        );
        assert!(app.room_by_id(&rid).unwrap().require_manual_approval);
        app.open_promote_room_modal(&rid);
        assert_eq!(app.perm_modal_code, "TEAMROOM");
        assert_eq!(app.perm_modal_label, "Team Squad");
        assert_eq!(app.perm_modal_owner_pubkey, remote_owner);
        assert_eq!(app.perm_modal_passphrase, "ephem-pass");
        assert!(app.perm_modal_manual_approval);
        assert_eq!(app.perm_modal_signal_server, "tls://relay.example.com:39660");
        assert_eq!(app.perm_modal_relay_server, "relay.example.com:39661");
    }

    #[test]
    fn handle_deep_link_pw_hint_redaction_and_replace_guard() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        app.pending_deeplink_passphrase = "stale-secret".to_string();

        app.handle_deep_link("osf://join/PWROOM01?pw=1");
        assert!(app.rooms.is_empty(), "must not auto-join");
        let pending = app.pending_deeplink.as_ref().expect("pending invite");
        assert!(pending.requires_passphrase);
        assert!(app.pending_deeplink_passphrase.is_empty());
        assert!(app.pending_deeplink_focus_pass);
        assert!(!app.pending_deeplink_replaced);
        assert!(app.pending_deeplink_opened_at.is_some());

        // SA-3: Replacing an open modal with a different invite clears typed passphrase and
        // drops auto-focus + marks replaced.
        app.pending_deeplink_passphrase = "typing-for-room1".to_string();
        app.handle_deep_link("osf://join/ATTACKER?pw=1");
        assert!(app.pending_deeplink_passphrase.is_empty());
        assert!(app.pending_deeplink_replaced);
        assert!(!app.pending_deeplink_focus_pass);
        assert_eq!(
            app.pending_deeplink.as_ref().unwrap().room_code,
            "ATTACKER"
        );

        // SA-4: Rejected URI containing a secret query param must be redacted in status_line.
        app.handle_deep_link("osf://join/BADPW01?pw=supersecret123");
        assert!(!app.status_line.contains("supersecret123"));
        assert!(app.status_line.contains("?..."));
    }

    #[test]
    fn join_room_from_invite_prompts_when_pw_required_and_missing() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let invite = deeplink::OsfInviteLink {
            room_code: "LOCKED99".to_string(),
            owner_pubkey: None,
            name: Some("Locked".to_string()),
            signal_server: None,
            relay_server: None,
            requires_passphrase: true,
        };
        app.join_room_from_invite(invite, None, true);
        assert!(app.rooms.is_empty(), "must prompt instead of joining keyless");
        assert_eq!(
            app.pending_deeplink.as_ref().unwrap().room_code,
            "LOCKED99"
        );
    }

    #[test]
    fn saved_room_passphrase_clobber_and_unbound_mutation_guards() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let owner = "77".repeat(32);

        // 1. Saved room that already has a passphrase must NEVER be overwritten via invite link.
        app.saved_rooms.push(SavedRoomProfile {
            id: "saved-pw".to_string(),
            label: "Vault".to_string(),
            room_code: "VAULT001".to_string(),
            passphrase: Some("original-pass".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(owner.clone()),
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        });
        let attacker_invite = deeplink::OsfInviteLink {
            room_code: "VAULT001".to_string(),
            owner_pubkey: Some(owner.clone()),
            name: None,
            signal_server: None,
            relay_server: None,
            requires_passphrase: true,
        };
        app.join_room_from_invite(attacker_invite, Some("attacker-pass".to_string()), false);
        assert_eq!(
            app.saved_rooms[0].passphrase.as_deref(),
            Some("original-pass")
        );

        // 2. Owner-bound keyless saved room must NOT be mutated by an unbound invite link.
        app.saved_rooms.push(SavedRoomProfile {
            id: "saved-nopw".to_string(),
            label: "NoPwYet".to_string(),
            room_code: "KEYLESS1".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(owner.clone()),
            require_manual_approval: true,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        });
        let unbound_invite = deeplink::OsfInviteLink {
            room_code: "KEYLESS1".to_string(),
            owner_pubkey: None,
            name: None,
            signal_server: None,
            relay_server: None,
            requires_passphrase: true,
        };
        app.join_room_from_invite(unbound_invite, Some("unverified-pass".to_string()), false);
        assert_eq!(app.saved_rooms[1].passphrase, None);

        // 3. Matching-owner link fills a missing saved passphrase and resets open chat_room.
        let open_id = app
            .rooms
            .iter()
            .find(|r| r.saved_room_id.as_deref() == Some("saved-nopw"))
            .unwrap()
            .id
            .clone();
        app.room_by_id_mut(&open_id).unwrap().chat_room = "KEYLESS1".to_string();
        let owner_invite = deeplink::OsfInviteLink {
            room_code: "KEYLESS1".to_string(),
            owner_pubkey: Some(owner),
            name: None,
            signal_server: None,
            relay_server: None,
            requires_passphrase: true,
        };
        app.join_room_from_invite(owner_invite, Some("real-pass".to_string()), false);
        assert_eq!(app.saved_rooms[1].passphrase.as_deref(), Some("real-pass"));
        let room = app.room_by_id(&open_id).unwrap();
        assert_eq!(room.passphrase.as_deref(), Some("real-pass"));
        assert!(room.chat_room.is_empty(), "MQTT listener state must reset to reconnect");
    }

    #[test]
    fn apply_passphrase_to_open_room_queues_vlan_restart_and_clears_chat_room() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let id = app.create_quick_room_silent();
        let stop = Arc::new(AtomicBool::new(false));
        {
            let room = app.room_by_id_mut(&id).unwrap();
            room.chat_room = room.room_code.clone();
            room.vlan_stop = Some(stop.clone());
            room.vlan_stats.userspace_only.store(true, Ordering::Relaxed);
        }
        app.apply_passphrase_to_open_room(&id, Some("new-secret".to_string()));
        let room = app.room_by_id(&id).unwrap();
        assert_eq!(room.passphrase.as_deref(), Some("new-secret"));
        assert!(room.chat_room.is_empty());
        assert_eq!(room.vlan_restart_pending, Some(true));
        assert!(stop.load(Ordering::Relaxed));
        assert!(room.vlan_stop.is_none());
    }

    #[test]
    fn profile_auto_register_uri_scheme_defaults_true_and_roundtrips_false() {
        let minimal: OsfGuiProfile = serde_json::from_str("{}").unwrap();
        assert!(minimal.auto_register_uri_scheme);

        let mut app = test_app_skeleton();
        app.auto_register_uri_scheme = false;
        let profile = OsfGuiProfile::from_app(&app);
        let json = serde_json::to_string(&profile).unwrap();
        let decoded: OsfGuiProfile = serde_json::from_str(&json).unwrap();
        assert!(!decoded.auto_register_uri_scheme);
    }

    #[test]
    fn save_and_load_profile_roundtrip_protects_room_passphrase() {
        let dir = std::env::temp_dir().join(format!(
            "osf_gui_prof_sec_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile.json");

        let mut app = test_app_skeleton();
        app.saved_rooms.push(SavedRoomProfile {
            id: "saved-1".to_string(),
            label: "Secret".to_string(),
            room_code: "SECRET2026".to_string(),
            passphrase: Some("my-room-passphrase".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        });
        let profile = OsfGuiProfile::from_app(&app);
        save_profile_to_path(&path, &profile).unwrap();

        #[cfg(target_os = "windows")]
        {
            let disk_text = fs::read_to_string(&path).unwrap();
            assert!(!disk_text.contains("my-room-passphrase"));
            assert!(disk_text.contains(osf_core::secret_store::DPAPI_PREFIX));
        }

        match load_profile_from_path(&path) {
            ProfileLoadResult::Loaded(loaded) => {
                assert_eq!(
                    loaded.saved_rooms[0].passphrase.as_deref(),
                    Some("my-room-passphrase")
                );
            }
            other => panic!("expected Loaded, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    fn make_test_game(name: &str, appid: u32) -> DiscoveredGame {
        DiscoveredGame {
            appid,
            external_id: None,
            name: name.to_string(),
            install_dir: std::env::temp_dir().join(format!("osf_test_game_{appid}")),
            launch_exe: None,
            source: GameSource::Steam,
            is_patched: false,
            patch_state: PatchState::Vanilla,
            has_steam_api: true,
            has_eos_sdk: false,
        }
    }

    fn make_active_outgoing_transfer(id: &str, peer_ip: Ipv4Addr, path: &Path) -> ActiveTransfer {
        ActiveTransfer {
            id: id.to_string(),
            direction: TransferDirection::Outgoing,
            peer_name: "peer".to_string(),
            peer_ip,
            item_name: path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string(),
            source_path: Some(path.to_path_buf()),
            is_folder: false,
            bytes_transferred: 0,
            total_bytes: 10,
            files_completed: 0,
            total_files: 1,
            current_item: "file".to_string(),
            bytes_per_sec: 0.0,
            status: TransferStatus::InProgress,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    fn make_inspector_cache(idx: usize) -> GameInspectorCache {
        GameInspectorCache {
            idx,
            steam_libs: Vec::new(),
            eos_libs: Vec::new(),
            warnings: Vec::new(),
            active_cfg: None,
            cloud_dirs: Vec::new(),
            local_handler_path: None,
            applied_handler_manifest: None,
            patch_health: PatchHealthReport::default(),
        }
    }

    #[test]
    fn in_flight_flag_acquire_drop_and_panic_release() {
        let flag = InFlightFlag::new();
        assert!(!flag.is_busy());

        let g1 = flag.try_acquire().expect("first acquire should succeed");
        assert!(flag.is_busy());
        assert!(flag.try_acquire().is_none(), "second acquire must fail");

        drop(g1);
        assert!(!flag.is_busy());

        let flag_panic = flag.clone();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _g = flag_panic.try_acquire().expect("acquire before panic");
            panic!("boom");
        }));
        assert!(res.is_err());
        assert!(!flag.is_busy(), "guard drop must release flag on panic");
    }

    #[test]
    fn refresh_inspector_coalesces_pending_and_ignores_stale_gen() {
        let mut app = test_app_skeleton();
        app.games.push(make_test_game("G0", 100));
        app.games.push(make_test_game("G1", 101));
        app.games.push(make_test_game("G2", 102));

        // Inject a dummy channel sender so no worker thread is spawned during this unit test.
        let (req_tx, req_rx) = mpsc::channel::<InspectorRequest>();
        app.inspector_req_tx = Some(req_tx);

        // First selection schedules a scan for idx 0.
        app.selected_game = Some(0);
        app.ensure_inspector_for(0);
        let gen0 = app.inspector_gen;
        assert_eq!(app.inspector_in_flight_idx, Some(0));

        // Repeated frame calls to ensure_inspector_for(0) must NOT bump gen or re-enqueue.
        app.ensure_inspector_for(0);
        app.ensure_inspector_for(0);
        assert_eq!(app.inspector_gen, gen0);
        assert_eq!(req_rx.try_recv().unwrap().idx, 0);
        assert!(req_rx.try_recv().is_err());

        // Rapid selections switch in-flight index and advance generation.
        app.selected_game = Some(1);
        app.ensure_inspector_for(1);
        app.selected_game = Some(2);
        app.ensure_inspector_for(2);
        let current_gen = app.inspector_gen;
        assert_eq!(app.inspector_in_flight_idx, Some(2));
        assert!(current_gen > gen0);

        // Stale event for gen0 must be ignored and must NOT clear in-flight state.
        let _ = app.tx.send(WorkerEvent::InspectorReady {
            gen: gen0,
            cache: make_inspector_cache(0),
        });
        app.poll_worker();
        assert!(app.inspector_cache.is_none());
        assert_eq!(app.inspector_in_flight_idx, Some(2));

        // Fresh generation matching selected_game populates cache and clears in-flight state.
        let _ = app.tx.send(WorkerEvent::InspectorReady {
            gen: current_gen,
            cache: make_inspector_cache(2),
        });
        app.poll_worker();
        assert_eq!(app.inspector_cache.as_ref().map(|c| c.idx), Some(2));
        assert_eq!(app.inspector_in_flight_idx, None);

        // Calling ensure_inspector_for(2) again after cache is populated is a no-op.
        app.ensure_inspector_for(2);
        assert_eq!(app.inspector_gen, current_gen);
        assert_eq!(app.inspector_in_flight_idx, None);
    }

    #[test]
    fn start_outgoing_transfer_dedups_and_caps_concurrency() {
        let mut app = test_app_skeleton();
        let mut room = RoomSession::new_quick(1, "ABCDEF".to_string());
        let peer_ip = Ipv4Addr::new(10, 66, 0, 2);
        let path_a = PathBuf::from("/tmp/osf_a.bin");
        room.transfers
            .push(make_active_outgoing_transfer("t0", peer_ip, &path_a));
        let rid = room.id.clone();
        app.rooms.push(room);

        // Duplicate (peer_ip, path) is rejected.
        app.start_outgoing_transfer(&rid, "peer".to_string(), peer_ip, path_a.clone(), false);
        assert!(app.status_line.starts_with("ALREADY SENDING"));
        assert_eq!(app.rooms[0].transfers.len(), 1);

        // Fill up to MAX_CONCURRENT_OUTGOING_TRANSFERS with distinct paths.
        for i in 1..MAX_CONCURRENT_OUTGOING_TRANSFERS {
            let p = PathBuf::from(format!("/tmp/osf_file_{i}.bin"));
            app.rooms[0]
                .transfers
                .push(make_active_outgoing_transfer(&format!("t{i}"), peer_ip, &p));
        }
        assert_eq!(app.rooms[0].transfers.len(), MAX_CONCURRENT_OUTGOING_TRANSFERS);

        // Next distinct send must hit the cap.
        let extra = PathBuf::from("/tmp/osf_extra.bin");
        app.start_outgoing_transfer(&rid, "peer".to_string(), peer_ip, extra, false);
        assert!(app.status_line.starts_with("TRANSFER LIMIT REACHED"));
        assert_eq!(app.rooms[0].transfers.len(), MAX_CONCURRENT_OUTGOING_TRANSFERS);
    }

    #[test]
    fn poll_delayed_tasks_waits_for_deadline_and_clears_once() {
        let mut app = test_app_skeleton();
        let now = Instant::now();
        app.vlan_service_delayed_refresh_at = Some(now + Duration::from_secs(6));

        // Before deadline: remains scheduled, does not trigger refresh.
        app.poll_delayed_tasks(now + Duration::from_secs(2));
        assert!(app.vlan_service_delayed_refresh_at.is_some());
        assert!(!app.vlan_service_refreshing.is_busy());

        // At/after deadline: clears deadline and starts refresh.
        let deadline = app.vlan_service_delayed_refresh_at.unwrap();
        // Hold guard so the test doesn't spawn an OS service probe thread.
        let _held = app.vlan_service_refreshing.try_acquire().unwrap();
        app.poll_delayed_tasks(deadline);
        assert!(app.vlan_service_delayed_refresh_at.is_none());
    }

    fn make_sync_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "osf_gui_ini_sync_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_sync_test_game(name: &str, dir: &Path) -> DiscoveredGame {
        DiscoveredGame {
            source: GameSource::Steam,
            appid: 1234,
            external_id: None,
            name: name.to_string(),
            install_dir: dir.to_path_buf(),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: true,
            patch_state: PatchState::Patched,
        }
    }

    fn make_test_pubkey_hex(seed_byte: u8) -> String {
        let id = osf_vlan::NodeIdentity::from_secret_bytes([seed_byte; 32]);
        hex::encode(id.public_key_bytes())
    }

    #[test]
    fn remove_friend_and_upsert_friend_sync_open_and_closed_rooms_and_preserve_explicit_allowlist() {
        let root = make_sync_test_dir("friends");
        let dir_open = root.join("game_open");
        let dir_closed = root.join("game_closed");
        std::fs::create_dir_all(&dir_open).unwrap();
        std::fs::create_dir_all(&dir_closed).unwrap();

        let explicit_pk = make_test_pubkey_hex(1);
        let friend_pk = make_test_pubkey_hex(2);
        let other_pk = make_test_pubkey_hex(3);

        let mut app = test_app_skeleton();
        let mut open_room = RoomSession::new_quick(1, "OPENROOM123456".to_string());
        open_room.allowed_pubkeys.push(AllowedPeerEntry {
            label: "Explicit".to_string(),
            pubkey_hex: explicit_pk.clone(),
        });
        let open_id = open_room.id.clone();
        app.rooms.push(open_room);
        app.active_room_id = open_id;

        app.saved_rooms.push(SavedRoomProfile {
            id: "saved-closed".to_string(),
            label: "Closed Perm".to_string(),
            room_code: "CLOSEDROOM1234".to_string(),
            passphrase: None,
            allowed_pubkeys: vec![AllowedPeerEntry {
                label: "Explicit".to_string(),
                pubkey_hex: explicit_pk.clone(),
            }],
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        });

        let mut cfg_open = OsfConfig::default();
        cfg_open.room_code = "OPENROOM123456".to_string();
        cfg_open.allowed_pubkeys = vec![explicit_pk.clone()];
        let ini_open = dir_open.join("openspacefix.ini");
        cfg_open.save_to_file(&ini_open).unwrap();

        let mut cfg_closed = OsfConfig::default();
        cfg_closed.room_code = "CLOSEDROOM1234".to_string();
        cfg_closed.allowed_pubkeys = vec![explicit_pk.clone()];
        let ini_closed = dir_closed.join("openspacefix.ini");
        cfg_closed.save_to_file(&ini_closed).unwrap();

        app.games = vec![
            make_sync_test_game("Open Game", &dir_open),
            make_sync_test_game("Closed Game", &dir_closed),
        ];

        // Adding an untrusted friend should be a no-op (no toast).
        app.upsert_friend(&other_pk, "Untrusted", false).unwrap();
        assert!(app.status_toast.is_none());

        // Adding a trusted friend updates BOTH open and closed room configs.
        app.upsert_friend(&friend_pk, "Buddy", true).unwrap();
        let loaded_open = OsfConfig::from_file(&ini_open).unwrap();
        let loaded_closed = OsfConfig::from_file(&ini_closed).unwrap();
        assert!(loaded_open.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_open.allowed_pubkeys.contains(&explicit_pk));
        assert!(loaded_closed.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_closed.allowed_pubkeys.contains(&explicit_pk));
        let toast_msg = app.status_toast.as_ref().unwrap().message.clone();
        assert!(toast_msg.contains("2 GAME CONFIGS"), "got: {toast_msg}");

        // Untrusting the friend removes only friend_pk and preserves explicit_pk.
        app.status_toast = None;
        app.upsert_friend(&friend_pk, "Buddy", false).unwrap();
        let loaded_open = OsfConfig::from_file(&ini_open).unwrap();
        let loaded_closed = OsfConfig::from_file(&ini_closed).unwrap();
        assert!(!loaded_open.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_open.allowed_pubkeys.contains(&explicit_pk));
        assert!(!loaded_closed.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_closed.allowed_pubkeys.contains(&explicit_pk));
        assert!(app.status_toast.is_some());

        // Re-trusting then removing the friend strips friend_pk from both configs.
        app.upsert_friend(&friend_pk, "Buddy", true).unwrap();
        app.status_toast = None;
        app.remove_friend(&friend_pk);
        let loaded_open = OsfConfig::from_file(&ini_open).unwrap();
        let loaded_closed = OsfConfig::from_file(&ini_closed).unwrap();
        assert!(!loaded_open.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_open.allowed_pubkeys.contains(&explicit_pk));
        assert!(!loaded_closed.allowed_pubkeys.contains(&friend_pk));
        assert!(loaded_closed.allowed_pubkeys.contains(&explicit_pk));
        assert!(app
            .status_toast
            .as_ref()
            .unwrap()
            .message
            .contains("FRIEND REMOVED"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn set_room_co_hosts_syncs_allowed_and_approved_pubkeys_with_toast() {
        let root = make_sync_test_dir("cohosts");
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();
        let cohost_pk = make_test_pubkey_hex(11);

        let mut app = test_app_skeleton();
        // Room WITHOUT an allowlist: co-host must still sync into ApprovedPubkeys.
        let room = RoomSession::new_quick(1, "COHOSTROOM1234".to_string());
        let rid = room.id.clone();
        app.rooms.push(room);
        app.active_room_id = rid.clone();

        let mut cfg = OsfConfig::default();
        cfg.room_code = "COHOSTROOM1234".to_string();
        cfg.require_peer_approval = true;
        let ini = dir.join("openspacefix.ini");
        cfg.save_to_file(&ini).unwrap();
        app.games = vec![make_sync_test_game("Coop", &dir)];

        app.set_room_co_hosts(
            &rid,
            vec![AllowedPeerEntry {
                label: "CoHost".to_string(),
                pubkey_hex: cohost_pk.clone(),
            }],
        );
        let loaded = OsfConfig::from_file(&ini).unwrap();
        assert!(loaded.approved_pubkeys.contains(&cohost_pk));
        assert!(loaded.allowed_pubkeys.is_empty());
        let msg = app.status_toast.as_ref().unwrap().message.clone();
        assert!(msg.contains("1 GAME CONFIG"), "got: {msg}");

        // Removing the co-host revokes it from ApprovedPubkeys.
        app.status_toast = None;
        app.set_room_co_hosts(&rid, Vec::new());
        let loaded = OsfConfig::from_file(&ini).unwrap();
        assert!(!loaded.approved_pubkeys.contains(&cohost_pk));
        assert!(app.status_toast.is_some());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn permanent_room_mixed_edit_auto_syncs_revocation_and_prompts_for_disruptive_changes() {
        let root = make_sync_test_dir("mixed_edit");
        let dir_a = root.join("game_a");
        let dir_b = root.join("game_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        let keep_pk = make_test_pubkey_hex(21);
        let revoked_pk = make_test_pubkey_hex(22);
        let owner_pk = make_test_pubkey_hex(23);

        let mut app = test_app_skeleton();
        app.saved_rooms.push(SavedRoomProfile {
            id: "perm-1".to_string(),
            label: "Raid Night".to_string(),
            room_code: "NEWCODE1234567".to_string(),
            passphrase: Some("SuperSecretPass!".to_string()),
            allowed_pubkeys: vec![AllowedPeerEntry {
                label: "Keep".to_string(),
                pubkey_hex: keep_pk.clone(),
            }],
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: Some(owner_pk.clone()),
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: Some("tls://sig.example:39660".to_string()),
            relay_server: Some("sig.example:39661".to_string()),
            auto_connect_on_startup: false,
        });

        // Both games still have OLD code, stale manual passphrase, and revoked_pk.
        let mut cfg = OsfConfig::default();
        cfg.room_code = "OLDCODE1234567".to_string();
        cfg.room_passphrase = Some("OldPlainPass".to_string());
        cfg.allowed_pubkeys = vec![keep_pk.clone(), revoked_pk.clone()];
        cfg.signaling_server = "mqtts://broker.emqx.io:8883".to_string();
        cfg.relay_server = "auto".to_string();
        let ini_a = dir_a.join("openspacefix.ini");
        let ini_b = dir_b.join("openspacefix.ini");
        cfg.save_to_file(&ini_a).unwrap();
        cfg.save_to_file(&ini_b).unwrap();

        app.games = vec![
            make_sync_test_game("Game A", &dir_a),
            make_sync_test_game("Game B", &dir_b),
        ];

        // 1. Non-disruptive revocation syncs immediately using code pair.
        let sync_res =
            app.sync_non_disruptive_trust_for_code_pair("OLDCODE1234567", "NEWCODE1234567");
        app.report_ini_sync_result("ROOM TRUST SYNCED", &sync_res);
        let after_rev_a = OsfConfig::from_file(&ini_a).unwrap();
        assert!(!after_rev_a.allowed_pubkeys.contains(&revoked_pk));
        assert!(after_rev_a.allowed_pubkeys.contains(&keep_pk));
        // Disruptive fields untouched before confirmation.
        assert_eq!(after_rev_a.room_code, "OLDCODE1234567");
        assert_eq!(after_rev_a.room_passphrase.as_deref(), Some("OldPlainPass"));

        // 2. Queue disruptive confirmation modal and verify passphrase redaction.
        let target_key =
            crate::rooms::derive_room_key_opt("NEWCODE1234567", Some("SuperSecretPass!"))
                .map(hex::encode);
        app.queue_room_disruptive_ini_sync(
            "OLDCODE1234567",
            "Permanent Room 'Raid Night' updated".to_string(),
            "NEWCODE1234567",
            target_key.clone(),
            "tls://sig.example:39660",
            "sig.example:39661",
            Some(owner_pk.clone()),
        );
        let pending = app.pending_ini_sync_confirm.as_mut().unwrap();
        assert_eq!(pending.targets.len(), 2);
        let joined_changes = pending.changes.join("\n");
        assert!(
            !joined_changes.contains("SuperSecretPass!")
                && !joined_changes.contains("OldPlainPass"),
            "plaintext passphrase leaked into modal changes: {joined_changes}"
        );
        assert!(joined_changes.contains("Passphrase / RoomKey: updated"));
        assert!(joined_changes.contains("RoomCode: OLDCODE1234567 -> NEWCODE1234567"));
        assert!(joined_changes.contains("OwnerPubkey:"));

        // Select ONLY Game A.
        pending.targets[0].selected = true;
        pending.targets[1].selected = false;

        let (reason, res) = app.apply_pending_ini_sync_confirm().unwrap();
        assert_eq!(res.updated_games, 1);
        assert_eq!(res.updated_files, 1);
        app.report_ini_sync_result(&reason, &res);

        let final_a = OsfConfig::from_file(&ini_a).unwrap();
        assert_eq!(final_a.room_code, "NEWCODE1234567");
        assert_eq!(final_a.room_key, target_key);
        assert!(final_a.room_passphrase.is_none());
        assert_eq!(final_a.signaling_server, "tls://sig.example:39660");
        assert_eq!(final_a.relay_server, "sig.example:39661");
        assert_eq!(final_a.owner_pubkey.as_deref(), Some(owner_pk.as_str()));

        let final_b = OsfConfig::from_file(&ini_b).unwrap();
        assert_eq!(final_b.room_code, "OLDCODE1234567");
        assert!(!final_b.allowed_pubkeys.contains(&revoked_pk));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn global_server_edit_smart_matching_skips_room_overrides_and_custom_patches() {
        let root = make_sync_test_dir("global_srv");
        let dir_match = root.join("match");
        let dir_override = root.join("override");
        let dir_custom = root.join("custom");
        std::fs::create_dir_all(&dir_match).unwrap();
        std::fs::create_dir_all(&dir_override).unwrap();
        std::fs::create_dir_all(&dir_custom).unwrap();

        let mut app = test_app_skeleton();
        app.saved_rooms.push(SavedRoomProfile {
            id: "ov".to_string(),
            label: "Override Room".to_string(),
            room_code: "OVERRIDEROOM12".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: None,
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: Some("mqtts://broker.emqx.io:8883".to_string()),
            relay_server: None,
            auto_connect_on_startup: false,
        });

        let mut c_match = OsfConfig::default();
        c_match.room_code = "NORMALROOM1234".to_string();
        c_match.signaling_server = "mqtts://broker.emqx.io:8883".to_string();
        c_match
            .save_to_file(&dir_match.join("openspacefix.ini"))
            .unwrap();

        let mut c_override = OsfConfig::default();
        c_override.room_code = "OVERRIDEROOM12".to_string();
        c_override.signaling_server = "mqtts://broker.emqx.io:8883".to_string();
        c_override
            .save_to_file(&dir_override.join("openspacefix.ini"))
            .unwrap();

        let mut c_custom = OsfConfig::default();
        c_custom.room_code = "NORMALROOM1234".to_string();
        c_custom.signaling_server = "tls://custom.example:39660".to_string();
        c_custom
            .save_to_file(&dir_custom.join("openspacefix.ini"))
            .unwrap();

        app.games = vec![
            make_sync_test_game("Matching Game", &dir_match),
            make_sync_test_game("Room Override Game", &dir_override),
            make_sync_test_game("Custom Patch Game", &dir_custom),
        ];

        app.queue_global_server_ini_sync(
            true,
            "mqtts://broker.emqx.io:8883",
            "tls://new.example:39660",
        );
        let pending = app.pending_ini_sync_confirm.as_ref().unwrap();
        assert_eq!(pending.targets.len(), 1);
        assert_eq!(pending.targets[0].game_name, "Matching Game");

        let (_, res) = app.apply_pending_ini_sync_confirm().unwrap();
        assert_eq!(res.updated_games, 1);
        assert_eq!(
            OsfConfig::from_file(&dir_match.join("openspacefix.ini"))
                .unwrap()
                .signaling_server,
            "tls://new.example:39660"
        );
        assert_eq!(
            OsfConfig::from_file(&dir_override.join("openspacefix.ini"))
                .unwrap()
                .signaling_server,
            "mqtts://broker.emqx.io:8883"
        );
        assert_eq!(
            OsfConfig::from_file(&dir_custom.join("openspacefix.ini"))
                .unwrap()
                .signaling_server,
            "tls://custom.example:39660"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn live_room_code_change_queues_disruptive_confirm_only_when_games_match() {
        let root = make_sync_test_dir("live_code");
        let dir = root.join("game");
        std::fs::create_dir_all(&dir).unwrap();

        let mut app = test_app_skeleton();
        let mut cfg = OsfConfig::default();
        cfg.room_code = "ABC123".to_string();
        cfg.signaling_server = "tls://custom.example:39660".to_string();
        let ini = dir.join("openspacefix.ini");
        cfg.save_to_file(&ini).unwrap();
        app.games = vec![make_sync_test_game("Quick Game", &dir)];

        // Non-matching old code queues nothing.
        app.queue_room_disruptive_ini_sync(
            "ZZZZZZ",
            "Room code changed".to_string(),
            "NEW999",
            None,
            "",
            "",
            None,
        );
        assert!(app.pending_ini_sync_confirm.is_none());

        // Matching old code queues confirmation and preserves custom signaling server.
        app.queue_room_disruptive_ini_sync(
            "ABC123",
            "Room code changed (ABC123 -> NEW999)".to_string(),
            "NEW999",
            None,
            "",
            "",
            None,
        );
        let pending = app.pending_ini_sync_confirm.as_ref().unwrap();
        assert_eq!(pending.targets.len(), 1);
        let (_, res) = app.apply_pending_ini_sync_confirm().unwrap();
        assert_eq!(res.updated_files, 1);

        let loaded = OsfConfig::from_file(&ini).unwrap();
        assert_eq!(loaded.room_code, "NEW999");
        assert_eq!(loaded.signaling_server, "tls://custom.example:39660");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_firewall_profile_converts_referencing_rooms_to_inline_rules() {
        let mut app = test_app_skeleton();
        let rs = osf_vlan::BuiltinFirewallTemplate::Valheim.to_rule_set();
        app.firewall_profiles.push(SavedFirewallProfile {
            id: "fp-val".to_string(),
            name: "Valheim Custom".to_string(),
            rule_set: rs.clone(),
        });
        let saved_sel = RoomFirewallSelection::SavedProfile {
            profile_id: "fp-val".to_string(),
        };
        let saved = SavedRoomProfile {
            id: "perm-val".to_string(),
            label: "Valheim Room".to_string(),
            room_code: "VALHEIM2026ABC".to_string(),
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: true,
            vlan_preset_idx: saved_sel.legacy_preset_idx(),
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: Some(saved_sel.clone()),
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let mut open = RoomSession::from_saved(&saved, &app.firewall_profiles);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        open.vlan_ctrl_tx = Some(tx);
        app.saved_rooms.push(saved);
        app.rooms.push(open);
        app.perm_modal_firewall = saved_sel;

        app.delete_firewall_profile("fp-val");

        assert!(app.firewall_profiles.is_empty());
        let expected = RoomFirewallSelection::InlineRules {
            rule_set: rs.clone(),
        };
        assert_eq!(app.saved_rooms[0].firewall_selection, Some(expected.clone()));
        assert_eq!(app.rooms[0].firewall_selection, expected);
        assert_eq!(app.perm_modal_firewall, expected);

        let cmd = rx.try_recv().expect("expected UpdateFilter command");
        match cmd {
            osf_vlan::VlanControlCommand::UpdateFilter(f) => {
                assert_eq!(f.preset, osf_vlan::VlanPreset::RuleSet(rs));
            }
            other => panic!("expected UpdateFilter, got {other:?}"),
        }
    }

    #[test]
    fn startup_queues_auto_connect_rooms_and_reconnect_respects_stop_and_mismatch() {
        let mut app = test_app_skeleton();
        let saved_auto = SavedRoomProfile {
            id: "auto-room".to_string(),
            label: "Always On".to_string(),
            room_code: "ALWAYSON2026ABCD".to_string(),
            passphrase: Some("pw".to_string()),
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_hosts: Vec::new(),
            owner_pubkey: None,
            require_manual_approval: false,
            vlan_preset_idx: 0,
            vlan_custom_ip: String::new(),
            vlan_custom_port_start: "25565".to_string(),
            vlan_custom_port_end: "25575".to_string(),
            firewall_selection: Some(RoomFirewallSelection::GeneralLan),
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: true,
        };
        let saved_manual = SavedRoomProfile {
            id: "manual-room".to_string(),
            label: "Manual Only".to_string(),
            room_code: "MANUALROOM2026AB".to_string(),
            auto_connect_on_startup: false,
            ..saved_auto.clone()
        };
        app.saved_rooms.push(saved_auto);
        app.saved_rooms.push(saved_manual);

        app.queue_auto_connect_rooms_on_startup();
        assert_eq!(app.rooms.len(), 1);
        assert_eq!(app.rooms[0].saved_room_id.as_deref(), Some("auto-room"));
        assert_eq!(app.pending_auto_vlan_room_ids, vec![app.rooms[0].id.clone()]);

        // When service is not ready, draining queue clears it without popping the UAC modal.
        app.vlan_service_status = VlanServiceStatus::default();
        app.process_pending_auto_vlan_starts();
        assert!(app.pending_auto_vlan_room_ids.is_empty());
        assert!(!app.vlan_service_modal_open);

        // User stop disables reconnect timer & marks vlan_user_stopped
        let rid = app.rooms[0].id.clone();
        app.rooms[0].vlan_next_reconnect_at = Some(Instant::now() + Duration::from_secs(5));
        app.stop_vlan_for(&rid);
        assert!(app.rooms[0].vlan_user_stopped);
        assert!(app.rooms[0].vlan_next_reconnect_at.is_none());

        // Toggling auto-connect off syncs both saved_rooms and open room
        app.set_saved_room_auto_connect("auto-room", false);
        assert!(!app.saved_rooms[0].auto_connect_on_startup);
        assert!(!app.rooms[0].auto_connect_on_startup);

        // Backoff timer clears and does not fire when ownership mismatch is set
        app.rooms[0].auto_connect_on_startup = true;
        app.rooms[0].vlan_user_stopped = false;
        *app.rooms[0].vlan_stats.ownership_mismatch.lock().unwrap() = Some("mismatch".to_string());
        app.rooms[0].vlan_next_reconnect_at = Some(Instant::now() + Duration::from_secs(3));
        assert!(app.tick_auto_reconnect_rooms().is_none());
        assert!(app.rooms[0].vlan_next_reconnect_at.is_none());
    }

    #[test]
    fn chat_received_sanitizes_remote_text_and_caps_chat_log() {
        let mut app = test_app_skeleton();
        app.notify_room_chat = false;
        let saved = SavedRoomProfile {
            id: "chat-sec".to_string(),
            label: "Chat Sec".to_string(),
            room_code: "CHATSEC2026ABCDE".to_string(),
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
            firewall_selection: Some(RoomFirewallSelection::GeneralLan),
            lan_bridge: osf_vlan::LanBridgeConfig::default(),
            accepted_bridge_routes: Vec::new(),
            signal_server: None,
            relay_server: None,
            auto_connect_on_startup: false,
        };
        let room = RoomSession::from_saved(&saved, &app.firewall_profiles);
        let room_id = room.id.clone();
        app.rooms.push(room);

        for i in 0..550 {
            let (sender_name, body) = if i == 549 {
                (
                    Some("Bob\u{202E}\nFake".to_string()),
                    Some("hi\u{202E}\r\n[Admin] spoof".to_string()),
                )
            } else {
                (Some("Alice".to_string()), Some(format!("msg {i}")))
            };
            app.tx
                .send(WorkerEvent::ChatReceived {
                    room_id: room_id.clone(),
                    listener_gen: 0,
                    line: String::new(),
                    verified_pubkey_hex: None,
                    sender_name,
                    body,
                })
                .unwrap();
        }

        app.poll_worker();

        let room = app.room_by_id(&room_id).expect("room exists");
        assert!(
            room.chat_log.len() <= 500,
            "chat_log exceeded cap: {}",
            room.chat_log.len()
        );
        for entry in &room.chat_log {
            assert!(
                !entry.contains('\u{202E}') && !entry.contains('\n') && !entry.contains('\r'),
                "unsanitized chat entry: {entry:?}"
            );
        }
    }

    #[test]
    fn incoming_transfer_sender_resolver_rejects_v1_unapproved_and_ip_mismatch() {
        let friend_id = NodeIdentity::generate();
        let stranger_id = NodeIdentity::generate();
        let friend_pk = friend_id.public_key_hex();
        let friend_ip = Ipv4Addr::new(10, 66, 0, 12);
        let other_ip = Ipv4Addr::new(10, 66, 0, 99);
        let approved = vec![osf_vlan::ApprovedPeerInfo {
            peer_id: "frnd0001".to_string(),
            name: "Alice".to_string(),
            virtual_ip: friend_ip,
            direct: true,
            fingerprint: friend_id.fingerprint(),
            pubkey_hex: friend_pk.clone(),
        }];

        // Unauthenticated OSFT v1 (None / empty) must NEVER resolve via peer_ip fallback.
        assert!(resolve_verified_incoming_transfer_sender(None, friend_ip, &approved).is_none());
        assert!(
            resolve_verified_incoming_transfer_sender(Some("  "), friend_ip, &approved).is_none()
        );

        // Unapproved Ed25519 key claiming friend_ip must be rejected.
        assert!(resolve_verified_incoming_transfer_sender(
            Some(&stranger_id.public_key_hex()),
            friend_ip,
            &approved
        )
        .is_none());

        // Approved Ed25519 key arriving from mismatched source IP must be rejected.
        assert!(resolve_verified_incoming_transfer_sender(
            Some(&friend_pk),
            other_ip,
            &approved
        )
        .is_none());

        // Matching verified key + matching virtual_ip succeeds (case-insensitive hex).
        let ok = resolve_verified_incoming_transfer_sender(
            Some(&friend_pk.to_ascii_uppercase()),
            friend_ip,
            &approved,
        )
        .expect("verified approved peer matches");
        assert_eq!(ok.peer_id, "frnd0001");
    }

    #[test]
    fn linux_reboot_prompt_only_triggers_on_linux_first_install() {
        let not_installed = VlanServiceStatus::default();
        let ready = VlanServiceStatus {
            state: VlanServiceState::LinuxCapHelperReady {
                binary_path: PathBuf::from("/usr/local/lib/openspacefix/osf-vlan"),
            },
            ..VlanServiceStatus::default()
        };

        assert!(should_prompt_linux_reboot_after_install(
            true,
            "INSTALL",
            &not_installed
        ));
        assert!(!should_prompt_linux_reboot_after_install(
            true, "INSTALL", &ready
        ));
        assert!(!should_prompt_linux_reboot_after_install(
            true,
            "UNINSTALL",
            &not_installed
        ));
        assert!(!should_prompt_linux_reboot_after_install(
            false,
            "INSTALL",
            &not_installed
        ));
    }

    #[test]
    fn stale_listener_gen_events_are_ignored() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let room_id = app.create_quick_room_silent();
        let old_gen = app.room_by_id(&room_id).unwrap().listener_gen;
        app.room_by_id_mut(&room_id).unwrap().stop_listener();
        let new_gen = app.room_by_id(&room_id).unwrap().listener_gen;
        assert_ne!(old_gen, new_gen);

        let stale_member = MqttMember {
            peer_id: "oldpeer1".to_string(),
            steam_id: 0,
            name: "Stale".to_string(),
            app_id: 0,
            direct: false,
            status: String::new(),
            connect: String::new(),
            pubkey_hex: None,
        };
        app.tx
            .send(WorkerEvent::PeerSeen {
                room_id: room_id.clone(),
                listener_gen: old_gen,
                member: stale_member,
            })
            .unwrap();
        app.tx
            .send(WorkerEvent::ChatReceived {
                room_id: room_id.clone(),
                listener_gen: old_gen,
                line: "stale msg".to_string(),
                verified_pubkey_hex: None,
                sender_name: Some("Stale".to_string()),
                body: Some("old".to_string()),
            })
            .unwrap();
        app.poll_worker();
        let room = app.room_by_id(&room_id).unwrap();
        assert!(room.members.is_empty());
        assert!(room.chat_log.is_empty());

        let fresh_member = MqttMember {
            peer_id: "newpeer1".to_string(),
            steam_id: 0,
            name: "Fresh".to_string(),
            app_id: 0,
            direct: false,
            status: String::new(),
            connect: String::new(),
            pubkey_hex: None,
        };
        app.tx
            .send(WorkerEvent::PeerSeen {
                room_id: room_id.clone(),
                listener_gen: new_gen,
                member: fresh_member,
            })
            .unwrap();
        app.tx
            .send(WorkerEvent::ChatReceived {
                room_id: room_id.clone(),
                listener_gen: new_gen,
                line: "fresh msg".to_string(),
                verified_pubkey_hex: None,
                sender_name: Some("Fresh".to_string()),
                body: Some("hi".to_string()),
            })
            .unwrap();
        app.poll_worker();
        let room = app.room_by_id(&room_id).unwrap();
        assert_eq!(room.members.len(), 1);
        assert_eq!(room.members[0].peer_id, "newpeer1");
        assert_eq!(room.chat_log.len(), 1);

        // Stale PeerLeft must not remove the fresh peer; current listener_gen does.
        app.tx
            .send(WorkerEvent::PeerLeft {
                room_id: room_id.clone(),
                listener_gen: old_gen,
                peer_id: "newpeer1".to_string(),
            })
            .unwrap();
        app.poll_worker();
        assert_eq!(app.room_by_id(&room_id).unwrap().members.len(), 1);

        app.tx
            .send(WorkerEvent::PeerLeft {
                room_id: room_id.clone(),
                listener_gen: new_gen,
                peer_id: "newpeer1".to_string(),
            })
            .unwrap();
        app.poll_worker();
        assert!(app.room_by_id(&room_id).unwrap().members.is_empty());
    }

    #[test]
    fn stale_vlan_gen_and_stopping_guard_block_trust_bleed_and_double_start() {
        let mut app = test_app_skeleton();
        app.signal_server = "127.0.0.1:1".to_string();
        let room_id = app.create_quick_room_silent();
        let peer_pk = hex::encode(osf_vlan::NodeIdentity::generate().public_key_bytes());
        {
            let room = app.room_by_id_mut(&room_id).unwrap();
            room.vlan_gen = 2;
            room.vlan_stopping = true;
            room.vlan_restart_pending = Some(true);
            room.vlan_stats.can_approve.store(true, Ordering::Relaxed);
        }

        // 1. Late PeerApproved from old vlan_gen or while vlan_stopping must be ignored.
        app.tx
            .send(WorkerEvent::VlanEventReceived {
                room_id: room_id.clone(),
                vlan_gen: 1,
                event: VlanEvent::PeerApproved {
                    peer_id: "oldpeer1".to_string(),
                    name: "OldPeer".to_string(),
                    pubkey_hex: peer_pk.clone(),
                    added_to_allowlist: false,
                },
            })
            .unwrap();
        app.tx
            .send(WorkerEvent::VlanEventReceived {
                room_id: room_id.clone(),
                vlan_gen: 2,
                event: VlanEvent::PeerApproved {
                    peer_id: "stopping1".to_string(),
                    name: "StoppingPeer".to_string(),
                    pubkey_hex: peer_pk,
                    added_to_allowlist: false,
                },
            })
            .unwrap();
        app.poll_worker();
        assert!(app.room_by_id(&room_id).unwrap().approved_pubkeys.is_empty());

        // 2. Starting a transport session while vlan_stopping must be blocked.
        app.start_userspace_file_share_for(&room_id);
        assert!(app.status_line.contains("STOPPING"));
        assert!(app.room_by_id(&room_id).unwrap().vlan_stop.is_none());

        // 3. Mismatched VlanStopped must not clear vlan_stopping or consume vlan_restart_pending.
        app.tx
            .send(WorkerEvent::VlanStopped {
                room_id: room_id.clone(),
                vlan_gen: 1,
                userspace_only: false,
                result: Ok(()),
            })
            .unwrap();
        app.poll_worker();
        let room = app.room_by_id(&room_id).unwrap();
        assert!(room.vlan_stopping);
        assert_eq!(room.vlan_restart_pending, Some(true));
    }

    #[test]
    fn stopping_vlan_does_not_respawn_transfer_listener_or_publish_stale_ip() {
        let mut app = test_app_skeleton();
        let mut room = RoomSession::new_quick(1, "32AADT".to_string());
        let ip = Ipv4Addr::new(10, 69, 207, 157);
        room.vlan_stats.running.store(true, Ordering::Relaxed);
        *room.vlan_stats.local_ip.lock().unwrap() = Some(ip);
        room.vlan_stop = Some(Arc::new(AtomicBool::new(false)));
        room.transfer_listener_ip = Some(ip);
        let listener_stop = Arc::new(AtomicBool::new(false));
        room.transfer_listener_stop = Some(Arc::clone(&listener_stop));
        let room_id = room.id.clone();
        app.rooms.push(room);
        app.active_room_id = room_id.clone();

        assert_eq!(
            app.active_vlan_state().map(|s| s.local_vlan_ip),
            Some(ip.to_string())
        );

        // Stopping clears transfer_listener_ip and sets vlan_stopping=true while worker is
        // still tearing down (stats.running and stats.local_ip still set).
        app.stop_vlan_for(&room_id);
        assert!(listener_stop.load(Ordering::Relaxed));
        assert!(app.room_by_id(&room_id).unwrap().vlan_stopping);
        assert!(app.active_vlan_state().is_none());

        // Next UI frame: ensure_transfer_listeners must NOT respawn a second listener on `ip`.
        app.ensure_transfer_listeners();
        let room = app.room_by_id(&room_id).unwrap();
        assert!(
            room.transfer_listener_ip.is_none(),
            "stopping VLAN must not respawn transfer listener (causes WSAEADDRINUSE / 10048)"
        );
        assert!(room.transfer_listener_stop.is_none());
    }

    #[test]
    fn stopping_userspace_file_share_logs_no_tun_and_skips_service_refresh() {
        let mut app = test_app_skeleton();
        let mut room = RoomSession::new_quick(1, "32AADT".to_string());
        room.vlan_gen = 3;
        room.vlan_stats.running.store(true, Ordering::Relaxed);
        room.vlan_stats
            .userspace_only
            .store(true, Ordering::Relaxed);
        room.vlan_stop = Some(Arc::new(AtomicBool::new(false)));
        let room_id = room.id.clone();
        app.rooms.push(room);
        app.active_room_id = room_id.clone();

        app.stop_vlan_for(&room_id);
        assert!(
            app.status_line.starts_with("STOPPING FILE SHARE (NO TUN)"),
            "unexpected status line: {}",
            app.status_line
        );

        // Worker clears stats.userspace_only before sending VlanStopped { userspace_only: true }.
        app.room_by_id(&room_id)
            .unwrap()
            .vlan_stats
            .running
            .store(false, Ordering::Relaxed);
        app.tx
            .send(WorkerEvent::VlanStopped {
                room_id: room_id.clone(),
                vlan_gen: 3,
                userspace_only: true,
                result: Ok(()),
            })
            .unwrap();
        app.poll_worker();

        assert!(
            app.status_line.starts_with("FILE SHARE (NO TUN) STOPPED"),
            "unexpected stopped status: {}",
            app.status_line
        );
        assert!(
            app.vlan_service_delayed_refresh_at.is_none(),
            "stopping NO-TUN file share should not schedule a service refresh"
        );
    }

    #[test]
    fn close_perm_modal_clears_passphrase_and_resets_visibility() {
        let mut app = test_app_skeleton();
        app.perm_modal_open = true;
        app.perm_modal_edit_id = Some("saved-1".to_string());
        app.perm_modal_passphrase = "super-secret-modal-pw".to_string();
        app.perm_modal_show_pass = true;
        app.perm_modal_error = Some("some error".to_string());

        app.close_perm_modal();
        assert!(!app.perm_modal_open);
        assert!(app.perm_modal_edit_id.is_none());
        assert!(app.perm_modal_passphrase.is_empty());
        assert!(!app.perm_modal_show_pass);
        assert!(app.perm_modal_error.is_none());
    }

    #[test]
    fn wrapper_selection_for_asset_maps_all_five_assets() {
        assert_eq!(
            OsfGuiApp::wrapper_selection_for_asset("steam_api64.dll"),
            Some([true, false, false, false, false])
        );
        assert_eq!(
            OsfGuiApp::wrapper_selection_for_asset("steam_api64-experimental.dll"),
            Some([false, true, false, false, false])
        );
        assert_eq!(
            OsfGuiApp::wrapper_selection_for_asset("steam_api.dll"),
            Some([false, false, true, false, false])
        );
        assert_eq!(
            OsfGuiApp::wrapper_selection_for_asset("steam_api-experimental.dll"),
            Some([false, false, false, true, false])
        );
        assert_eq!(
            OsfGuiApp::wrapper_selection_for_asset("libsteam_api.so"),
            Some([false, false, false, false, true])
        );
        assert_eq!(OsfGuiApp::wrapper_selection_for_asset("unknown.dll"), None);
    }

    #[test]
    fn open_wrapper_download_modal_for_preselects_required_dll_and_sets_reason() {
        let mut app = test_app_skeleton();
        app.wrapper_dl_last_result = Some("stale".to_string());
        app.open_wrapper_download_modal_for(PendingWrapperPatch {
            game_name: "Lethal Company".to_string(),
            install_dir: PathBuf::from("C:/Games/Lethal"),
            cfg: OsfConfig::default(),
            experimental: true,
            handler: None,
            target_asset: "steam_api64-experimental.dll",
        });

        assert!(app.wrapper_dl_open);
        assert!(app.pending_patch_after_wrapper_dl.is_some());
        assert_eq!(app.wrapper_dl_selected, [false, true, false, false, false]);
        assert!(app.wrapper_dl_last_result.is_none());
        let reason = app.wrapper_dl_reason.as_deref().unwrap_or("");
        assert!(reason.contains("steam_api64-experimental.dll"));
        assert!(reason.contains("Lethal Company"));
        assert!(reason.contains("DOWNLOAD & PATCH"));
        assert!(app.status_line.contains("WRAPPER MISSING"));

        // Opening normally clears both the reason banner and pending auto-patch.
        app.open_wrapper_download_modal();
        assert!(app.wrapper_dl_open);
        assert!(app.wrapper_dl_reason.is_none());
        assert!(app.pending_patch_after_wrapper_dl.is_none());
    }

    #[test]
    fn patch_unavailable_reason_blocks_unsupported_games_without_handler() {
        let mk = |steam: bool, eos: bool| DiscoveredGame {
            source: GameSource::Epic,
            appid: 0,
            external_id: None,
            name: "Test".to_string(),
            install_dir: PathBuf::from("C:/Games/Test"),
            launch_exe: None,
            has_steam_api: steam,
            has_eos_sdk: eos,
            is_patched: false,
            patch_state: PatchState::Vanilla,
        };
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(true, false), false).is_none());
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(true, true), false).is_none());
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(false, true), true).is_none());
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(false, false), true).is_none());
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(false, true), false)
            .unwrap()
            .contains("EOSSDK-only"));
        assert!(OsfGuiApp::patch_unavailable_reason(&mk(false, false), false)
            .unwrap()
            .contains("Unsupported"));
    }

    #[test]
    fn request_patch_refuses_eossdk_only_and_no_api_games_without_handler() {
        let root = make_sync_test_dir("refuse_noop_gui");
        let eos_dir = root.join("Brotato");
        let eos_bin = eos_dir.join("Engine/Binaries/Win64");
        fs::create_dir_all(&eos_bin).unwrap();
        fs::write(eos_bin.join("EOSSDK-Win64-Shipping.dll"), b"ORIG_EOS").unwrap();

        let no_api_dir = root.join("StrandedDeep");
        fs::create_dir_all(&no_api_dir).unwrap();
        fs::write(no_api_dir.join("Photon3Unity3D.dll"), b"PHOTON").unwrap();

        let mut app = test_app_skeleton();
        app.games = vec![
            DiscoveredGame {
                source: GameSource::Epic,
                appid: 0,
                external_id: Some("BrotatoNoHandlerTest".to_string()),
                name: "Brotato".to_string(),
                install_dir: eos_dir.clone(),
                launch_exe: None,
                has_steam_api: false,
                has_eos_sdk: true,
                is_patched: false,
                patch_state: PatchState::Vanilla,
            },
            DiscoveredGame {
                source: GameSource::Epic,
                appid: 0,
                external_id: Some("StrandedNoHandlerTest".to_string()),
                name: "Stranded Deep".to_string(),
                install_dir: no_api_dir.clone(),
                launch_exe: None,
                has_steam_api: false,
                has_eos_sdk: false,
                is_patched: false,
                patch_state: PatchState::Vanilla,
            },
        ];

        app.request_patch_with_cfg(0, OsfConfig::default(), false);
        assert!(app.pending_patch_confirm.is_none());
        assert!(!app.games[0].is_patched);
        assert!(!eos_dir.join(".osf_backup").exists());
        assert!(!eos_dir.join("openspacefix.ini").exists());
        assert!(app.status_line.contains("CANNOT PATCH Brotato"));

        app.request_patch_with_cfg(1, OsfConfig::default(), false);
        assert!(app.pending_patch_confirm.is_none());
        assert!(!app.games[1].is_patched);
        assert!(!no_api_dir.join(".osf_backup").exists());
        assert!(!no_api_dir.join("openspacefix.ini").exists());
        assert!(app.status_line.contains("CANNOT PATCH Stranded Deep"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wrapper_download_done_auto_patches_pending_game_and_closes_modal() {
        let root = make_sync_test_dir("auto_patch_after_dl");
        let game_dir = root.join("SteamGame");
        let dl_dir = root.join("dl");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(&dl_dir).unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"ORIG_STEAM").unwrap();
        fs::write(dl_dir.join("steam_api64.dll"), b"WRAPPER_STEAM").unwrap();

        let mut app = test_app_skeleton();
        app.games = vec![DiscoveredGame {
            source: GameSource::Steam,
            appid: 480,
            external_id: None,
            name: "Steam Game".to_string(),
            install_dir: game_dir.clone(),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: false,
            patch_state: PatchState::Vanilla,
        }];
        app.open_wrapper_download_modal_for(PendingWrapperPatch {
            game_name: "Steam Game".to_string(),
            install_dir: game_dir.clone(),
            cfg: OsfConfig::default(),
            experimental: false,
            handler: None,
            target_asset: "steam_api64.dll",
        });
        assert!(app.wrapper_dl_open);

        app.tx
            .send(WorkerEvent::WrapperDownloadDone {
                dest: dl_dir,
                result: Ok(osf_core::wrapper_updater::SyncReport {
                    used_manifest: true,
                    updated: vec!["steam_api64.dll".to_string()],
                    up_to_date: Vec::new(),
                    skipped: Vec::new(),
                    errors: Vec::new(),
                }),
            })
            .unwrap();
        app.poll_worker();

        assert!(app.games[0].is_patched);
        assert!(!app.wrapper_dl_open);
        assert!(app.pending_patch_after_wrapper_dl.is_none());
        assert!(app.wrapper_dl_reason.is_none());
        assert!(game_dir.join(".osf_backup").is_dir());
        assert!(game_dir.join("openspacefix.ini").is_file());
        assert!(app.status_line.contains("DOWNLOADED steam_api64.dll & PATCHED"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn inspector_ready_syncs_patch_state_and_smart_unpatch_preserves_updated_dll() {
        let root = make_sync_test_dir("smart_unpatch_gui");
        let game_dir = root.join("UpdatedGame");
        let wrapper_src = root.join("steam_api64.dll");
        fs::create_dir_all(&game_dir).unwrap();
        let dll = game_dir.join("steam_api64.dll");
        fs::write(&dll, b"VALVE_V1").unwrap();
        fs::write(&wrapper_src, b"OSF_WRAPPER_BYTES").unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();

        // Simulate Steam updating the DLL externally.
        fs::write(&dll, b"VALVE_V2_UPDATED").unwrap();

        let mut app = test_app_skeleton();
        app.games = vec![DiscoveredGame {
            source: GameSource::Steam,
            appid: 555,
            external_id: None,
            name: "Updated Game".to_string(),
            install_dir: game_dir.clone(),
            launch_exe: None,
            has_steam_api: true,
            has_eos_sdk: false,
            is_patched: true,
            patch_state: PatchState::Patched,
        }];
        app.selected_game = Some(0);
        app.inspector_gen = 7;

        let health = inspect_patch_health(&game_dir);
        assert_eq!(health.state, PatchState::PartialOrBroken);

        let mut cache = make_inspector_cache(0);
        cache.patch_health = health;
        app.tx
            .send(WorkerEvent::InspectorReady { gen: 7, cache })
            .unwrap();
        app.poll_worker();

        assert_eq!(app.games[0].patch_state, PatchState::PartialOrBroken);
        assert!(!app.games[0].is_patched);

        // Unpatch/clean up single game preserves VALVE_V2_UPDATED.
        app.unpatch_selected(0);
        assert_eq!(fs::read(&dll).unwrap(), b"VALVE_V2_UPDATED");
        assert_eq!(app.games[0].patch_state, PatchState::Vanilla);
        assert!(!app.games[0].is_patched);
        assert!(!game_dir.join(".osf_backup").exists());
        assert!(!game_dir.join("openspacefix.ini").exists());
        assert!(
            app.status_line.contains("NEWER DLL(S) KEPT"),
            "unexpected status line: {}",
            app.status_line
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unpatch_all_patched_cleans_partial_games_without_overwriting_newer_dlls() {
        let root = make_sync_test_dir("revert_all_partial");
        let g1_dir = root.join("HealthyGame");
        let g2_dir = root.join("UpdatedGame");
        let wrapper_src = root.join("steam_api64.dll");
        fs::create_dir_all(&g1_dir).unwrap();
        fs::create_dir_all(&g2_dir).unwrap();
        fs::write(&wrapper_src, b"OSF_WRAPPER").unwrap();

        fs::write(g1_dir.join("steam_api64.dll"), b"ORIG_G1").unwrap();
        apply_patch(&g1_dir, Some(&wrapper_src), &OsfConfig::default()).unwrap();

        fs::write(g2_dir.join("steam_api64.dll"), b"ORIG_G2").unwrap();
        apply_patch(&g2_dir, Some(&wrapper_src), &OsfConfig::default()).unwrap();
        fs::write(g2_dir.join("steam_api64.dll"), b"NEWER_G2_STEAM").unwrap();

        let mut app = test_app_skeleton();
        app.games = vec![
            DiscoveredGame {
                source: GameSource::Steam,
                appid: 1,
                external_id: None,
                name: "Healthy".to_string(),
                install_dir: g1_dir.clone(),
                launch_exe: None,
                has_steam_api: true,
                has_eos_sdk: false,
                is_patched: true,
                patch_state: PatchState::Patched,
            },
            DiscoveredGame {
                source: GameSource::Steam,
                appid: 2,
                external_id: None,
                name: "Updated".to_string(),
                install_dir: g2_dir.clone(),
                launch_exe: None,
                has_steam_api: true,
                has_eos_sdk: false,
                is_patched: false,
                patch_state: PatchState::PartialOrBroken,
            },
        ];

        app.unpatch_all_patched();
        assert_eq!(fs::read(g1_dir.join("steam_api64.dll")).unwrap(), b"ORIG_G1");
        assert_eq!(
            fs::read(g2_dir.join("steam_api64.dll")).unwrap(),
            b"NEWER_G2_STEAM"
        );
        assert_eq!(app.games[0].patch_state, PatchState::Vanilla);
        assert_eq!(app.games[1].patch_state, PatchState::Vanilla);
        assert!(!g1_dir.join(".osf_backup").exists());
        assert!(!g2_dir.join(".osf_backup").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
