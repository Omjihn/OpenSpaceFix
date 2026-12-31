use crate::config::{NetworkingMode, OsfConfig};
use crate::handler::{
    rollback_handler_manifest, HandlerError, HANDLER_BACKUP_SUBDIR, HANDLER_MANIFEST_FILE,
    HANDLER_TEMPLATE_SUBDIR,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

const BACKUP_DIR_NAME: &str = ".osf_backup";
const CONFIG_FILE_NAME: &str = "openspacefix.ini";
const STEAM_APPID_FILE: &str = "steam_appid.txt";
pub const PATCH_MANIFEST_FILE: &str = ".osf_patch_manifest.json";
const PATCH_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Known Steam API library filenames across Windows and Linux targets.
pub const STEAM_API_FILENAMES: &[&str] = &["steam_api64.dll", "steam_api.dll", "libsteam_api.so"];

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("game directory does not exist: {0}")]
    MissingGameDir(PathBuf),
    #[error("no Steam API (steam_api64.dll / steam_api.dll / libsteam_api.so) or EOS SDK (EOSSDK-*.dll / libEOSSDK-*.so) library found in {0}")]
    SteamApiNotFound(PathBuf),
    #[error("wrapper binary not found: {0}")]
    MissingWrapper(PathBuf),
    #[error("no backup found in {0}; is this directory patched?")]
    BackupNotFound(PathBuf),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config error: {0}")]
    Config(#[from] crate::config::ConfigError),
    #[error("handler error: {0}")]
    Handler(#[from] HandlerError),
    #[error("refusing no-op patch in {0}: {1}")]
    UnsupportedNoOp(PathBuf, String),
    #[error("OpenSpaceFix wrapper is already installed at {0} but .osf_backup is missing; run Steam 'Verify integrity of game files' to restore the original library before patching")]
    WrapperAlreadyInstalledWithoutBackup(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LibraryPlatform {
    WindowsX64,
    WindowsX86,
    Linux,
    Unknown,
}

impl LibraryPlatform {
    pub fn from_path(path: &Path) -> Self {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Self::Unknown;
        };
        let low = name.to_ascii_lowercase();
        if low == "steam_api64.dll" || low.starts_with("eossdk-win64") {
            Self::WindowsX64
        } else if low == "steam_api.dll" || low.starts_with("eossdk-win32") {
            Self::WindowsX86
        } else if low == "libsteam_api.so" || low.starts_with("libeossdk") {
            Self::Linux
        } else {
            Self::Unknown
        }
    }

    pub fn is_windows(&self) -> bool {
        matches!(self, Self::WindowsX64 | Self::WindowsX86)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::WindowsX64 => "WINDOWS x64",
            Self::WindowsX86 => "WINDOWS x86",
            Self::Linux => "LINUX",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchedLibraryRecord {
    pub rel_path: String,
    pub platform: LibraryPlatform,
    pub original_sha256: String,
    pub original_size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchManifest {
    pub schema_version: u32,
    pub libraries: Vec<PatchedLibraryRecord>,
    #[serde(default)]
    pub config_paths: Vec<String>,
    #[serde(default)]
    pub wrote_steam_appid_txt: bool,
    #[serde(default)]
    pub eos_only: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchState {
    #[default]
    Vanilla,
    Patched,
    PartialOrBroken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchIssueKind {
    WrapperReplacedExternally {
        rel_path: String,
        matches_original_backup: bool,
    },
    PlatformSwitched {
        backed_up_rel_path: String,
        backed_up_platform: LibraryPlatform,
        current_platforms: Vec<LibraryPlatform>,
    },
    TargetLibraryMissing {
        rel_path: String,
    },
    ConfigMissing,
    OrphanedConfigWithoutBackup {
        config_paths: Vec<String>,
        live_wrapper_detected: bool,
    },
    EmptyOrCorruptBackup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchHealthReport {
    pub state: PatchState,
    pub issues: Vec<PatchIssueKind>,
    pub has_backup_dir: bool,
    pub has_manifest: bool,
    pub has_handler_manifest: bool,
    pub summary: String,
}

impl Default for PatchHealthReport {
    fn default() -> Self {
        Self {
            state: PatchState::Vanilla,
            issues: Vec::new(),
            has_backup_dir: false,
            has_manifest: false,
            has_handler_manifest: false,
            summary: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkippedRestoreReason {
    ReplacedByNewerBinary,
    AlreadyMatchesOriginal,
    TargetMissingOrPlatformSwitched,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRestore {
    pub path: PathBuf,
    pub reason: SkippedRestoreReason,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnpatchOutcome {
    pub restored_files: Vec<PathBuf>,
    pub skipped_restores: Vec<SkippedRestore>,
    pub removed_artifacts: Vec<PathBuf>,
    pub cleaned_orphaned_only: bool,
    pub live_wrapper_without_backup: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct PatchOutcome {
    pub target_library: PathBuf,
    pub backup_path: PathBuf,
    pub config_path: PathBuf,
    pub wrote_steam_appid_txt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PrePatchWarningKind {
    EosSdk,
    Photon,
    EasyAntiCheat,
    BattlEye,
    DrmMarker,
    SinglePlayerOnly,
    UnverifiedHandler,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrePatchWarning {
    pub kind: PrePatchWarningKind,
    pub label: String,
    pub detail: String,
    pub matched_path: PathBuf,
}

/// Scans `game_dir` (up to depth 8, skipping `.osf_backup`) for `EOSSDK`, EasyAntiCheat,
/// BattlEye, and DRM markers (Denuvo/SecuROM/VMProtect or SteamStub `.bind` section).
pub fn scan_pre_patch_warnings(game_dir: &Path) -> Vec<PrePatchWarning> {
    if !game_dir.is_dir() {
        return Vec::new();
    }
    let mut seen = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut budget = 10_000usize;
    let mut scratch = vec![0u8; 64 * 1024];
    scan_warnings_recursive(
        game_dir,
        0,
        8,
        &mut budget,
        &mut scratch,
        &mut seen,
        &mut warnings,
    );
    warnings
}

fn push_warning_once(
    seen: &mut BTreeSet<PrePatchWarningKind>,
    out: &mut Vec<PrePatchWarning>,
    kind: PrePatchWarningKind,
    label: &str,
    detail: &str,
    matched_path: PathBuf,
) {
    if seen.insert(kind) {
        out.push(PrePatchWarning {
            kind,
            label: label.to_string(),
            detail: detail.to_string(),
            matched_path,
        });
    }
}

fn has_steamstub_bind_section(exe_path: &Path, buf: &mut [u8]) -> bool {
    let Ok(mut f) = fs::File::open(exe_path) else {
        return false;
    };
    let Ok(n) = f.read(buf) else {
        return false;
    };
    buf[..n].windows(6).any(|w| w == b".bind\0")
}

pub(crate) fn is_skippable_asset_dir(lower_name: &str) -> bool {
    matches!(
        lower_name,
        ".osf_backup"
            | ".git"
            | ".source2"
            | "node_modules"
            | "addons"
            | "assets"
            | "content"
            | "download"
            | "downloads"
            | "mount"
            | "mounts"
            | "movies"
            | "samples"
            | "templates"
            | "materials"
            | "models"
            | "sounds"
            | "shaders"
            | "particles"
            | "maps"
            | "cache"
            | "shadercache"
            | "logs"
            | "_redist"
            | "_commonredist"
            | "redist"
            | "directx"
    )
}

fn scan_warnings_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    budget: &mut usize,
    scratch: &mut [u8],
    seen: &mut BTreeSet<PrePatchWarningKind>,
    out: &mut Vec<PrePatchWarning>,
) {
    if depth >= max_depth || seen.len() == 4 || *budget == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if seen.len() == 4 || *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(name_raw) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let low = name_raw.to_ascii_lowercase();

        if ft.is_dir() {
            if is_skippable_asset_dir(&low) {
                continue;
            }
            if low.contains("easyanticheat") {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::EasyAntiCheat,
                    "EASYANTICHEAT",
                    "EasyAntiCheat detected; multiplayer with modified Steam DLLs may be blocked.",
                    path.clone(),
                );
            } else if low == "battleye" {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::BattlEye,
                    "BATTLEYE",
                    "BattlEye anti-cheat detected; multiplayer with modified Steam DLLs may be blocked.",
                    path.clone(),
                );
            }
            scan_warnings_recursive(&path, depth + 1, max_depth, budget, scratch, seen, out);
        } else if ft.is_file() {
            if (low.starts_with("eossdk-") || low.starts_with("libeossdk-"))
                && (low.ends_with(".dll") || low.ends_with(".so"))
            {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::EosSdk,
                    "EOSSDK",
                    "Epic Online Services SDK detected; if lobbies use EOS, Steam patching will not bridge P2P.",
                    path.clone(),
                );
            } else if (low.starts_with("photon3unity3d")
                || low.starts_with("photonrealtime")
                || low.starts_with("photonunitynetworking")
                || low.starts_with("photonfusion")
                || low.starts_with("photonbolt")
                || low.starts_with("photon_cpp")
                || low.starts_with("libphoton"))
                && (low.ends_with(".dll") || low.ends_with(".so"))
            {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::Photon,
                    "PHOTON",
                    "Photon Engine networking detected; multiplayer uses Photon Cloud instead of Steamworks.",
                    path.clone(),
                );
            } else if low.contains("easyanticheat") || low.starts_with("start_protected_game") {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::EasyAntiCheat,
                    "EASYANTICHEAT",
                    "EasyAntiCheat detected; multiplayer with modified Steam DLLs may be blocked.",
                    path.clone(),
                );
            } else if low.starts_with("beservice")
                || low.starts_with("beclient")
                || low.starts_with("battleye")
            {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::BattlEye,
                    "BATTLEYE",
                    "BattlEye anti-cheat detected; multiplayer with modified Steam DLLs may be blocked.",
                    path.clone(),
                );
            } else if low.contains("denuvo")
                || low.contains("securom")
                || low.contains("vmprotect")
            {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::DrmMarker,
                    "DRM",
                    "DRM/anti-tamper marker detected; game may reject wrapped Steam DLLs.",
                    path.clone(),
                );
            } else if !seen.contains(&PrePatchWarningKind::DrmMarker)
                && depth <= 4
                && low.ends_with(".exe")
                && has_steamstub_bind_section(&path, scratch)
            {
                push_warning_once(
                    seen,
                    out,
                    PrePatchWarningKind::DrmMarker,
                    "STEAMSTUB_DRM",
                    "SteamStub (.bind section) DRM detected in executable; may require Steamless before running.",
                    path.clone(),
                );
            }
        }
    }
}

/// Locates Steam API binaries inside `game_dir` (top-level first, then subdirectories up to depth 8).
pub fn find_steam_api_libraries(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for name in STEAM_API_FILENAMES {
        let candidate = game_dir.join(name);
        if candidate.is_file() {
            found.push(candidate);
        }
    }
    let mut budget = 10_000usize;
    collect_steam_api_recursive(game_dir, 0, 8, &mut budget, &mut found);
    found
}

fn collect_steam_api_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    budget: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth >= max_depth || *budget == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_skippable_asset_dir(&name.to_ascii_lowercase()) {
                    continue;
                }
            }
            collect_steam_api_recursive(&path, depth + 1, max_depth, budget, out);
        } else if depth > 0 && ft.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if STEAM_API_FILENAMES
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(name))
                    && !out.contains(&path)
                {
                    out.push(path);
                }
            }
        }
    }
}

/// Locates Epic Online Services SDK binaries inside `game_dir` (top-level and subdirectories up to depth 6).
pub fn find_eos_sdk_libraries(game_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    if !game_dir.is_dir() {
        return found;
    }
    let mut budget = 8_000usize;
    collect_eos_sdk_recursive(game_dir, 0, 6, &mut budget, &mut found);
    found
}

fn is_eos_sdk_filename(lower_name: &str) -> bool {
    (lower_name.starts_with("eossdk-") || lower_name.starts_with("libeossdk-"))
        && (lower_name.ends_with(".dll") || lower_name.ends_with(".so"))
}

fn collect_eos_sdk_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    budget: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth >= max_depth || *budget == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_skippable_asset_dir(&name.to_ascii_lowercase()) {
                    continue;
                }
            }
            collect_eos_sdk_recursive(&path, depth + 1, max_depth, budget, out);
        } else if ft.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_eos_sdk_filename(&name.to_ascii_lowercase()) && !out.contains(&path) {
                    out.push(path);
                }
            }
        }
    }
}

pub(crate) fn is_ignored_exe_name(lower_name: &str) -> bool {
    const IGNORED_PREFIXES: &[&str] = &[
        "unitycrashhandler",
        "crashreportclient",
        "ue4prereq",
        "ueprereq",
        "vc_redist",
        "vcredist",
        "dxsetup",
        "unins",
        "uninstall",
        "dotnetfx",
    ];
    IGNORED_PREFIXES.iter().any(|p| lower_name.starts_with(p))
}

fn collect_exes_recursive(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if depth > max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let dir_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if is_skippable_asset_dir(&dir_name) {
                continue;
            }
            collect_exes_recursive(&path, depth + 1, max_depth, out);
        } else if ft.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            let is_win_exe = ext.as_deref() == Some("exe");
            #[cfg(unix)]
            let is_unix_exec = {
                use std::os::unix::fs::PermissionsExt;
                let is_lib = matches!(ext.as_deref(), Some("so" | "dll" | "dylib" | "a"));
                !is_lib
                    && fs::metadata(&path)
                        .map(|m| m.permissions().mode() & 0o111 != 0)
                        .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let is_unix_exec = false;

            if is_win_exe || is_unix_exec {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    if !is_ignored_exe_name(&stem.to_ascii_lowercase()) {
                        out.push(path);
                    }
                }
            }
        }
    }
}

pub fn detect_launch_exe(game_dir: &Path, game_name: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    collect_exes_recursive(game_dir, 0, 5, &mut candidates);
    if candidates.is_empty() {
        return None;
    }

    let api_dirs: Vec<PathBuf> = find_steam_api_libraries(game_dir)
        .into_iter()
        .filter_map(|p| p.parent().map(Path::to_path_buf))
        .collect();
    let norm_game: String = game_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    candidates.sort_by_key(|p| {
        let in_api_dir = p
            .parent()
            .map(|d| api_dirs.iter().any(|ad| ad == d))
            .unwrap_or(false);
        let norm_stem: String = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let name_match = !norm_game.is_empty()
            && (norm_stem == norm_game
                || norm_stem.contains(&norm_game)
                || norm_game.contains(&norm_stem));
        let size = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        std::cmp::Reverse((in_api_dir, name_match, size))
    });

    candidates.into_iter().next()
}

/// Returns the `openspacefix.ini` destination path(s) next to each discovered Steam API library.
/// Falls back to `<game_dir>/openspacefix.ini` if no Steam API libraries are found.
pub fn resolve_config_paths_from_libs(game_dir: &Path, steam_libs: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for lib in steam_libs {
        let cfg_path = lib.parent().unwrap_or(game_dir).join(CONFIG_FILE_NAME);
        if !paths.contains(&cfg_path) {
            paths.push(cfg_path);
        }
    }
    if paths.is_empty() {
        paths.push(game_dir.join(CONFIG_FILE_NAME));
    }
    paths
}

pub fn resolve_config_paths(game_dir: &Path) -> Vec<PathBuf> {
    let libs = find_steam_api_libraries(game_dir);
    resolve_config_paths_from_libs(game_dir, &libs)
}

const STEAM_SETTINGS_DIR: &str = "steam_settings";
const STEAM_INTERFACES_FILE: &str = "steam_interfaces.txt";
const CONFIGS_MAIN_INI: &str = "configs.main.ini";
const AVATAR_FILES: &[&str] = &[
    "account_avatar.png",
    "account_avatar.jpg",
    "account_avatar.jpeg",
];

const INTERFACE_PREFIXES: &[&str] = &[
    "SteamClient",
    "SteamUser",
    "SteamFriends",
    "SteamMatchMaking",
    "SteamMatchMakingServers",
    "SteamGameServer",
    "SteamGameServerStats",
    "SteamNetworking",
    "SteamNetworkingSockets",
    "SteamNetworkingUtils",
    "SteamRemoteStorage",
    "SteamUserStats",
    "SteamApps",
    "SteamUtils",
    "SteamHTTP",
    "SteamUnifiedMessages",
    "SteamController",
    "SteamUGC",
    "SteamAppList",
    "SteamMusic",
    "SteamMusicRemote",
    "SteamHTMLSurface",
    "SteamInventory",
    "SteamVideo",
    "SteamParentalSettings",
    "SteamInput",
    "SteamParties",
    "SteamRemotePlay",
    "SteamGameSearch",
    "STEAMUSERSTATS_INTERFACE_VERSION",
    "STEAMAPPS_INTERFACE_VERSION",
    "STEAMAPPLIST_INTERFACE_VERSION",
    "STEAMREMOTESTORAGE_INTERFACE_VERSION",
    "STEAMSCREENSHOTS_INTERFACE_VERSION",
    "STEAMHTTP_INTERFACE_VERSION",
    "STEAMUNIFIEDMESSAGES_INTERFACE_VERSION",
    "STEAMCONTROLLER_INTERFACE_VERSION",
    "STEAMUGC_INTERFACE_VERSION",
    "STEAMMUSIC_INTERFACE_VERSION",
    "STEAMMUSICREMOTE_INTERFACE_VERSION",
    "STEAMHTMLSURFACE_INTERFACE_VERSION",
    "STEAMINVENTORY_INTERFACE_VERSION",
    "STEAMVIDEO_INTERFACE_VERSION",
    "STEAMPARENTALSETTINGS_INTERFACE_VERSION",
    "STEAMINPUT_INTERFACE_VERSION",
    "STEAMPARTIES_INTERFACE_VERSION",
    "STEAMREMOTEPLAY_INTERFACE_VERSION",
    "STEAMNETWORKINGSOCKETS_INTERFACE_VERSION",
    "STEAMNETWORKINGUTILS_INTERFACE_VERSION",
];

/// Scans a Steam API binary for versioned Steamworks interface strings (e.g. `SteamClient021`).
pub fn extract_steam_interfaces(dll_bytes: &[u8]) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut start: Option<usize> = None;

    for (idx, &b) in dll_bytes.iter().enumerate() {
        let is_ident = b.is_ascii_alphanumeric() || b == b'_';
        if is_ident {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            if let Ok(token) = std::str::from_utf8(&dll_bytes[s..idx]) {
                collect_interface_token(token, &mut found);
            }
        }
    }
    if let Some(s) = start {
        if let Ok(token) = std::str::from_utf8(&dll_bytes[s..]) {
            collect_interface_token(token, &mut found);
        }
    }

    found.into_iter().collect()
}

fn collect_interface_token(token: &str, out: &mut BTreeSet<String>) {
    if token.len() < 4 {
        return;
    }
    let split_at = token.len() - 3;
    let (prefix, suffix) = token.split_at(split_at);
    if suffix.bytes().all(|b| b.is_ascii_digit()) && INTERFACE_PREFIXES.contains(&prefix) {
        out.insert(token.to_string());
    }
}

/// Copies `avatar_src` into `steam_settings/account_avatar.<ext>` next to each Steam API library
/// in `game_dir` so `gbe_fork` advertises it in-game and in the Shift+Tab overlay.
fn reject_symlink(path: &Path) -> Result<(), PatchError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if crate::handler::is_symlink_or_reparse_point(&meta) {
            return Err(PatchError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing to follow symlink or reparse point: {}", path.display()),
            )));
        }
    }
    Ok(())
}

fn ensure_within_game_dir(game_dir: &Path, rel: &Path) -> Result<PathBuf, PatchError> {
    crate::handler::ensure_path_within_root(game_dir, rel).map_err(PatchError::Handler)
}

fn normalize_rel_path(rel: &Path) -> String {
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn file_sha256_and_size(path: &Path) -> Result<(String, u64), PatchError> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Scans a binary file in streaming 64 KiB chunks (with overlap) for OpenSpaceFix / GBE markers.
/// Only call on patched or orphaned directories (or before creating a new backup) — never on
/// clean vanilla library scans.
pub(crate) fn binary_has_osf_gbe_marker(path: &Path) -> bool {
    const MARKERS: &[&[u8]] = &[b"openspacefix.ini", b"steam_settings"];
    const OVERLAP: usize = 32;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; 64 * 1024 + OVERLAP];
    let mut carry = 0usize;
    loop {
        let Ok(n) = file.read(&mut buf[carry..]) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let end = carry + n;
        let window = &buf[..end];
        for marker in MARKERS {
            if window.windows(marker.len()).any(|w| w == *marker) {
                return true;
            }
        }
        if end > OVERLAP {
            buf.copy_within(end - OVERLAP..end, 0);
            carry = OVERLAP;
        } else {
            carry = end;
        }
    }
}

fn read_patch_manifest(backup_dir: &Path) -> Option<PatchManifest> {
    let path = backup_dir.join(PATCH_MANIFEST_FILE);
    if reject_symlink(&path).is_err() || !path.is_file() {
        return None;
    }
    let raw = fs::read(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn write_patch_manifest(backup_dir: &Path, manifest: &PatchManifest) -> Result<(), PatchError> {
    let path = backup_dir.join(PATCH_MANIFEST_FILE);
    reject_symlink(&path)?;
    let json = serde_json::to_string_pretty(manifest).map_err(|e| {
        PatchError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("failed to serialize patch manifest: {e}"),
        ))
    })?;
    fs::write(&path, format!("{json}\n"))?;
    Ok(())
}

fn collect_backup_files_recursive(
    backup_root: &Path,
    current: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), PatchError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let src = entry.path();
        if current == backup_root {
            if let Some(name) = src.file_name().and_then(|n| n.to_str()) {
                if name == PATCH_MANIFEST_FILE
                    || name == HANDLER_MANIFEST_FILE
                    || name == HANDLER_BACKUP_SUBDIR
                    || name == HANDLER_TEMPLATE_SUBDIR
                {
                    continue;
                }
            }
        }
        let ft = entry.file_type()?;
        if ft.is_symlink() || crate::handler::is_symlink_or_reparse_point(&entry.metadata()?) {
            return Err(PatchError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlink or reparse point inside backup dir: {}",
                    src.display()
                ),
            )));
        }
        if ft.is_dir() {
            collect_backup_files_recursive(backup_root, &src, out)?;
        } else if ft.is_file() {
            out.push(src);
        }
    }
    Ok(())
}

fn unique_platforms_from_paths(paths: &[PathBuf]) -> Vec<LibraryPlatform> {
    let mut out = Vec::new();
    for p in paths {
        let plat = LibraryPlatform::from_path(p);
        if plat != LibraryPlatform::Unknown && !out.contains(&plat) {
            out.push(plat);
        }
    }
    out
}

fn has_opposite_platform(backed_up: LibraryPlatform, current: &[LibraryPlatform]) -> bool {
    (backed_up.is_windows() && current.contains(&LibraryPlatform::Linux))
        || (backed_up == LibraryPlatform::Linux && current.iter().any(|p| p.is_windows()))
}

fn summarize_patch_issues(issues: &[PatchIssueKind]) -> String {
    let mut parts = Vec::new();
    for issue in issues {
        let msg = match issue {
            PatchIssueKind::WrapperReplacedExternally {
                rel_path,
                matches_original_backup: true,
            } => format!("{rel_path} restored to original externally (Steam Verify)"),
            PatchIssueKind::WrapperReplacedExternally {
                rel_path,
                matches_original_backup: false,
            } => format!("{rel_path} replaced externally (Steam update) — backup is stale"),
            PatchIssueKind::PlatformSwitched {
                backed_up_rel_path,
                backed_up_platform,
                current_platforms,
            } => {
                let cur = if current_platforms.is_empty() {
                    "UNKNOWN".to_string()
                } else {
                    current_platforms
                        .iter()
                        .map(|p| p.label())
                        .collect::<Vec<_>>()
                        .join("/")
                };
                format!(
                    "platform switched ({} → {cur}); backed-up {backed_up_rel_path} missing",
                    backed_up_platform.label()
                )
            }
            PatchIssueKind::TargetLibraryMissing { rel_path } => {
                format!("backed-up library missing: {rel_path}")
            }
            PatchIssueKind::ConfigMissing => "openspacefix.ini missing".to_string(),
            PatchIssueKind::OrphanedConfigWithoutBackup {
                live_wrapper_detected: true,
                ..
            } => "openspacefix.ini & live wrapper found with no .osf_backup".to_string(),
            PatchIssueKind::OrphanedConfigWithoutBackup {
                live_wrapper_detected: false,
                ..
            } => "orphaned openspacefix.ini found with no .osf_backup".to_string(),
            PatchIssueKind::EmptyOrCorruptBackup => {
                ".osf_backup is empty, corrupt, or unsafe".to_string()
            }
        };
        parts.push(msg);
    }
    parts.join("; ")
}

/// Inspects the health of an OpenSpaceFix patch inside `game_dir`.
pub fn inspect_patch_health(game_dir: &Path) -> PatchHealthReport {
    let steam_libs = find_steam_api_libraries(game_dir);
    inspect_patch_health_with_libs(game_dir, &steam_libs)
}

/// Inspects the health of an OpenSpaceFix patch inside `game_dir`, reusing an already
/// discovered `steam_libs` list to avoid redundant directory walks.
pub fn inspect_patch_health_with_libs(game_dir: &Path, steam_libs: &[PathBuf]) -> PatchHealthReport {
    let backup_dir = game_dir.join(BACKUP_DIR_NAME);
    if let Ok(meta) = fs::symlink_metadata(&backup_dir) {
        if crate::handler::is_symlink_or_reparse_point(&meta) {
            let issues = vec![PatchIssueKind::EmptyOrCorruptBackup];
            return PatchHealthReport {
                state: PatchState::PartialOrBroken,
                summary: summarize_patch_issues(&issues),
                issues,
                has_backup_dir: true,
                has_manifest: false,
                has_handler_manifest: false,
            };
        }
    }

    let has_backup_dir = backup_dir.is_dir();
    let mut candidate_cfg_paths = resolve_config_paths_from_libs(game_dir, steam_libs);
    let root_cfg = game_dir.join(CONFIG_FILE_NAME);
    if !candidate_cfg_paths.contains(&root_cfg) {
        candidate_cfg_paths.push(root_cfg);
    }

    if !has_backup_dir {
        let orphaned_cfgs: Vec<String> = candidate_cfg_paths
            .iter()
            .filter(|p| p.is_file())
            .map(|p| {
                let rel = p.strip_prefix(game_dir).unwrap_or(p.as_path());
                normalize_rel_path(rel)
            })
            .collect();
        if orphaned_cfgs.is_empty() {
            return PatchHealthReport {
                state: PatchState::Vanilla,
                issues: Vec::new(),
                has_backup_dir: false,
                has_manifest: false,
                has_handler_manifest: false,
                summary: String::new(),
            };
        }
        let live_wrapper_detected = steam_libs.iter().any(|p| binary_has_osf_gbe_marker(p));
        let issues = vec![PatchIssueKind::OrphanedConfigWithoutBackup {
            config_paths: orphaned_cfgs,
            live_wrapper_detected,
        }];
        return PatchHealthReport {
            state: PatchState::PartialOrBroken,
            summary: summarize_patch_issues(&issues),
            issues,
            has_backup_dir: false,
            has_manifest: false,
            has_handler_manifest: false,
        };
    }

    let has_handler_manifest = backup_dir.join(HANDLER_MANIFEST_FILE).is_file();
    let manifest_opt = read_patch_manifest(&backup_dir);
    let has_manifest = manifest_opt.is_some();
    let mut issues = Vec::new();
    let mut cfg_check_paths = candidate_cfg_paths;

    if let Some(ref manifest) = manifest_opt {
        let current_platforms = if manifest.eos_only {
            let eos_libs = find_eos_sdk_libraries(game_dir);
            let mut plats = unique_platforms_from_paths(steam_libs);
            for p in unique_platforms_from_paths(&eos_libs) {
                if !plats.contains(&p) {
                    plats.push(p);
                }
            }
            plats
        } else {
            unique_platforms_from_paths(steam_libs)
        };

        for rel_cfg in &manifest.config_paths {
            if let Ok(p) = ensure_within_game_dir(game_dir, Path::new(rel_cfg)) {
                if !cfg_check_paths.contains(&p) {
                    cfg_check_paths.push(p);
                }
            }
        }

        if manifest.libraries.is_empty() && !has_handler_manifest {
            issues.push(PatchIssueKind::EmptyOrCorruptBackup);
        }

        for rec in &manifest.libraries {
            let Ok(live) = ensure_within_game_dir(game_dir, Path::new(&rec.rel_path)) else {
                issues.push(PatchIssueKind::TargetLibraryMissing {
                    rel_path: rec.rel_path.clone(),
                });
                continue;
            };
            if !live.is_file() {
                if has_opposite_platform(rec.platform, &current_platforms) {
                    issues.push(PatchIssueKind::PlatformSwitched {
                        backed_up_rel_path: rec.rel_path.clone(),
                        backed_up_platform: rec.platform,
                        current_platforms: current_platforms.clone(),
                    });
                } else {
                    issues.push(PatchIssueKind::TargetLibraryMissing {
                        rel_path: rec.rel_path.clone(),
                    });
                }
                continue;
            }
            if let (Some(ref w_sha), Some(w_size)) = (&rec.wrapper_sha256, rec.wrapper_size) {
                match file_sha256_and_size(&live) {
                    Ok((live_sha, live_size)) => {
                        if live_size != w_size || live_sha != *w_sha {
                            let matches_original_backup =
                                live_size == rec.original_size && live_sha == rec.original_sha256;
                            issues.push(PatchIssueKind::WrapperReplacedExternally {
                                rel_path: rec.rel_path.clone(),
                                matches_original_backup,
                            });
                        }
                    }
                    Err(_) => {
                        issues.push(PatchIssueKind::EmptyOrCorruptBackup);
                    }
                }
            }
        }
    } else {
        let mut backup_files = Vec::new();
        if collect_backup_files_recursive(&backup_dir, &backup_dir, &mut backup_files).is_err() {
            issues.push(PatchIssueKind::EmptyOrCorruptBackup);
        } else if backup_files.is_empty() && !has_handler_manifest {
            issues.push(PatchIssueKind::EmptyOrCorruptBackup);
        } else if !backup_files.is_empty() {
            let mut current_platforms = unique_platforms_from_paths(steam_libs);
            if current_platforms.is_empty() {
                current_platforms = unique_platforms_from_paths(&find_eos_sdk_libraries(game_dir));
            }
            for bak_file in &backup_files {
                let rel = bak_file.strip_prefix(&backup_dir).unwrap_or(bak_file.as_path());
                let rel_str = normalize_rel_path(rel);
                let platform = LibraryPlatform::from_path(bak_file);
                let Ok(live) = ensure_within_game_dir(game_dir, rel) else {
                    issues.push(PatchIssueKind::TargetLibraryMissing { rel_path: rel_str });
                    continue;
                };
                if let Some(parent) = live.parent() {
                    let ini_p = parent.join(CONFIG_FILE_NAME);
                    if !cfg_check_paths.contains(&ini_p) {
                        cfg_check_paths.push(ini_p);
                    }
                }
                if !live.is_file() {
                    if has_opposite_platform(platform, &current_platforms) {
                        issues.push(PatchIssueKind::PlatformSwitched {
                            backed_up_rel_path: rel_str,
                            backed_up_platform: platform,
                            current_platforms: current_platforms.clone(),
                        });
                    } else {
                        issues.push(PatchIssueKind::TargetLibraryMissing { rel_path: rel_str });
                    }
                    continue;
                }
                match (file_sha256_and_size(&live), file_sha256_and_size(bak_file)) {
                    (Ok((live_sha, live_size)), Ok((orig_sha, orig_size))) => {
                        if live_size == orig_size && live_sha == orig_sha {
                            issues.push(PatchIssueKind::WrapperReplacedExternally {
                                rel_path: rel_str,
                                matches_original_backup: true,
                            });
                        } else if !binary_has_osf_gbe_marker(&live) {
                            issues.push(PatchIssueKind::WrapperReplacedExternally {
                                rel_path: rel_str,
                                matches_original_backup: false,
                            });
                        }
                    }
                    _ => {
                        issues.push(PatchIssueKind::EmptyOrCorruptBackup);
                    }
                }
            }
        }
    }

    if !cfg_check_paths.iter().any(|p| p.is_file()) {
        issues.push(PatchIssueKind::ConfigMissing);
    }

    if issues.is_empty() {
        PatchHealthReport {
            state: PatchState::Patched,
            issues,
            has_backup_dir: true,
            has_manifest,
            has_handler_manifest,
            summary: String::new(),
        }
    } else {
        PatchHealthReport {
            state: PatchState::PartialOrBroken,
            summary: summarize_patch_issues(&issues),
            issues,
            has_backup_dir: true,
            has_manifest,
            has_handler_manifest,
        }
    }
}

fn clean_dir_osf_artifacts(dir: &Path, is_root: bool, removed: &mut Vec<PathBuf>) {
    if !dir.is_dir() || reject_symlink(dir).is_err() {
        return;
    }
    if !is_root {
        let cfg_p = dir.join(CONFIG_FILE_NAME);
        if cfg_p.is_file()
            && !fs::symlink_metadata(&cfg_p).is_ok_and(|m| m.file_type().is_symlink())
            && fs::remove_file(&cfg_p).is_ok()
        {
            removed.push(cfg_p);
        }
    }
    let settings_dir = dir.join(STEAM_SETTINGS_DIR);
    if settings_dir.is_dir() && reject_symlink(&settings_dir).is_ok() {
        let iface_p = settings_dir.join(STEAM_INTERFACES_FILE);
        if iface_p.is_file()
            && !fs::symlink_metadata(&iface_p).is_ok_and(|m| m.file_type().is_symlink())
            && fs::remove_file(&iface_p).is_ok()
        {
            removed.push(iface_p);
        }
        let configs_main_p = settings_dir.join(CONFIGS_MAIN_INI);
        if configs_main_p.is_file()
            && !fs::symlink_metadata(&configs_main_p).is_ok_and(|m| m.file_type().is_symlink())
        {
            if let Ok(contents) = fs::read_to_string(&configs_main_p) {
                let normalized = contents.replace("\r\n", "\n");
                if normalized.trim() == "[main::general]\nenable_account_avatar=1"
                    && fs::remove_file(&configs_main_p).is_ok()
                {
                    removed.push(configs_main_p);
                }
            }
        }
        let _ = fs::remove_dir(&settings_dir);
    }
}

fn remove_empty_parent_dirs_within(mut dir: PathBuf, stop_at: &Path) {
    while dir != stop_at && dir.starts_with(stop_at) {
        if fs::remove_dir(&dir).is_err() {
            break;
        }
        let Some(parent) = dir.parent() else {
            break;
        };
        dir = parent.to_path_buf();
    }
}

/// Returns the platform global `gbe_fork` settings directory
/// (`%APPDATA%\GSE Saves\settings` on Windows, `$XDG_DATA_HOME/GSE Saves/settings`
/// or `~/.local/share/GSE Saves/settings` on Linux/macOS).
pub fn global_settings_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("share")))?;
    Some(base.join("GSE Saves").join("settings"))
}

#[cfg(not(target_os = "windows"))]
fn find_avatar_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in AVATAR_FILES {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Ensures `settings_dir/configs.main.ini` contains `[main::general]` with
/// `enable_account_avatar=1`, preserving any existing sections and keys.
///
/// `gbe_fork` disables custom avatars by default (`disable_account_avatar = true`)
/// unless this setting is enabled in `configs.main.ini`.
pub fn ensure_enable_account_avatar(settings_dir: &Path) -> Result<(), PatchError> {
    reject_symlink(settings_dir)?;
    fs::create_dir_all(settings_dir)?;
    let ini_path = settings_dir.join(CONFIGS_MAIN_INI);
    reject_symlink(&ini_path)?;

    let updated = if ini_path.is_file() {
        let existing = fs::read_to_string(&ini_path)?;
        set_enable_account_avatar_ini(&existing)
    } else {
        "[main::general]\nenable_account_avatar=1\n".to_string()
    };

    fs::write(&ini_path, updated)?;
    Ok(())
}

fn set_enable_account_avatar_ini(content: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut saw_section = false;
    let mut in_section = false;
    let mut key_written = false;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim().trim_start_matches('\u{feff}');
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section && !key_written {
                let insert_at = out
                    .iter()
                    .rposition(|l| !l.trim().is_empty())
                    .map(|i| i + 1)
                    .unwrap_or(out.len());
                out.insert(insert_at, "enable_account_avatar=1".to_string());
                key_written = true;
            }
            let section_name = trimmed[1..trimmed.len() - 1].trim();
            in_section = section_name.eq_ignore_ascii_case("main::general");
            if in_section {
                saw_section = true;
            }
            out.push(raw_line.to_string());
            continue;
        }

        if in_section {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("enable_account_avatar") {
                    if !key_written {
                        out.push("enable_account_avatar=1".to_string());
                        key_written = true;
                    }
                    continue;
                }
            }
        }

        out.push(raw_line.to_string());
    }

    if in_section && !key_written {
        out.push("enable_account_avatar=1".to_string());
    } else if !saw_section {
        if let Some(last) = out.last() {
            if !last.trim().is_empty() {
                out.push(String::new());
            }
        }
        out.push("[main::general]".to_string());
        out.push("enable_account_avatar=1".to_string());
    }

    let mut result = out.join("\n");
    result.push('\n');
    result
}

/// Installs `avatar_src` into `settings_dir/account_avatar.<ext>`, removes any
/// competing avatar extensions (`png`/`jpg`/`jpeg`) so `gbe_fork` loads the new
/// image, and enables `enable_account_avatar=1` in `configs.main.ini`.
pub fn install_avatar_into_settings_dir(
    settings_dir: &Path,
    avatar_src: &Path,
) -> Result<PathBuf, PatchError> {
    if !avatar_src.is_file() {
        return Err(PatchError::MissingWrapper(avatar_src.to_path_buf()));
    }
    reject_symlink(avatar_src)?;
    reject_symlink(settings_dir)?;
    fs::create_dir_all(settings_dir)?;

    let ext = match avatar_src
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("jpg" | "jpeg") => "jpg",
        _ => "png",
    };

    let target_name = format!("account_avatar.{ext}");
    for stale_name in AVATAR_FILES {
        if *stale_name != target_name {
            let stale_path = settings_dir.join(stale_name);
            if !fs::symlink_metadata(&stale_path).is_ok_and(|m| m.file_type().is_symlink()) {
                let _ = fs::remove_file(&stale_path);
            }
        }
    }

    let dst = settings_dir.join(&target_name);
    reject_symlink(&dst)?;
    fs::copy(avatar_src, &dst)?;
    ensure_enable_account_avatar(settings_dir)?;
    Ok(dst)
}

pub fn set_game_avatar(game_dir: &Path, avatar_src: &Path) -> Result<Vec<PathBuf>, PatchError> {
    if !game_dir.is_dir() {
        return Err(PatchError::MissingGameDir(game_dir.to_path_buf()));
    }
    if !avatar_src.is_file() {
        return Err(PatchError::MissingWrapper(avatar_src.to_path_buf()));
    }
    reject_symlink(avatar_src)?;
    let libs = find_steam_api_libraries(game_dir);
    if libs.is_empty() {
        return Err(PatchError::SteamApiNotFound(game_dir.to_path_buf()));
    }

    let mut written = Vec::new();
    for lib in libs {
        if let Some(lib_dir) = lib.parent() {
            let settings_dir = lib_dir.join(STEAM_SETTINGS_DIR);
            written.push(install_avatar_into_settings_dir(&settings_dir, avatar_src)?);
        }
    }
    Ok(written)
}

/// Applies OpenSpaceFix to `game_dir`: backs up the existing Steam API library (or EOS SDK
/// library on EOSSDK-only games), copies `wrapper_binary` (if provided and matching), and
/// writes `openspacefix.ini`.
pub fn apply_patch(
    game_dir: &Path,
    wrapper_binary: Option<&Path>,
    config: &OsfConfig,
) -> Result<PatchOutcome, PatchError> {
    if !game_dir.is_dir() {
        return Err(PatchError::MissingGameDir(game_dir.to_path_buf()));
    }

    let steam_libs = find_steam_api_libraries(game_dir);
    let (libs, eos_only) = if steam_libs.is_empty() {
        let eos_libs = find_eos_sdk_libraries(game_dir);
        if eos_libs.is_empty() {
            return Err(PatchError::SteamApiNotFound(game_dir.to_path_buf()));
        }
        (eos_libs, true)
    } else {
        (steam_libs, false)
    };

    if let Some(wrapper) = wrapper_binary {
        if !wrapper.is_file() {
            return Err(PatchError::MissingWrapper(wrapper.to_path_buf()));
        }
    }

    let wrapper_filename = wrapper_binary
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .map(str::to_ascii_lowercase);

    // Fail closed BEFORE touching disk on EOSSDK-only games unless a matching EOSSDK wrapper
    // binary is actually being installed. Handler-only patching uses `apply_handler_only_patch`.
    if eos_only {
        let has_matching_eos_wrapper = wrapper_binary.is_some()
            && wrapper_filename.as_deref().is_some_and(|wf| {
                is_eos_sdk_filename(wf)
                    && libs.iter().any(|lib| {
                        lib.file_name()
                            .and_then(|n| n.to_str())
                            .map(str::to_ascii_lowercase)
                            .as_deref()
                            == Some(wf)
                    })
            });
        if !has_matching_eos_wrapper {
            return Err(PatchError::UnsupportedNoOp(
                game_dir.to_path_buf(),
                "EOSSDK-only game requires a matching EOS wrapper binary or a local handler"
                    .to_string(),
            ));
        }
    }

    let backup_dir = ensure_within_game_dir(game_dir, Path::new(BACKUP_DIR_NAME))?;
    reject_symlink(&backup_dir)?;
    let prev_manifest = if backup_dir.is_dir() {
        read_patch_manifest(&backup_dir)
    } else {
        None
    };
    let prior_wrote_steam_appid = prev_manifest
        .as_ref()
        .is_some_and(|m| m.wrote_steam_appid_txt);

    // Fail closed before touching disk if a live OSF/GBE wrapper exists with no backup,
    // so we never poison `.osf_backup` with our own wrapper DLL.
    for lib in &libs {
        let rel = lib.strip_prefix(game_dir).unwrap_or(lib.as_path());
        let _ = ensure_within_game_dir(game_dir, rel)?;
        let backup_path = if backup_dir.is_dir() {
            ensure_within_game_dir(&backup_dir, rel)?
        } else {
            backup_dir.join(rel)
        };
        reject_symlink(lib)?;
        reject_symlink(&backup_path)?;
        if !backup_path.exists() && !eos_only && binary_has_osf_gbe_marker(lib) {
            return Err(PatchError::WrapperAlreadyInstalledWithoutBackup(lib.clone()));
        }
    }

    fs::create_dir_all(&backup_dir)?;

    let mut primary_target: Option<PathBuf> = None;
    let mut primary_backup: Option<PathBuf> = None;
    let mut library_records: Vec<PatchedLibraryRecord> = Vec::new();
    let mut active_rel_paths: BTreeSet<String> = BTreeSet::new();

    for lib in &libs {
        let rel = lib.strip_prefix(game_dir).unwrap_or(lib.as_path());
        let rel_str = normalize_rel_path(rel);
        active_rel_paths.insert(rel_str.clone());
        let _ = ensure_within_game_dir(game_dir, rel)?;
        let backup_path = ensure_within_game_dir(&backup_dir, rel)?;
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent)?;
        }

        reject_symlink(lib)?;
        reject_symlink(&backup_path)?;

        let prev_rec = prev_manifest
            .as_ref()
            .and_then(|m| m.libraries.iter().find(|r| r.rel_path == rel_str));
        let mut refreshed_backup = false;
        let mut live_matches_prev_wrapper = false;

        if !backup_path.exists() {
            fs::copy(lib, &backup_path)?;
        } else {
            // Check whether the live binary is still our installed wrapper or was updated/replaced
            // externally (e.g., Steam game update or Verify Integrity).
            let (live_sha, live_size) = file_sha256_and_size(lib)?;
            live_matches_prev_wrapper = if let Some(rec) = prev_rec {
                match (&rec.wrapper_sha256, rec.wrapper_size) {
                    (Some(w_sha), Some(w_size)) => live_size == w_size && live_sha == *w_sha,
                    _ => false,
                }
            } else {
                let (orig_sha, orig_size) = file_sha256_and_size(&backup_path)?;
                (live_size != orig_size || live_sha != orig_sha) && binary_has_osf_gbe_marker(lib)
            };

            if !live_matches_prev_wrapper {
                fs::copy(lib, &backup_path)?;
                refreshed_backup = true;
            }
        }

        if !eos_only {
            if let Some(lib_dir) = lib.parent() {
                let settings_dir = lib_dir.join(STEAM_SETTINGS_DIR);
                let interfaces_path = settings_dir.join(STEAM_INTERFACES_FILE);
                if !interfaces_path.exists() || refreshed_backup {
                    if let Ok(orig_bytes) = fs::read(&backup_path) {
                        let interfaces = extract_steam_interfaces(&orig_bytes);
                        if !interfaces.is_empty() {
                            reject_symlink(&settings_dir)?;
                            fs::create_dir_all(&settings_dir)?;
                            reject_symlink(&interfaces_path)?;
                            fs::write(&interfaces_path, format!("{}\n", interfaces.join("\n")))?;
                        }
                    }
                }
                // Always enable avatar support per-game so both local and incoming
                // remote friend avatars work (especially under Proton/Wine, which
                // cannot see the host Linux ~/.local/share/GSE Saves/settings dir).
                ensure_enable_account_avatar(&settings_dir)?;
                #[cfg(not(target_os = "windows"))]
                if find_avatar_in_dir(&settings_dir).is_none() {
                    if let Some(global_avatar) = global_settings_dir()
                        .as_deref()
                        .and_then(find_avatar_in_dir)
                    {
                        let _ = install_avatar_into_settings_dir(&settings_dir, &global_avatar);
                    }
                }
            }
        }

        let should_replace = match (&wrapper_binary, &wrapper_filename) {
            (Some(_), Some(wf)) if eos_only => {
                let lib_name = lib
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_ascii_lowercase);
                is_eos_sdk_filename(wf) && lib_name.as_deref() == Some(wf.as_str())
            }
            (Some(_), Some(wf)) if libs.len() > 1 => {
                let lib_name = lib
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_ascii_lowercase);
                lib_name.as_deref() == Some(wf.as_str())
            }
            (Some(_), _) => !eos_only,
            (None, _) => false,
        };

        if let (true, Some(wrapper)) = (should_replace, wrapper_binary) {
            reject_symlink(wrapper)?;
            reject_symlink(lib)?;
            fs::copy(wrapper, lib)?;
        }

        let (original_sha256, original_size) = file_sha256_and_size(&backup_path)?;
        let (wrapper_sha256, wrapper_size) = if should_replace && wrapper_binary.is_some() {
            let (ws, wl) = file_sha256_and_size(lib)?;
            (Some(ws), Some(wl))
        } else if live_matches_prev_wrapper {
            let (ws, wl) = file_sha256_and_size(lib)?;
            (Some(ws), Some(wl))
        } else {
            (None, None)
        };
        library_records.push(PatchedLibraryRecord {
            rel_path: rel_str,
            platform: LibraryPlatform::from_path(lib),
            original_sha256,
            original_size,
            wrapper_sha256,
            wrapper_size,
        });

        if primary_target.is_none() || should_replace {
            if primary_target.is_none() {
                primary_target = Some(lib.clone());
                primary_backup = Some(backup_path);
            }
        }
    }

    let target_library = primary_target.expect("libs is non-empty");
    let backup_path = primary_backup.expect("libs is non-empty");

    let config_paths = resolve_config_paths(game_dir);
    for cfg_path in &config_paths {
        config.save_to_file(cfg_path)?;
    }

    let root_config_path = game_dir.join(CONFIG_FILE_NAME);
    if !config_paths.iter().any(|p| p == &root_config_path) {
        let _ = fs::remove_file(&root_config_path);
    }

    // Prune stale backups whose live destination no longer exists (e.g., Windows DLL backup
    // left over after Steam switched the game to Native Linux).
    let mut existing_backups = Vec::new();
    collect_backup_files_recursive(&backup_dir, &backup_dir, &mut existing_backups)?;
    let mut ignored_removed = Vec::new();
    for stale_bak in existing_backups {
        let rel = stale_bak
            .strip_prefix(&backup_dir)
            .unwrap_or(stale_bak.as_path());
        let rel_str = normalize_rel_path(rel);
        if active_rel_paths.contains(&rel_str) {
            continue;
        }
        let live_dst = ensure_within_game_dir(game_dir, rel)?;
        if !live_dst.exists() {
            let _ = fs::remove_file(&stale_bak);
            if let Some(bak_parent) = stale_bak.parent() {
                remove_empty_parent_dirs_within(bak_parent.to_path_buf(), &backup_dir);
            }
            if let Some(live_parent) = live_dst.parent() {
                if live_parent != game_dir && live_parent.is_dir() {
                    let stale_cfg = live_parent.join(CONFIG_FILE_NAME);
                    if !config_paths.contains(&stale_cfg) {
                        clean_dir_osf_artifacts(live_parent, false, &mut ignored_removed);
                    }
                }
            }
        }
    }

    let config_path = if eos_only {
        root_config_path
    } else {
        target_library
            .parent()
            .unwrap_or(game_dir)
            .join(CONFIG_FILE_NAME)
    };

    let appid_file = game_dir.join(STEAM_APPID_FILE);
    let appid_existed_before = appid_file.exists();
    let wrote_steam_appid_txt = if !eos_only && config.mode == NetworkingMode::SteamSdr {
        fs::write(&appid_file, format!("{}\n", config.tunnel_app_id))?;
        true
    } else {
        false
    };

    let manifest_cfg_paths: Vec<String> = config_paths
        .iter()
        .map(|p| normalize_rel_path(p.strip_prefix(game_dir).unwrap_or(p.as_path())))
        .collect();
    let manifest = PatchManifest {
        schema_version: PATCH_MANIFEST_SCHEMA_VERSION,
        libraries: library_records,
        config_paths: manifest_cfg_paths,
        wrote_steam_appid_txt: prior_wrote_steam_appid
            || (wrote_steam_appid_txt && !appid_existed_before),
        eos_only,
    };
    write_patch_manifest(&backup_dir, &manifest)?;

    Ok(PatchOutcome {
        target_library,
        backup_path,
        config_path,
        wrote_steam_appid_txt,
    })
}

/// Applies a user-supplied local handler to a non-Steamworks game (EOSSDK-only or no API)
/// and writes `openspacefix.ini` at the game root without redundantly backing up untouched
/// `EOSSDK` binaries. `remove_patch` rolls back the handler manifest and removes the config.
pub fn apply_handler_only_patch(
    game_dir: &Path,
    config: &OsfConfig,
    loaded: &crate::handler::LoadedHandler,
    vars: &crate::handler::HandlerTemplateVars,
    plan: &crate::handler::HandlerPlan,
) -> Result<(PathBuf, crate::handler::HandlerApplyOutcome), PatchError> {
    if !game_dir.is_dir() {
        return Err(PatchError::MissingGameDir(game_dir.to_path_buf()));
    }
    let config_path = game_dir.join(CONFIG_FILE_NAME);
    reject_symlink(&config_path)?;
    let h_out = crate::handler::apply_handler_with_plan(loaded, game_dir, vars, plan)?;
    config.save_to_file(&config_path)?;
    Ok((config_path, h_out))
}

/// Smartly unpatches `game_dir`:
/// - Never overwrites a Steam-updated / externally replaced Steamworks library.
/// - Never recreates missing directories or restores wrong-platform libraries after a
///   Windows ↔ Linux depot switch.
/// - Cleans up `openspacefix.ini`, `steam_settings` artifacts, handler manifests, and `.osf_backup/`.
/// - Cleans orphaned `openspacefix.ini` files when `.osf_backup/` is already missing.
pub fn remove_patch_smart(game_dir: &Path) -> Result<UnpatchOutcome, PatchError> {
    let backup_dir = ensure_within_game_dir(game_dir, Path::new(BACKUP_DIR_NAME))?;
    reject_symlink(&backup_dir)?;

    if !backup_dir.is_dir() {
        let steam_libs = find_steam_api_libraries(game_dir);
        let health = inspect_patch_health_with_libs(game_dir, &steam_libs);
        let orphaned_cfgs = health.issues.iter().find_map(|issue| match issue {
            PatchIssueKind::OrphanedConfigWithoutBackup { config_paths, .. } => {
                Some(config_paths.clone())
            }
            _ => None,
        });
        let Some(cfg_rels) = orphaned_cfgs else {
            return Err(PatchError::BackupNotFound(game_dir.to_path_buf()));
        };
        let mut outcome = UnpatchOutcome {
            cleaned_orphaned_only: true,
            ..Default::default()
        };
        for rel in cfg_rels {
            if let Ok(cfg_path) = ensure_within_game_dir(game_dir, Path::new(&rel)) {
                if cfg_path.is_file()
                    && !fs::symlink_metadata(&cfg_path).is_ok_and(|m| m.file_type().is_symlink())
                    && fs::remove_file(&cfg_path).is_ok()
                {
                    outcome.removed_artifacts.push(cfg_path.clone());
                }
                if let Some(parent) = cfg_path.parent() {
                    clean_dir_osf_artifacts(
                        parent,
                        parent == game_dir,
                        &mut outcome.removed_artifacts,
                    );
                }
            }
        }
        for lib in &steam_libs {
            if let Some(parent) = lib.parent() {
                clean_dir_osf_artifacts(
                    parent,
                    parent == game_dir,
                    &mut outcome.removed_artifacts,
                );
            }
            if binary_has_osf_gbe_marker(lib) {
                outcome.live_wrapper_without_backup.push(lib.clone());
            }
        }
        return Ok(outcome);
    }

    let manifest_opt = read_patch_manifest(&backup_dir);
    let mut outcome = UnpatchOutcome::default();
    outcome.restored_files = rollback_handler_manifest(game_dir)?;

    let mut backup_files = Vec::new();
    collect_backup_files_recursive(&backup_dir, &backup_dir, &mut backup_files)?;

    for src in backup_files {
        let rel = src.strip_prefix(&backup_dir).unwrap_or(src.as_path());
        let rel_str = normalize_rel_path(rel);
        let dst = ensure_within_game_dir(game_dir, rel)?;
        reject_symlink(&dst)?;

        if let Some(parent) = dst.parent() {
            if parent.is_dir() {
                reject_symlink(parent)?;
                clean_dir_osf_artifacts(parent, parent == game_dir, &mut outcome.removed_artifacts);
            }
        }

        if !dst.is_file() {
            outcome.skipped_restores.push(SkippedRestore {
                path: dst,
                reason: SkippedRestoreReason::TargetMissingOrPlatformSwitched,
            });
            continue;
        }

        let (live_sha, live_size) = file_sha256_and_size(&dst)?;
        let (orig_sha, orig_size) = file_sha256_and_size(&src)?;
        if live_size == orig_size && live_sha == orig_sha {
            outcome.skipped_restores.push(SkippedRestore {
                path: dst,
                reason: SkippedRestoreReason::AlreadyMatchesOriginal,
            });
            continue;
        }

        let should_restore = if let Some(ref manifest) = manifest_opt {
            if let Some(rec) = manifest.libraries.iter().find(|r| r.rel_path == rel_str) {
                match (&rec.wrapper_sha256, rec.wrapper_size) {
                    (Some(w_sha), Some(w_size)) => live_size == w_size && live_sha == *w_sha,
                    _ => false,
                }
            } else {
                binary_has_osf_gbe_marker(&dst)
            }
        } else {
            binary_has_osf_gbe_marker(&dst)
        };

        if should_restore {
            fs::copy(&src, &dst)?;
            outcome.restored_files.push(dst);
        } else {
            outcome.skipped_restores.push(SkippedRestore {
                path: dst,
                reason: SkippedRestoreReason::ReplacedByNewerBinary,
            });
        }
    }

    // Clean configs & steam_settings in manifest paths and current live library directories
    // (handles platform-switched depots where config/settings were placed next to the new lib).
    let mut cfg_targets = resolve_config_paths(game_dir);
    let root_cfg = game_dir.join(CONFIG_FILE_NAME);
    if !cfg_targets.contains(&root_cfg) {
        cfg_targets.push(root_cfg);
    }
    if let Some(ref manifest) = manifest_opt {
        for rel_cfg in &manifest.config_paths {
            if let Ok(p) = ensure_within_game_dir(game_dir, Path::new(rel_cfg)) {
                if !cfg_targets.contains(&p) {
                    cfg_targets.push(p);
                }
            }
        }
    }
    for cfg_p in cfg_targets {
        if cfg_p.is_file()
            && !fs::symlink_metadata(&cfg_p).is_ok_and(|m| m.file_type().is_symlink())
            && fs::remove_file(&cfg_p).is_ok()
            && !outcome.removed_artifacts.contains(&cfg_p)
        {
            outcome.removed_artifacts.push(cfg_p.clone());
        }
        if let Some(parent) = cfg_p.parent() {
            clean_dir_osf_artifacts(parent, parent == game_dir, &mut outcome.removed_artifacts);
        }
    }

    let should_remove_appid = manifest_opt
        .as_ref()
        .map(|m| m.wrote_steam_appid_txt)
        .unwrap_or(true);
    if should_remove_appid {
        let steam_appid_path = game_dir.join(STEAM_APPID_FILE);
        if steam_appid_path.is_file()
            && !fs::symlink_metadata(&steam_appid_path).is_ok_and(|m| m.file_type().is_symlink())
            && fs::remove_file(&steam_appid_path).is_ok()
        {
            outcome.removed_artifacts.push(steam_appid_path);
        }
    }

    fs::remove_dir_all(&backup_dir)?;
    Ok(outcome)
}

/// Restores the backed-up Steam API library, rolls back any local handler files/tweaks,
/// and removes OpenSpaceFix configuration artifacts.
pub fn remove_patch(game_dir: &Path) -> Result<Vec<PathBuf>, PatchError> {
    remove_patch_smart(game_dir).map(|o| o.restored_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("osf_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn patch_and_unpatch_restores_original_dll() {
        let game_dir = make_temp_dir("patch");
        let original_dll = game_dir.join("steam_api64.dll");
        let wrapper_src = game_dir.join("wrapper_build.dll");

        fs::write(&original_dll, b"ORIGINAL_STEAM_DLL").unwrap();
        fs::write(&wrapper_src, b"OPENSPACEFIX_WRAPPER").unwrap();

        let mut cfg = OsfConfig::default();
        cfg.real_app_id = 413150;
        cfg.mode = NetworkingMode::SteamSdr;
        cfg.tunnel_app_id = 480;

        let outcome = apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();
        assert!(outcome.wrote_steam_appid_txt);
        assert_eq!(fs::read(&original_dll).unwrap(), b"OPENSPACEFIX_WRAPPER");
        assert!(game_dir.join(CONFIG_FILE_NAME).is_file());

        let restored = remove_patch(&game_dir).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(fs::read(&original_dll).unwrap(), b"ORIGINAL_STEAM_DLL");
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn patch_and_unpatch_unity_nested_plugins_layout() {
        let game_dir = make_temp_dir("unity_patch");
        let plugins_dir = game_dir
            .join("Lethal Company_Data")
            .join("Plugins")
            .join("x86_64");
        fs::create_dir_all(&plugins_dir).unwrap();

        let original_dll = plugins_dir.join("steam_api64.dll");
        let wrapper_src = game_dir.join("steam_api64.dll.src");
        let stale_root_ini = game_dir.join(CONFIG_FILE_NAME);
        fs::write(&original_dll, b"UNITY_ORIG_STEAM_API").unwrap();
        fs::write(&wrapper_src, b"OSF_GBE_WRAPPER").unwrap();
        fs::write(&stale_root_ini, b"STALE_ROOT_INI").unwrap();

        let mut cfg = OsfConfig::default();
        cfg.real_app_id = 1966720;
        cfg.game_name = "Lethal Company".to_string();
        cfg.room_code = "A3F91C".to_string();

        let outcome = apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();
        assert_eq!(outcome.target_library, original_dll);
        assert_eq!(outcome.config_path, plugins_dir.join(CONFIG_FILE_NAME));
        assert_eq!(fs::read(&original_dll).unwrap(), b"OSF_GBE_WRAPPER");
        assert!(!stale_root_ini.exists());
        assert!(plugins_dir.join(CONFIG_FILE_NAME).is_file());

        let restored = remove_patch(&game_dir).unwrap();
        assert_eq!(restored.len(), 1);
        assert_eq!(fs::read(&original_dll).unwrap(), b"UNITY_ORIG_STEAM_API");
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!plugins_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn extract_steam_interfaces_finds_versioned_strings() {
        let payload = b"\0\0SteamClient021\0garbage\0SteamMatchMaking009\0STEAMAPPS_INTERFACE_VERSION008\0SteamFoo001\0";
        let found = extract_steam_interfaces(payload);
        assert_eq!(
            found,
            vec![
                "STEAMAPPS_INTERFACE_VERSION008".to_string(),
                "SteamClient021".to_string(),
                "SteamMatchMaking009".to_string(),
            ]
        );
    }

    #[test]
    fn patch_generates_and_unpatch_removes_steam_interfaces_txt() {
        let game_dir = make_temp_dir("interfaces");
        let original_dll = game_dir.join("steam_api64.dll");
        let wrapper_src = game_dir.join("wrapper.dll");

        fs::write(
            &original_dll,
            b"MZ\0\0SteamClient020\0SteamUser023\0SteamNetworkingSockets012\0",
        )
        .unwrap();
        fs::write(&wrapper_src, b"WRAPPER").unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();

        let interfaces_path = game_dir.join(STEAM_SETTINGS_DIR).join(STEAM_INTERFACES_FILE);
        assert!(interfaces_path.is_file());
        let contents = fs::read_to_string(&interfaces_path).unwrap();
        assert!(contents.contains("SteamClient020"));
        assert!(contents.contains("SteamUser023"));
        assert!(contents.contains("SteamNetworkingSockets012"));

        remove_patch(&game_dir).unwrap();
        assert!(!interfaces_path.exists());
        let settings_dir = game_dir.join(STEAM_SETTINGS_DIR);
        if settings_dir.exists() {
            let remaining: Vec<String> = fs::read_dir(&settings_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                remaining
                    .iter()
                    .all(|name| name.starts_with("account_avatar.")),
                "unexpected files remaining in steam_settings: {remaining:?}"
            );
        }

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn set_game_avatar_copies_into_steam_settings() {
        let game_dir = make_temp_dir("avatar");
        let plugins_dir = game_dir.join("Game_Data").join("Plugins").join("x86_64");
        fs::create_dir_all(&plugins_dir).unwrap();
        fs::write(plugins_dir.join("steam_api64.dll"), b"DLL").unwrap();

        let avatar_src = game_dir.join("my_pic.png");
        fs::write(&avatar_src, b"FAKE_PNG_DATA").unwrap();

        let written = set_game_avatar(&game_dir, &avatar_src).unwrap();
        assert_eq!(written.len(), 1);
        let settings_dir = plugins_dir.join("steam_settings");
        let expected = settings_dir.join("account_avatar.png");
        assert_eq!(written[0], expected);
        assert_eq!(fs::read(&expected).unwrap(), b"FAKE_PNG_DATA");

        let configs_main = fs::read_to_string(settings_dir.join(CONFIGS_MAIN_INI)).unwrap();
        assert!(configs_main.contains("[main::general]"));
        assert!(configs_main.contains("enable_account_avatar=1"));

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn set_game_avatar_replaces_stale_extension() {
        let game_dir = make_temp_dir("avatar_replace");
        let plugins_dir = game_dir.join("Game_Data").join("Plugins").join("x86_64");
        fs::create_dir_all(&plugins_dir).unwrap();
        fs::write(plugins_dir.join("steam_api64.dll"), b"DLL").unwrap();

        let png_src = game_dir.join("old.png");
        let jpg_src = game_dir.join("new.jpg");
        fs::write(&png_src, b"PNG_DATA").unwrap();
        fs::write(&jpg_src, b"JPG_DATA").unwrap();

        set_game_avatar(&game_dir, &png_src).unwrap();
        let settings_dir = plugins_dir.join("steam_settings");
        assert!(settings_dir.join("account_avatar.png").exists());

        set_game_avatar(&game_dir, &jpg_src).unwrap();
        assert!(!settings_dir.join("account_avatar.png").exists());
        assert_eq!(
            fs::read(settings_dir.join("account_avatar.jpg")).unwrap(),
            b"JPG_DATA"
        );

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn ensure_enable_account_avatar_preserves_existing_ini() {
        let dir = make_temp_dir("configs_main_preserve");
        let ini_path = dir.join(CONFIGS_MAIN_INI);
        fs::write(
            &ini_path,
            "[main::connectivity]\nlisten_port=47584\n\n[main::general]\nnew_app_ticket=1\nenable_account_avatar=0\n",
        )
        .unwrap();

        ensure_enable_account_avatar(&dir).unwrap();
        let updated = fs::read_to_string(&ini_path).unwrap();
        assert!(updated.contains("[main::connectivity]"));
        assert!(updated.contains("listen_port=47584"));
        assert!(updated.contains("new_app_ticket=1"));
        assert!(updated.contains("enable_account_avatar=1"));
        assert!(!updated.contains("enable_account_avatar=0"));

        // Section exists without key
        fs::write(
            &ini_path,
            "[main::general]\nnew_app_ticket=1\n\n[main::misc]\nachievements_bypass=0\n",
        )
        .unwrap();
        ensure_enable_account_avatar(&dir).unwrap();
        let updated2 = fs::read_to_string(&ini_path).unwrap();
        let gen_pos = updated2.find("[main::general]").unwrap();
        let key_pos = updated2.find("enable_account_avatar=1").unwrap();
        let misc_pos = updated2.find("[main::misc]").unwrap();
        assert!(gen_pos < key_pos && key_pos < misc_pos);
        assert!(updated2.contains("achievements_bypass=0"));

        // File exists without [main::general]
        fs::write(&ini_path, "[main::misc]\nachievements_bypass=0\n").unwrap();
        ensure_enable_account_avatar(&dir).unwrap();
        let updated3 = fs::read_to_string(&ini_path).unwrap();
        assert!(updated3.contains("achievements_bypass=0"));
        assert!(updated3.contains("[main::general]\nenable_account_avatar=1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finds_unreal_engine_deep_steam_api_dll() {
        let game_dir = make_temp_dir("ue_deep");
        let ue_dir = game_dir
            .join("Engine")
            .join("Binaries")
            .join("ThirdParty")
            .join("Steamworks")
            .join("Steamv161")
            .join("Win64");
        fs::create_dir_all(&ue_dir).unwrap();
        let dll = ue_dir.join("steam_api64.dll");
        fs::write(&dll, b"UE_STEAM_DLL").unwrap();

        let found = find_steam_api_libraries(&game_dir);
        assert_eq!(found, vec![dll]);

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn scan_pre_patch_warnings_detects_eos_eac_battleye_and_steamstub() {
        let game_dir = make_temp_dir("prepatch_warn");
        let eac_dir = game_dir.join("EasyAntiCheat");
        let be_dir = game_dir.join("BattlEye");
        fs::create_dir_all(&eac_dir).unwrap();
        fs::create_dir_all(&be_dir).unwrap();
        fs::write(game_dir.join("EOSSDK-Win64-Shipping.dll"), b"EOS").unwrap();
        fs::write(game_dir.join("Game.exe"), b"MZ\0\0\0\0.bind\0\0\0").unwrap();

        let warnings = scan_pre_patch_warnings(&game_dir);
        let kinds: BTreeSet<PrePatchWarningKind> = warnings.iter().map(|w| w.kind).collect();
        assert!(kinds.contains(&PrePatchWarningKind::EosSdk));
        assert!(kinds.contains(&PrePatchWarningKind::EasyAntiCheat));
        assert!(kinds.contains(&PrePatchWarningKind::BattlEye));
        assert!(kinds.contains(&PrePatchWarningKind::DrmMarker));
        assert_eq!(warnings.len(), 4);

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn scan_pre_patch_warnings_detects_nested_steamstub() {
        let game_dir = make_temp_dir("prepatch_nested_steamstub");
        let bin_dir = game_dir.join("build").join("game");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("OrcsMustDie2.exe"), b"MZ\0\0\0\0.bind\0\0\0").unwrap();

        let warnings = scan_pre_patch_warnings(&game_dir);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].kind, PrePatchWarningKind::DrmMarker);
        assert_eq!(warnings[0].label, "STEAMSTUB_DRM");

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn scan_pre_patch_warnings_clean_dir_returns_empty() {
        let game_dir = make_temp_dir("prepatch_clean");
        fs::write(game_dir.join("Game.exe"), b"MZ\0\0.text\0.rdata\0").unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"STEAM").unwrap();

        assert!(scan_pre_patch_warnings(&game_dir).is_empty());

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn detect_launch_exe_prefers_api_dir_and_ignores_crash_handlers() {
        let game_dir = make_temp_dir("launch_exe");
        let bin_dir = game_dir.join("build").join("release");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(game_dir.join("UnityCrashHandler64.exe"), vec![0u8; 4096]).unwrap();
        fs::write(bin_dir.join("steam_api.dll"), b"DLL").unwrap();
        let game_exe = bin_dir.join("OrcsMustDie2.exe");
        fs::write(&game_exe, vec![0u8; 1024]).unwrap();

        let detected = detect_launch_exe(&game_dir, "Orcs Must Die 2").unwrap();
        assert_eq!(detected, game_exe);

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn scan_pre_patch_warnings_detects_photon() {
        let game_dir = make_temp_dir("prepatch_photon");
        let managed = game_dir.join("Game_Data").join("Managed");
        fs::create_dir_all(&managed).unwrap();
        fs::write(managed.join("Photon3Unity3D.dll"), b"PHOTON").unwrap();

        let warnings = scan_pre_patch_warnings(&game_dir);
        assert!(warnings.iter().any(|w| w.kind == PrePatchWarningKind::Photon));

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn patch_with_handler_and_unpatch_restores_dll_and_handler_changes() {
        use crate::handler::{apply_handler, load_handler};

        let root = make_temp_dir("patch_handler_unpatch");
        let game_dir = root.join("game");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("mods")).unwrap();

        fs::write(game_dir.join("steam_api64.dll"), b"ORIG_STEAM_API").unwrap();
        fs::write(game_dir.join("settings.ini"), "[Net]\nLan=0\n").unwrap();
        let wrapper = root.join("wrapper_steam_api64.dll");
        fs::write(&wrapper, b"OSF_WRAPPER").unwrap();
        fs::write(handlers_dir.join("mods/coop.dll"), b"USER_COOP_MOD").unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "copy_files": [{ "source": "mods/coop.dll", "dest": "mods/coop.dll" }],
                "config_tweaks": [{ "file": "settings.ini", "format": "ini", "section": "Net", "key": "Lan", "value": "1" }]
            }"#,
        )
        .unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&game_dir, Some(&wrapper), &cfg).unwrap();
        let loaded = load_handler(&handler_path).unwrap();
        apply_handler(&loaded, &game_dir).unwrap();

        assert_eq!(fs::read(game_dir.join("steam_api64.dll")).unwrap(), b"OSF_WRAPPER");
        assert_eq!(fs::read(game_dir.join("mods/coop.dll")).unwrap(), b"USER_COOP_MOD");
        assert!(fs::read_to_string(game_dir.join("settings.ini")).unwrap().contains("Lan=1"));

        let restored = remove_patch(&game_dir).unwrap();
        assert!(!restored.is_empty());
        assert_eq!(fs::read(game_dir.join("steam_api64.dll")).unwrap(), b"ORIG_STEAM_API");
        assert!(!game_dir.join("mods/coop.dll").exists());
        assert!(!game_dir.join("mods").exists());
        assert_eq!(fs::read_to_string(game_dir.join("settings.ini")).unwrap(), "[Net]\nLan=0\n");
        assert!(!game_dir.join(".osf_backup").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reject_symlink_blocks_symlinked_targets() {
        let root = std::env::temp_dir().join(format!(
            "osf_patcher_sym_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let target = root.join("outside.txt");
        let link = root.join("link.txt");
        fs::write(&target, b"secret").unwrap();

        #[cfg(unix)]
        let sym_res = std::os::unix::fs::symlink(&target, &link);
        #[cfg(windows)]
        let sym_res = std::os::windows::fs::symlink_file(&target, &link);

        if let Err(e) = sym_res {
            // Windows without Developer Mode / elevated privilege cannot create symlinks.
            if e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1314) {
                let _ = fs::remove_dir_all(&root);
                return;
            }
            panic!("unexpected symlink error: {e}");
        }

        assert!(reject_symlink(&link).is_err());
        assert!(reject_symlink(&target).is_ok());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_patch_and_remove_patch_work_for_eossdk_only_game() {
        let root = std::env::temp_dir().join(format!(
            "osf_patcher_eos_only_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = root.join("EpicGame");
        let eos_dir = game_dir.join("Engine/Binaries/Win64");
        fs::create_dir_all(&eos_dir).unwrap();
        let eos_dll = eos_dir.join("EOSSDK-Win64-Shipping.dll");
        fs::write(&eos_dll, b"ORIG_EOS_SDK").unwrap();

        // Steam wrapper or None must FAIL CLOSED on an EOSSDK-only game without touching disk.
        let steam_wrapper = root.join("steam_api64.dll");
        fs::write(&steam_wrapper, b"STEAM_WRAPPER").unwrap();

        let mut cfg = OsfConfig::default();
        cfg.mode = NetworkingMode::SteamSdr;
        cfg.game_name = "Epic Only".to_string();

        assert!(matches!(
            apply_patch(&game_dir, None, &cfg),
            Err(PatchError::UnsupportedNoOp(..))
        ));
        assert!(matches!(
            apply_patch(&game_dir, Some(&steam_wrapper), &cfg),
            Err(PatchError::UnsupportedNoOp(..))
        ));
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert_eq!(fs::read(&eos_dll).unwrap(), b"ORIG_EOS_SDK");

        // Matching EOS wrapper IS allowed to replace the EOSSDK DLL.
        let eos_wrapper = root.join("EOSSDK-Win64-Shipping.dll");
        fs::write(&eos_wrapper, b"EMU_EOS_SDK").unwrap();
        let outcome = apply_patch(&game_dir, Some(&eos_wrapper), &cfg).unwrap();
        assert_eq!(outcome.target_library, eos_dll);
        assert_eq!(outcome.config_path, game_dir.join(CONFIG_FILE_NAME));
        assert!(!outcome.wrote_steam_appid_txt);
        assert_eq!(fs::read(&eos_dll).unwrap(), b"EMU_EOS_SDK");
        assert_eq!(fs::read(&outcome.backup_path).unwrap(), b"ORIG_EOS_SDK");
        assert!(game_dir.join(CONFIG_FILE_NAME).is_file());

        // Re-patch must not overwrite original backup.
        fs::write(&eos_wrapper, b"EMU_EOS_SDK_V2").unwrap();
        apply_patch(&game_dir, Some(&eos_wrapper), &cfg).unwrap();
        assert_eq!(fs::read(&eos_dll).unwrap(), b"EMU_EOS_SDK_V2");
        assert_eq!(fs::read(&outcome.backup_path).unwrap(), b"ORIG_EOS_SDK");

        let restored = remove_patch(&game_dir).unwrap();
        assert!(restored.contains(&eos_dll));
        assert_eq!(fs::read(&eos_dll).unwrap(), b"ORIG_EOS_SDK");
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn eossdk_only_patch_with_handler_replacement_restores_original_on_unpatch() {
        let root = std::env::temp_dir().join(format!(
            "osf_patcher_eos_handler_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = root.join("EpicGame");
        let eos_dir = game_dir.join("Engine/Binaries/Win64");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&eos_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("eos")).unwrap();

        let eos_dll = eos_dir.join("EOSSDK-Win64-Shipping.dll");
        fs::write(&eos_dll, b"ORIG_EOS_BYTES").unwrap();
        fs::write(handlers_dir.join("eos/EOSSDK-Win64-Shipping.dll"), b"HANDLER_EOS_BYTES")
            .unwrap();

        let handler_path = handlers_dir.join("epic_TestApp.json");
        fs::write(
            &handler_path,
            r#"{
                "schema_version": 1,
                "external_id": "TestApp",
                "name": "Test EOS Handler",
                "copy_files": [
                    {
                        "source": "eos/EOSSDK-Win64-Shipping.dll",
                        "dest": "Engine/Binaries/Win64/EOSSDK-Win64-Shipping.dll",
                        "overwrite": true
                    }
                ]
            }"#,
        )
        .unwrap();

        let mut cfg = OsfConfig::default();
        cfg.mode = NetworkingMode::Lan;
        let loaded = crate::handler::load_handler(&handler_path).unwrap();
        let plan = crate::handler::preview_handler_plan(&loaded, &game_dir).unwrap();
        let (cfg_path, _) = apply_handler_only_patch(
            &game_dir,
            &cfg,
            &loaded,
            &crate::handler::HandlerTemplateVars::default(),
            &plan,
        )
        .unwrap();
        assert_eq!(cfg_path, game_dir.join(CONFIG_FILE_NAME));
        assert!(cfg_path.is_file());
        assert_eq!(fs::read(&eos_dll).unwrap(), b"HANDLER_EOS_BYTES");
        // No redundant top-level EOSSDK backup outside .osf_handler_files.
        assert!(!game_dir
            .join(BACKUP_DIR_NAME)
            .join("Engine/Binaries/Win64/EOSSDK-Win64-Shipping.dll")
            .exists());

        remove_patch(&game_dir).unwrap();
        assert_eq!(fs::read(&eos_dll).unwrap(), b"ORIG_EOS_BYTES");
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_api_game_handler_only_patch_applies_and_restores_cleanly() {
        let root = std::env::temp_dir().join(format!(
            "osf_patcher_no_api_handler_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = root.join("NoApiGame");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("files")).unwrap();
        fs::write(handlers_dir.join("files/lan_mod.dll"), b"MOD_BYTES").unwrap();

        let handler_path = handlers_dir.join("custom_NoApiGame.json");
        fs::write(
            &handler_path,
            r#"{
                "schema_version": 1,
                "name": "No-API LAN Handler",
                "copy_files": [
                    { "source": "files/lan_mod.dll", "dest": "lan_mod.dll" }
                ]
            }"#,
        )
        .unwrap();

        let cfg = OsfConfig::default();
        let loaded = crate::handler::load_handler(&handler_path).unwrap();
        let plan = crate::handler::preview_handler_plan(&loaded, &game_dir).unwrap();
        apply_handler_only_patch(
            &game_dir,
            &cfg,
            &loaded,
            &crate::handler::HandlerTemplateVars::default(),
            &plan,
        )
        .unwrap();
        assert!(game_dir.join("lan_mod.dll").is_file());
        assert!(game_dir.join(CONFIG_FILE_NAME).is_file());

        remove_patch(&game_dir).unwrap();
        assert!(!game_dir.join("lan_mod.dll").exists());
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_and_remove_patch_reject_preexisting_backup_symlink_or_junction() {
        let root = std::env::temp_dir().join(format!(
            "osf_patch_junction_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let outside = root.join("outside");
        let game_dir = root.join("game");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(outside.join("sentinel.txt"), b"DO_NOT_DELETE").unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"ORIG_STEAM_API").unwrap();

        let backup_link = game_dir.join(BACKUP_DIR_NAME);
        let linked = {
            #[cfg(target_os = "windows")]
            {
                std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&backup_link)
                    .arg(&outside)
                    .output()
                    .is_ok_and(|o| o.status.success())
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&outside, &backup_link).is_ok()
            }
            #[cfg(not(any(target_os = "windows", unix)))]
            {
                false
            }
        };
        if linked {
            let cfg = OsfConfig::default();
            assert!(apply_patch(&game_dir, None, &cfg).is_err());
            assert!(remove_patch(&game_dir).is_err());
            assert_eq!(fs::read(outside.join("sentinel.txt")).unwrap(), b"DO_NOT_DELETE");
            assert!(!outside.join("steam_api64.dll").exists());
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_tracks_healthy_patch_and_smart_unpatch_preserves_steam_updated_dll() {
        let game_dir = make_temp_dir("smart_steam_update");
        let dll = game_dir.join("steam_api64.dll");
        let wrapper_src = game_dir.join("wrapper_src.dll");
        fs::write(&dll, b"VALVE_V1_ORIG\0SteamClient020\0").unwrap();
        fs::write(&wrapper_src, b"OSF_GBE_WRAPPER_V1").unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();

        let manifest_path = game_dir.join(BACKUP_DIR_NAME).join(PATCH_MANIFEST_FILE);
        assert!(manifest_path.is_file());
        let h_ok = inspect_patch_health(&game_dir);
        assert_eq!(h_ok.state, PatchState::Patched);
        assert!(h_ok.has_manifest);
        assert!(h_ok.issues.is_empty());

        // Simulate Steam updating the game with a newer official Valve DLL.
        fs::write(&dll, b"VALVE_V2_NEW\0SteamClient022\0").unwrap();
        let h_upd = inspect_patch_health(&game_dir);
        assert_eq!(h_upd.state, PatchState::PartialOrBroken);
        assert!(h_upd.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::WrapperReplacedExternally {
                matches_original_backup: false,
                ..
            }
        )));

        // Smart unpatch must NOT overwrite VALVE_V2_NEW.
        let outcome = remove_patch_smart(&game_dir).unwrap();
        assert!(outcome.restored_files.is_empty());
        assert_eq!(outcome.skipped_restores.len(), 1);
        assert_eq!(
            outcome.skipped_restores[0].reason,
            SkippedRestoreReason::ReplacedByNewerBinary
        );
        assert_eq!(fs::read(&dll).unwrap(), b"VALVE_V2_NEW\0SteamClient022\0");
        assert!(!game_dir.join(CONFIG_FILE_NAME).exists());
        assert!(!game_dir.join(BACKUP_DIR_NAME).exists());
        assert_eq!(inspect_patch_health(&game_dir).state, PatchState::Vanilla);

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn steam_verify_exact_original_skips_restore_and_repatch_refreshes_backup() {
        let game_dir = make_temp_dir("smart_verify_repatch");
        let dll = game_dir.join("steam_api64.dll");
        let wrapper_src = game_dir.join("wrapper_src.dll");
        let v1 = b"VALVE_V1\0SteamClient020\0";
        let v2 = b"VALVE_V2\0SteamClient022\0";
        fs::write(&dll, v1).unwrap();
        fs::write(&wrapper_src, b"OSF_GBE_WRAPPER").unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();

        // Steam Verify Integrity restores exact original V1 bytes.
        fs::write(&dll, v1).unwrap();
        let h_ver = inspect_patch_health(&game_dir);
        assert_eq!(h_ver.state, PatchState::PartialOrBroken);
        assert!(h_ver.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::WrapperReplacedExternally {
                matches_original_backup: true,
                ..
            }
        )));
        let outcome = remove_patch_smart(&game_dir).unwrap();
        assert!(outcome.restored_files.is_empty());
        assert_eq!(
            outcome.skipped_restores[0].reason,
            SkippedRestoreReason::AlreadyMatchesOriginal
        );
        assert_eq!(fs::read(&dll).unwrap(), v1);

        // Re-patch after Steam update V2 refreshes backup & regenerates steam_interfaces.txt.
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();
        fs::write(&dll, v2).unwrap();
        apply_patch(&game_dir, Some(&wrapper_src), &cfg).unwrap();
        assert_eq!(fs::read(&dll).unwrap(), b"OSF_GBE_WRAPPER");
        assert_eq!(
            fs::read(game_dir.join(BACKUP_DIR_NAME).join("steam_api64.dll")).unwrap(),
            v2
        );
        let ifaces =
            fs::read_to_string(game_dir.join(STEAM_SETTINGS_DIR).join(STEAM_INTERFACES_FILE))
                .unwrap();
        assert!(ifaces.contains("SteamClient022"));
        assert!(!ifaces.contains("SteamClient020"));

        let restored = remove_patch_smart(&game_dir).unwrap();
        assert_eq!(restored.restored_files, vec![dll.clone()]);
        assert_eq!(fs::read(&dll).unwrap(), v2);

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn platform_switch_windows_to_linux_and_back_never_restores_wrong_platform() {
        // Windows -> Linux
        let win_to_lin = make_temp_dir("plat_win_to_lin");
        let win_sub = win_to_lin.join("Plugins/x86_64");
        fs::create_dir_all(&win_sub).unwrap();
        let win_dll = win_sub.join("steam_api64.dll");
        let win_wrap = win_to_lin.join("wrap_win.dll");
        let lin_wrap = win_to_lin.join("wrap_lin.so");
        fs::write(&win_dll, b"ORIG_WIN_DLL").unwrap();
        fs::write(&win_wrap, b"OSF_WIN_WRAP").unwrap();
        fs::write(&lin_wrap, b"OSF_LIN_WRAP").unwrap();

        let cfg = OsfConfig::default();
        apply_patch(&win_to_lin, Some(&win_wrap), &cfg).unwrap();

        // Simulate Steam replacing Windows depot with Native Linux depot.
        fs::remove_dir_all(&win_sub).unwrap();
        let lin_sub = win_to_lin.join("Linux64");
        fs::create_dir_all(&lin_sub).unwrap();
        let lin_so = lin_sub.join("libsteam_api.so");
        fs::write(&lin_so, b"ORIG_LIN_SO").unwrap();

        let h_sw = inspect_patch_health(&win_to_lin);
        assert_eq!(h_sw.state, PatchState::PartialOrBroken);
        assert!(h_sw.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::PlatformSwitched {
                backed_up_platform: LibraryPlatform::WindowsX64,
                ..
            }
        )));

        // Re-patching for Linux prunes the stale Windows backup.
        apply_patch(&win_to_lin, Some(&lin_wrap), &cfg).unwrap();
        assert!(!win_to_lin
            .join(BACKUP_DIR_NAME)
            .join("Plugins/x86_64/steam_api64.dll")
            .exists());
        assert!(win_to_lin
            .join(BACKUP_DIR_NAME)
            .join("Linux64/libsteam_api.so")
            .is_file());
        assert_eq!(inspect_patch_health(&win_to_lin).state, PatchState::Patched);

        // Now simulate Linux -> Windows switch and verify smart unpatch does NOT recreate libsteam_api.so.
        fs::remove_dir_all(&lin_sub).unwrap();
        fs::create_dir_all(&win_sub).unwrap();
        fs::write(&win_dll, b"NEW_WIN_DLL").unwrap();

        let h_back = inspect_patch_health(&win_to_lin);
        assert_eq!(h_back.state, PatchState::PartialOrBroken);
        assert!(h_back.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::PlatformSwitched {
                backed_up_platform: LibraryPlatform::Linux,
                ..
            }
        )));

        let out = remove_patch_smart(&win_to_lin).unwrap();
        assert!(!lin_so.exists());
        assert!(!lin_sub.exists());
        assert_eq!(fs::read(&win_dll).unwrap(), b"NEW_WIN_DLL");
        assert!(out
            .skipped_restores
            .iter()
            .any(|s| s.reason == SkippedRestoreReason::TargetMissingOrPlatformSwitched));
        assert!(!win_to_lin.join(BACKUP_DIR_NAME).exists());
        assert_eq!(inspect_patch_health(&win_to_lin).state, PatchState::Vanilla);

        let _ = fs::remove_dir_all(&win_to_lin);
    }

    #[test]
    fn legacy_pre_manifest_backup_uses_osf_gbe_marker_safely() {
        let dir = make_temp_dir("legacy_backup");
        let bak_dir = dir.join(BACKUP_DIR_NAME);
        fs::create_dir_all(&bak_dir).unwrap();
        let dll = dir.join("steam_api64.dll");
        fs::write(bak_dir.join("steam_api64.dll"), b"ORIG_VALVE").unwrap();
        fs::write(dir.join(CONFIG_FILE_NAME), "[OpenSpaceFix]\nMode=auto\n").unwrap();

        // Case 1: live DLL contains OSF/GBE marker -> healthy Patched, restored on unpatch.
        fs::write(&dll, b"MZ...openspacefix.ini...steam_settings...").unwrap();
        assert_eq!(inspect_patch_health(&dir).state, PatchState::Patched);
        let out_restore = remove_patch_smart(&dir).unwrap();
        assert_eq!(out_restore.restored_files, vec![dll.clone()]);
        assert_eq!(fs::read(&dll).unwrap(), b"ORIG_VALVE");

        // Case 2: recreate legacy backup with an updated Valve DLL (no marker) -> PartialOrBroken, preserved.
        fs::create_dir_all(&bak_dir).unwrap();
        fs::write(bak_dir.join("steam_api64.dll"), b"ORIG_VALVE_V1").unwrap();
        fs::write(dir.join(CONFIG_FILE_NAME), "[OpenSpaceFix]\nMode=auto\n").unwrap();
        fs::write(&dll, b"NEW_OFFICIAL_VALVE_V2").unwrap();
        assert_eq!(
            inspect_patch_health(&dir).state,
            PatchState::PartialOrBroken
        );
        let out_keep = remove_patch_smart(&dir).unwrap();
        assert!(out_keep.restored_files.is_empty());
        assert_eq!(
            out_keep.skipped_restores[0].reason,
            SkippedRestoreReason::ReplacedByNewerBinary
        );
        assert_eq!(fs::read(&dll).unwrap(), b"NEW_OFFICIAL_VALVE_V2");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn orphaned_config_and_missing_backup_with_live_wrapper_are_handled_safely() {
        let dir = make_temp_dir("orphaned_cfg");
        let dll = dir.join("steam_api64.dll");
        fs::write(&dll, b"VANILLA_STEAM").unwrap();
        fs::write(dir.join(CONFIG_FILE_NAME), "[OpenSpaceFix]\nMode=auto\n").unwrap();

        // Vanilla DLL + orphaned openspacefix.ini -> cleanable without touching DLL.
        let h1 = inspect_patch_health(&dir);
        assert_eq!(h1.state, PatchState::PartialOrBroken);
        assert!(h1.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::OrphanedConfigWithoutBackup {
                live_wrapper_detected: false,
                ..
            }
        )));
        let out1 = remove_patch_smart(&dir).unwrap();
        assert!(out1.cleaned_orphaned_only);
        assert!(out1.live_wrapper_without_backup.is_empty());
        assert_eq!(fs::read(&dll).unwrap(), b"VANILLA_STEAM");
        assert!(!dir.join(CONFIG_FILE_NAME).exists());

        // Live GBE wrapper + missing .osf_backup -> apply_patch refuses, remove_patch_smart warns.
        fs::write(&dll, b"MZ...openspacefix.ini...").unwrap();
        fs::write(dir.join(CONFIG_FILE_NAME), "[OpenSpaceFix]\nMode=auto\n").unwrap();
        let h2 = inspect_patch_health(&dir);
        assert_eq!(h2.state, PatchState::PartialOrBroken);
        assert!(h2.issues.iter().any(|i| matches!(
            i,
            PatchIssueKind::OrphanedConfigWithoutBackup {
                live_wrapper_detected: true,
                ..
            }
        )));
        assert!(matches!(
            apply_patch(&dir, None, &OsfConfig::default()),
            Err(PatchError::WrapperAlreadyInstalledWithoutBackup(..))
        ));
        let out2 = remove_patch_smart(&dir).unwrap();
        assert!(out2.cleaned_orphaned_only);
        assert_eq!(out2.live_wrapper_without_backup, vec![dll.clone()]);
        assert_eq!(fs::read(&dll).unwrap(), b"MZ...openspacefix.ini...");
        assert!(!dir.join(CONFIG_FILE_NAME).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handler_only_patch_reports_patched_and_game_shipped_steam_appid_is_preserved() {
        // 1. Handler-only patch (no DLL backups, no patch manifest) stays healthy Patched.
        let root = make_temp_dir("handler_health");
        let game_dir = root.join("NoApiGame");
        let handlers_dir = root.join("handlers");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(handlers_dir.join("files")).unwrap();
        fs::write(handlers_dir.join("files/mod.dll"), b"MOD").unwrap();
        let hp = handlers_dir.join("custom_NoApiGame.json");
        fs::write(
            &hp,
            r#"{ "schema_version": 1, "name": "H", "copy_files": [{ "source": "files/mod.dll", "dest": "mod.dll" }] }"#,
        )
        .unwrap();
        let loaded = crate::handler::load_handler(&hp).unwrap();
        let plan = crate::handler::preview_handler_plan(&loaded, &game_dir).unwrap();
        apply_handler_only_patch(
            &game_dir,
            &OsfConfig::default(),
            &loaded,
            &crate::handler::HandlerTemplateVars::default(),
            &plan,
        )
        .unwrap();
        assert_eq!(inspect_patch_health(&game_dir).state, PatchState::Patched);
        let _ = fs::remove_dir_all(&root);

        // 2. Game-shipped steam_appid.txt is NOT deleted on unpatch when OSF did not create it.
        let appid_dir = make_temp_dir("preserve_appid");
        fs::write(appid_dir.join("steam_api64.dll"), b"ORIG").unwrap();
        let appid_file = appid_dir.join(STEAM_APPID_FILE);
        fs::write(&appid_file, b"413150\n").unwrap();
        let wrap = appid_dir.join("wrap.dll");
        fs::write(&wrap, b"WRAP").unwrap();

        let mut cfg = OsfConfig::default();
        cfg.mode = NetworkingMode::Lan;
        apply_patch(&appid_dir, Some(&wrap), &cfg).unwrap();
        remove_patch_smart(&appid_dir).unwrap();
        assert!(appid_file.is_file());
        assert_eq!(fs::read(&appid_file).unwrap(), b"413150\n");

        let _ = fs::remove_dir_all(&appid_dir);
    }
}
