use crate::config::OsfConfig;
use crate::patcher::{
    detect_launch_exe, find_eos_sdk_libraries, find_steam_api_libraries,
    inspect_patch_health_with_libs, is_ignored_exe_name, is_skippable_asset_dir,
    resolve_config_paths, PatchState, STEAM_API_FILENAMES,
};
use crate::steam_library::{
    discover_installed_steam_games, scan_steam_library_root, InstalledSteamGame,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GameSource {
    Steam,
    Epic,
    Heroic,
    Legendary,
    Custom,
}

impl GameSource {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Steam => "STEAM",
            Self::Epic => "EPIC",
            Self::Heroic => "HEROIC",
            Self::Legendary => "LEGENDARY",
            Self::Custom => "CUSTOM",
        }
    }

    pub fn short_tag(&self) -> &'static str {
        match self {
            Self::Steam => "STM",
            Self::Epic => "EPC",
            Self::Heroic => "HRC",
            Self::Legendary => "LGD",
            Self::Custom => "DIR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredGame {
    pub source: GameSource,
    pub appid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub name: String,
    pub install_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_exe: Option<PathBuf>,
    pub has_steam_api: bool,
    pub has_eos_sdk: bool,
    pub is_patched: bool,
    #[serde(default)]
    pub patch_state: PatchState,
}

impl DiscoveredGame {
    pub fn has_patch_issue(&self) -> bool {
        self.patch_state == PatchState::PartialOrBroken
    }

    pub fn has_osf_artifacts(&self) -> bool {
        self.is_patched
            || matches!(
                self.patch_state,
                PatchState::Patched | PatchState::PartialOrBroken
            )
    }
}

impl From<InstalledSteamGame> for DiscoveredGame {
    fn from(g: InstalledSteamGame) -> Self {
        let has_eos_sdk = !find_eos_sdk_libraries(&g.install_dir).is_empty();
        let patch_state = if g.patch_state != PatchState::Vanilla {
            g.patch_state
        } else if g.is_patched {
            PatchState::Patched
        } else {
            PatchState::Vanilla
        };
        Self {
            source: GameSource::Steam,
            appid: g.appid,
            external_id: None,
            name: g.name,
            install_dir: g.install_dir,
            launch_exe: None,
            has_steam_api: g.has_steam_api,
            has_eos_sdk,
            is_patched: patch_state == PatchState::Patched,
            patch_state,
        }
    }
}

#[derive(Debug, Clone)]
pub struct LibraryDiscoveryOptions {
    pub extra_steam_roots: Vec<PathBuf>,
    pub extra_epic_manifest_dirs: Vec<PathBuf>,
    pub extra_legendary_files: Vec<PathBuf>,
    pub custom_roots: Vec<PathBuf>,
    pub include_steam: bool,
    pub include_epic: bool,
    pub include_heroic: bool,
    pub include_legendary: bool,
    pub include_custom: bool,
}

impl Default for LibraryDiscoveryOptions {
    fn default() -> Self {
        Self {
            extra_steam_roots: Vec::new(),
            extra_epic_manifest_dirs: Vec::new(),
            extra_legendary_files: Vec::new(),
            custom_roots: Vec::new(),
            include_steam: true,
            include_epic: true,
            include_heroic: true,
            include_legendary: true,
            include_custom: true,
        }
    }
}

/// Safely resolves a relative file path inside `base_dir`, rejecting absolute paths,
/// drive letters/colons, NUL bytes, parent traversal (`..`), and symlinks escaping `base_dir`.
fn resolve_safe_relative_file(base_dir: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains(':') {
        return None;
    }
    let normalized = trimmed.replace('\\', "/");
    let rel_path = Path::new(&normalized);
    let mut has_normal = false;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            _ => return None,
        }
    }
    if !has_normal {
        return None;
    }

    let candidate = base_dir.join(rel_path);
    if !candidate.is_file() {
        return None;
    }
    let canon_base = fs::canonicalize(base_dir).ok()?;
    let canon_cand = fs::canonicalize(&candidate).ok()?;
    if !canon_cand.starts_with(&canon_base) || canon_cand == canon_base {
        return None;
    }
    Some(candidate)
}

fn dir_basename(dir: &Path, fallback: &str) -> String {
    dir.file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(fallback)
        .to_string()
}

fn non_empty_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn sanitize_manifest_title(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut last_space = false;
    for c in raw.chars() {
        if matches!(c, '\r' | '\n' | '\t') {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else if !c.is_control() {
            out.push(c);
            last_space = c.is_whitespace();
        }
    }
    let trimmed = out.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Detects a local Steam AppID from `steam_appid.txt` (game root or next to `steam_api*`)
/// or from an existing `openspacefix.ini` (`RealAppID`). Returns `0` if none found.
fn detect_local_steam_appid_with_libs(game_dir: &Path, steam_libs: &[PathBuf]) -> u32 {
    let mut appid_candidates = Vec::with_capacity(steam_libs.len() + 1);
    appid_candidates.push(game_dir.join("steam_appid.txt"));
    for lib in steam_libs {
        if let Some(parent) = lib.parent() {
            let p = parent.join("steam_appid.txt");
            if !appid_candidates.contains(&p) {
                appid_candidates.push(p);
            }
        }
    }
    for path in appid_candidates {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(id) = raw.trim().parse::<u32>() {
                if id > 0 {
                    return id;
                }
            }
        }
    }
    for cfg_path in resolve_config_paths(game_dir) {
        if cfg_path.is_file() {
            if let Ok(cfg) = OsfConfig::from_file(&cfg_path) {
                if cfg.real_app_id > 0 {
                    return cfg.real_app_id;
                }
            }
        }
    }
    0
}

/// Returns default Epic Games Store `*.item` manifest directories on this OS.
pub fn default_epic_manifest_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let mut dirs = Vec::new();
        let base = std::env::var_os("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let manifests = base
            .join("Epic")
            .join("EpicGamesLauncher")
            .join("Data")
            .join("Manifests");
        if manifests.is_dir() {
            dirs.push(manifests);
        } else {
            let fallback = PathBuf::from(r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests");
            if fallback.is_dir() && fallback != manifests {
                dirs.push(fallback);
            }
        }
        dirs
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Parses an Epic Games Launcher `*.item` JSON manifest into a `DiscoveredGame`.
pub fn parse_epic_item_manifest(raw_json: &str) -> Option<DiscoveredGame> {
    let root: Value = serde_json::from_str(raw_json).ok()?;
    let obj = root.as_object()?;

    if obj.get("bIsIncompleteInstall").and_then(|v| v.as_bool()) == Some(true) {
        return None;
    }
    if obj.get("bIsApplication").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }

    let app_name = non_empty_str(obj, "AppName");
    let main_game = non_empty_str(obj, "MainGameAppName");
    if let Some(main) = main_game {
        if app_name != Some(main) {
            return None;
        }
    }

    let install_loc = non_empty_str(obj, "InstallLocation")?;
    let install_dir = PathBuf::from(install_loc);
    if !install_dir.is_dir() {
        return None;
    }

    let name = non_empty_str(obj, "DisplayName")
        .and_then(sanitize_manifest_title)
        .unwrap_or_else(|| dir_basename(&install_dir, "Epic Game"));

    let external_id = app_name
        .or_else(|| non_empty_str(obj, "CatalogItemId"))
        .map(str::to_string);

    let launch_exe = non_empty_str(obj, "LaunchExecutable")
        .and_then(|rel| resolve_safe_relative_file(&install_dir, rel));

    let steam_libs = find_steam_api_libraries(&install_dir);
    let has_steam_api = !steam_libs.is_empty();
    let has_eos_sdk = !find_eos_sdk_libraries(&install_dir).is_empty();
    let patch_state = inspect_patch_health_with_libs(&install_dir, &steam_libs).state;
    let is_patched = patch_state == PatchState::Patched;
    let appid = detect_local_steam_appid_with_libs(&install_dir, &steam_libs);

    Some(DiscoveredGame {
        source: GameSource::Epic,
        appid,
        external_id,
        name,
        install_dir,
        launch_exe,
        has_steam_api,
        has_eos_sdk,
        is_patched,
        patch_state,
    })
}

/// Scans an Epic Games Store `Manifests` directory for `*.item` files.
pub fn scan_epic_manifest_dir(dir: &Path) -> Vec<DiscoveredGame> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut games = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_item = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("item"));
        if !is_item {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(game) = parse_epic_item_manifest(&raw) {
            games.push(game);
        }
    }
    games
}

/// Returns default Epic Games Launcher v2 (Rust client) `installations.jsonl` paths that exist on this OS.
pub fn default_epic_v2_installations_files() -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            candidates.push(
                local_app_data
                    .join("com.epicgames.eglv2")
                    .join("installations.jsonl"),
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(
                home.join("Library")
                    .join("Application Support")
                    .join("com.epicgames.eglv2")
                    .join("installations.jsonl"),
            );
        }
    }

    #[cfg(all(not(target_os = "windows"), not(target_os = "macos")))]
    {
        if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from) {
            candidates.push(
                xdg_data
                    .join("com.epicgames.eglv2")
                    .join("installations.jsonl"),
            );
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(
                home.join(".local")
                    .join("share")
                    .join("com.epicgames.eglv2")
                    .join("installations.jsonl"),
            );
        }
    }

    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for path in candidates {
        if path.is_file() {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                found.push(path);
            }
        }
    }
    found
}

fn load_epic_v2_catalog_titles(installations_path: &Path) -> HashMap<String, String> {
    let mut titles = HashMap::new();
    let Some(base_dir) = installations_path.parent() else {
        return titles;
    };
    let catalog_path = base_dir
        .join("cache")
        .join("prod")
        .join("catalog-cache.json");
    let Ok(raw) = fs::read_to_string(&catalog_path) else {
        return titles;
    };
    let Ok(root) = serde_json::from_str::<Value>(&raw) else {
        return titles;
    };
    let Some(items) = root.get("items").and_then(|v| v.as_object()) else {
        return titles;
    };
    for (item_id, entry) in items {
        let title = entry
            .get("item")
            .and_then(|i| i.get("title"))
            .and_then(|t| t.as_str())
            .and_then(sanitize_manifest_title);
        if let Some(title) = title {
            titles.insert(item_id.clone(), title);
        }
    }
    titles
}

/// Parses an Epic Games Launcher v2 append-only `installations.jsonl` file into `DiscoveredGame` entries.
/// Replays records in order per `installationId` so the latest state wins (e.g. `complete: false` -> `true`).
pub fn parse_epic_v2_installations_jsonl(
    raw_jsonl: &str,
    titles: &HashMap<String, String>,
) -> Vec<DiscoveredGame> {
    let mut latest: HashMap<String, serde_json::Map<String, Value>> = HashMap::new();
    for line in raw_jsonl.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(install_id) = non_empty_str(&obj, "installationId").map(str::to_string) else {
            continue;
        };
        latest.insert(install_id, obj);
    }

    let mut games = Vec::new();
    for obj in latest.into_values() {
        if !obj.get("complete").and_then(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        if non_empty_str(&obj, "parentInstallationId").is_some() {
            continue;
        }
        let Some(dir_str) = non_empty_str(&obj, "dir") else {
            continue;
        };
        let install_dir = PathBuf::from(dir_str);
        if !install_dir.is_dir() {
            continue;
        }
        let external_id = non_empty_str(&obj, "artifactId").map(str::to_string);
        let name = non_empty_str(&obj, "itemId")
            .and_then(|id| titles.get(id).cloned())
            .unwrap_or_else(|| {
                dir_basename(
                    &install_dir,
                    external_id.as_deref().unwrap_or("Epic Game"),
                )
            });
        let launch_exe = non_empty_str(&obj, "launchExecutable")
            .and_then(|rel| resolve_safe_relative_file(&install_dir, rel))
            .or_else(|| detect_eos_bootstrapper_exe(&install_dir))
            .or_else(|| detect_launch_exe(&install_dir, &name));
        let steam_libs = find_steam_api_libraries(&install_dir);
        let has_steam_api = !steam_libs.is_empty();
        let has_eos_sdk = !find_eos_sdk_libraries(&install_dir).is_empty();
        let patch_state = inspect_patch_health_with_libs(&install_dir, &steam_libs).state;
        let is_patched = patch_state == PatchState::Patched;
        let appid = detect_local_steam_appid_with_libs(&install_dir, &steam_libs);

        games.push(DiscoveredGame {
            source: GameSource::Epic,
            appid,
            external_id,
            name,
            install_dir,
            launch_exe,
            has_steam_api,
            has_eos_sdk,
            is_patched,
            patch_state,
        });
    }
    games
}

/// Scans an Epic Games Launcher v2 `installations.jsonl` file using sibling `catalog-cache.json` titles if present.
pub fn scan_epic_v2_installations_file(path: &Path) -> Vec<DiscoveredGame> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let titles = load_epic_v2_catalog_titles(path);
    parse_epic_v2_installations_jsonl(&raw, &titles)
}

fn detect_eos_bootstrapper_exe(game_dir: &Path) -> Option<PathBuf> {
    let ini_path = game_dir.join("EOSBootstrapper.ini");
    let raw = fs::read_to_string(&ini_path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("ApplicationPath") {
                return resolve_safe_relative_file(game_dir, v.trim());
            }
        }
    }
    None
}

/// Returns default Legendary and Heroic `installed.json` manifest paths that exist on this OS.
pub fn default_legendary_installed_files() -> Vec<(GameSource, PathBuf)> {
    let mut candidates: Vec<(GameSource, PathBuf)> = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
            candidates.push((
                GameSource::Legendary,
                xdg.join("legendary").join("installed.json"),
            ));
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push((
                GameSource::Legendary,
                home.join(".config").join("legendary").join("installed.json"),
            ));
            candidates.push((
                GameSource::Heroic,
                home.join(".config")
                    .join("heroic")
                    .join("legendaryConfig")
                    .join("legendary")
                    .join("installed.json"),
            ));
            candidates.push((
                GameSource::Heroic,
                home.join(".var")
                    .join("app")
                    .join("com.heroicgameslauncher.hgl")
                    .join("config")
                    .join("heroic")
                    .join("legendaryConfig")
                    .join("legendary")
                    .join("installed.json"),
            ));
            candidates.push((
                GameSource::Heroic,
                home.join("Library")
                    .join("Application Support")
                    .join("heroic")
                    .join("legendaryConfig")
                    .join("legendary")
                    .join("installed.json"),
            ));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            candidates.push((
                GameSource::Legendary,
                profile
                    .join(".config")
                    .join("legendary")
                    .join("installed.json"),
            ));
        }
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            candidates.push((
                GameSource::Heroic,
                appdata
                    .join("heroic")
                    .join("legendaryConfig")
                    .join("legendary")
                    .join("installed.json"),
            ));
        }
    }

    let mut seen = HashSet::new();
    let mut found = Vec::new();
    for (source, path) in candidates {
        if path.is_file() {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                found.push((source, path));
            }
        }
    }
    found
}

/// Parses a Heroic/Legendary `installed.json` file into `DiscoveredGame` entries.
pub fn parse_legendary_installed_json(raw_json: &str, source: GameSource) -> Vec<DiscoveredGame> {
    let Ok(root) = serde_json::from_str::<Value>(raw_json) else {
        return Vec::new();
    };
    let Some(map) = root.as_object() else {
        return Vec::new();
    };

    let mut games = Vec::new();
    for (key, val) in map {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("is_dlc").and_then(|v| v.as_bool()) == Some(true) {
            continue;
        }
        let Some(install_path_str) = non_empty_str(obj, "install_path") else {
            continue;
        };
        let install_dir = PathBuf::from(install_path_str);
        if !install_dir.is_dir() {
            continue;
        }

        let app_name = non_empty_str(obj, "app_name")
            .unwrap_or_else(|| key.trim())
            .to_string();
        let external_id = if app_name.is_empty() {
            None
        } else {
            Some(app_name)
        };

        let name = non_empty_str(obj, "title")
            .and_then(sanitize_manifest_title)
            .unwrap_or_else(|| dir_basename(&install_dir, "Epic Game"));

        let launch_exe = non_empty_str(obj, "executable")
            .and_then(|rel| resolve_safe_relative_file(&install_dir, rel));

        let steam_libs = find_steam_api_libraries(&install_dir);
        let has_steam_api = !steam_libs.is_empty();
        let has_eos_sdk = !find_eos_sdk_libraries(&install_dir).is_empty();
        let patch_state = inspect_patch_health_with_libs(&install_dir, &steam_libs).state;
        let is_patched = patch_state == PatchState::Patched;
        let appid = detect_local_steam_appid_with_libs(&install_dir, &steam_libs);

        games.push(DiscoveredGame {
            source,
            appid,
            external_id,
            name,
            install_dir,
            launch_exe,
            has_steam_api,
            has_eos_sdk,
            is_patched,
            patch_state,
        });
    }
    games
}

fn scan_legendary_installed_file(path: &Path, source: GameSource) -> Vec<DiscoveredGame> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_legendary_installed_json(&raw, source)
}

fn detect_gog_game_name(game_dir: &Path) -> Option<String> {
    let entries = fs::read_dir(game_dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let low = fname.to_ascii_lowercase();
        if !low.starts_with("goggame-") || !low.ends_with(".info") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        if let Some(name) = val
            .get("name")
            .and_then(|v| v.as_str())
            .and_then(sanitize_manifest_title)
        {
            return Some(name);
        }
    }
    None
}

fn is_skippable_custom_child(lower_name: &str) -> bool {
    lower_name.starts_with('.')
        || matches!(
            lower_name,
            "$recycle.bin"
                | "system volume information"
                | "windows"
                | "programdata"
                | "recovery"
        )
        || is_skippable_asset_dir(lower_name)
}

fn is_direct_game_executable(path: &Path, ft: &fs::FileType) -> bool {
    if !ft.is_file() {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    if is_ignored_exe_name(&stem.to_ascii_lowercase()) {
        return false;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    if ext.as_deref() == Some("exe") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let is_lib = matches!(ext.as_deref(), Some("so" | "dll" | "dylib" | "a"));
        if !is_lib
            && fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o111 != 0)
                .unwrap_or(false)
        {
            return true;
        }
    }
    false
}

/// Checks whether `dir` itself directly contains game markers (rather than acting as a
/// parent folder holding multiple separate game subdirectories).
fn has_direct_game_markers(dir: &Path) -> bool {
    if dir.join(".osf_backup").is_dir()
        || dir.join("openspacefix.ini").is_file()
        || dir.join("steam_appid.txt").is_file()
        || dir.join("steam_settings").is_dir()
        || dir.join("Engine").join("Binaries").is_dir()
    {
        return true;
    }

    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let low = fname.to_ascii_lowercase();
        if ft.is_dir() {
            if low == ".egstore" || low.ends_with("_data") {
                return true;
            }
        } else if ft.is_file() {
            if STEAM_API_FILENAMES.iter().any(|f| f.eq_ignore_ascii_case(fname)) {
                return true;
            }
            if (low.starts_with("eossdk-") || low.starts_with("libeossdk-"))
                && (low.ends_with(".dll") || low.ends_with(".so"))
            {
                return true;
            }
            if low.starts_with("goggame-") && low.ends_with(".info") {
                return true;
            }
            if is_direct_game_executable(&path, &ft) {
                return true;
            }
        }
    }
    false
}

fn has_known_game_marker(dir: &Path) -> bool {
    if has_direct_game_markers(dir) || dir.join("Engine").join("Binaries").is_dir() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let sub = entry.path();
        if sub.join("Engine").join("Binaries").is_dir() {
            return true;
        }
    }
    false
}

fn inspect_custom_game_dir(dir: &Path) -> Option<DiscoveredGame> {
    if !dir.is_dir() {
        return None;
    }
    let steam_libs = find_steam_api_libraries(dir);
    let has_steam_api = !steam_libs.is_empty();
    let has_eos_sdk = !find_eos_sdk_libraries(dir).is_empty();
    let patch_state = inspect_patch_health_with_libs(dir, &steam_libs).state;
    let is_patched = patch_state == PatchState::Patched;
    let has_artifacts = matches!(patch_state, PatchState::Patched | PatchState::PartialOrBroken);

    let is_egstore = dir.join(".egstore").is_dir();
    let name = detect_gog_game_name(dir).unwrap_or_else(|| dir_basename(dir, "Custom Game"));
    let launch_exe = detect_eos_bootstrapper_exe(dir).or_else(|| detect_launch_exe(dir, &name));

    if !is_egstore
        && !has_steam_api
        && !has_eos_sdk
        && !has_artifacts
        && !has_known_game_marker(dir)
        && launch_exe.is_none()
    {
        return None;
    }

    let appid = detect_local_steam_appid_with_libs(dir, &steam_libs);
    Some(DiscoveredGame {
        source: if is_egstore {
            GameSource::Epic
        } else {
            GameSource::Custom
        },
        appid,
        external_id: None,
        name,
        install_dir: dir.to_path_buf(),
        launch_exe,
        has_steam_api,
        has_eos_sdk,
        is_patched,
        patch_state,
    })
}

/// Scans a user-added root directory heuristically for standalone/custom games.
///
/// - If `root` contains `steamapps/`, delegates to Steam library scanning.
/// - If `root` itself directly contains game markers, returns it as a single game.
/// - Otherwise, inspects immediate subdirectories for game markers / executables.
pub fn scan_custom_library_root(root: &Path) -> Vec<DiscoveredGame> {
    if !root.is_dir() {
        return Vec::new();
    }
    if root.join("steamapps").is_dir() {
        return scan_steam_library_root(root)
            .into_iter()
            .map(DiscoveredGame::from)
            .collect();
    }
    if has_direct_game_markers(root) {
        return inspect_custom_game_dir(root).into_iter().collect();
    }

    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut games = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_skippable_custom_child(&fname.to_ascii_lowercase()) {
            continue;
        }
        if let Some(game) = inspect_custom_game_dir(&path) {
            games.push(game);
        }
    }
    games
}

fn push_unique_game(
    out: &mut Vec<DiscoveredGame>,
    seen_dirs: &mut HashSet<PathBuf>,
    game: DiscoveredGame,
) {
    let key = fs::canonicalize(&game.install_dir).unwrap_or_else(|_| game.install_dir.clone());
    if seen_dirs.insert(key) {
        out.push(game);
    }
}

/// Discovers installed games across Steam, Epic Games Store, Heroic, Legendary, and custom roots.
///
/// Priority order for deduplicating identical install directories:
/// `Steam` > `Epic` > `Heroic` > `Legendary` > `Custom`.
pub fn discover_all_games(opts: &LibraryDiscoveryOptions) -> Vec<DiscoveredGame> {
    let mut seen_dirs = HashSet::new();
    let mut games = Vec::new();

    if opts.include_steam {
        for g in discover_installed_steam_games(&opts.extra_steam_roots) {
            push_unique_game(&mut games, &mut seen_dirs, DiscoveredGame::from(g));
        }
    }

    if opts.include_epic {
        let mut dirs = default_epic_manifest_dirs();
        dirs.extend(opts.extra_epic_manifest_dirs.iter().cloned());
        for dir in dirs {
            for g in scan_epic_manifest_dir(&dir) {
                push_unique_game(&mut games, &mut seen_dirs, g);
            }
        }
        for path in default_epic_v2_installations_files() {
            for g in scan_epic_v2_installations_file(&path) {
                push_unique_game(&mut games, &mut seen_dirs, g);
            }
        }
    }

    if opts.include_heroic || opts.include_legendary {
        let defaults = default_legendary_installed_files();
        for (source, path) in defaults {
            if (source == GameSource::Heroic && !opts.include_heroic)
                || (source == GameSource::Legendary && !opts.include_legendary)
            {
                continue;
            }
            for g in scan_legendary_installed_file(&path, source) {
                push_unique_game(&mut games, &mut seen_dirs, g);
            }
        }
        if opts.include_legendary {
            for path in &opts.extra_legendary_files {
                for g in scan_legendary_installed_file(path, GameSource::Legendary) {
                    push_unique_game(&mut games, &mut seen_dirs, g);
                }
            }
        }
    }

    if opts.include_custom {
        for root in &opts.custom_roots {
            for g in scan_custom_library_root(root) {
                push_unique_game(&mut games, &mut seen_dirs, g);
            }
        }
    }

    games.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.source.cmp(&b.source))
            .then_with(|| a.install_dir.cmp(&b.install_dir))
    });
    games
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
        let dir = std::env::temp_dir().join(format!(
            "osf_gamelib_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_epic_item_manifest_and_filters_dlc_and_incomplete() {
        let root = make_temp_dir("epic");
        let game_dir = root.join("CoolEpicGame");
        let bin_dir = game_dir.join("Binaries").join("Win64");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("CoolGame.exe"), b"MZ").unwrap();
        fs::write(bin_dir.join("EOSSDK-Win64-Shipping.dll"), b"EOS").unwrap();

        let install_str = game_dir.to_string_lossy().replace('\\', "\\\\");

        let valid_json = format!(
            r#"{{
                "AppName": "CoolEpicApp",
                "CatalogItemId": "cat123",
                "DisplayName": "Cool Epic Game",
                "InstallLocation": "{install_str}",
                "LaunchExecutable": "Binaries/Win64/CoolGame.exe",
                "bIsApplication": true,
                "bIsIncompleteInstall": false
            }}"#
        );
        let parsed = parse_epic_item_manifest(&valid_json).expect("valid epic manifest");
        assert_eq!(parsed.source, GameSource::Epic);
        assert_eq!(parsed.name, "Cool Epic Game");
        assert_eq!(parsed.external_id.as_deref(), Some("CoolEpicApp"));
        assert!(parsed.has_eos_sdk);
        assert!(!parsed.has_steam_api);
        assert_eq!(
            parsed.launch_exe.as_deref(),
            Some(game_dir.join("Binaries/Win64/CoolGame.exe").as_path())
        );

        let dlc_json = format!(
            r#"{{
                "AppName": "CoolEpicDLC",
                "MainGameAppName": "CoolEpicApp",
                "DisplayName": "Cool DLC",
                "InstallLocation": "{install_str}",
                "bIsApplication": true,
                "bIsIncompleteInstall": false
            }}"#
        );
        assert!(parse_epic_item_manifest(&dlc_json).is_none());

        let incomplete_json = format!(
            r#"{{
                "AppName": "CoolEpicApp",
                "DisplayName": "Cool Epic Game",
                "InstallLocation": "{install_str}",
                "bIsIncompleteInstall": true
            }}"#
        );
        assert!(parse_epic_item_manifest(&incomplete_json).is_none());

        let traversal_json = format!(
            r#"{{
                "AppName": "CoolEpicApp",
                "DisplayName": "Cool Epic Game",
                "InstallLocation": "{install_str}",
                "LaunchExecutable": "../../Windows/System32/cmd.exe",
                "bIsApplication": true
            }}"#
        );
        let traversed = parse_epic_item_manifest(&traversal_json).expect("game still parsed");
        assert!(traversed.launch_exe.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_legendary_and_heroic_installed_json() {
        let root = make_temp_dir("legendary");
        let game_dir = root.join("HeroicTitle");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(game_dir.join("Game.exe"), b"MZ").unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"DLL").unwrap();
        fs::write(game_dir.join("steam_appid.txt"), b"123456\n").unwrap();

        let outside_exe = root.join("outside.exe");
        fs::write(&outside_exe, b"MZ").unwrap();

        let install_str = game_dir.to_string_lossy().replace('\\', "\\\\");
        let raw = format!(
            r#"{{
                "HeroicApp1": {{
                    "app_name": "HeroicApp1",
                    "title": "My Heroic Game",
                    "install_path": "{install_str}",
                    "executable": "Game.exe",
                    "is_dlc": false
                }},
                "HeroicDLC": {{
                    "app_name": "HeroicDLC",
                    "title": "My DLC",
                    "install_path": "{install_str}",
                    "is_dlc": true
                }},
                "TraversalApp": {{
                    "app_name": "TraversalApp",
                    "title": "Traversal Test",
                    "install_path": "{install_str}",
                    "executable": "../outside.exe",
                    "is_dlc": false
                }}
            }}"#
        );

        let games = parse_legendary_installed_json(&raw, GameSource::Heroic);
        assert_eq!(games.len(), 2);

        let main = games
            .iter()
            .find(|g| g.external_id.as_deref() == Some("HeroicApp1"))
            .unwrap();
        assert_eq!(main.source, GameSource::Heroic);
        assert_eq!(main.name, "My Heroic Game");
        assert_eq!(main.appid, 123456);
        assert!(main.has_steam_api);
        assert!(main.launch_exe.is_some());

        let trav = games
            .iter()
            .find(|g| g.external_id.as_deref() == Some("TraversalApp"))
            .unwrap();
        assert!(trav.launch_exe.is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scans_custom_single_game_and_multi_game_roots() {
        let root = make_temp_dir("custom");

        // Multi-game parent folder
        let g1 = root.join("StandaloneSteam");
        fs::create_dir_all(&g1).unwrap();
        fs::write(g1.join("steam_api64.dll"), b"DLL").unwrap();
        fs::write(g1.join("steam_appid.txt"), b"777000").unwrap();
        fs::write(g1.join("StandaloneSteam.exe"), b"MZ").unwrap();

        let g2 = root.join("gog_folder");
        fs::create_dir_all(&g2).unwrap();
        fs::write(
            g2.join("goggame-123.info"),
            r#"{"name": "Preserved Classic"}"#,
        )
        .unwrap();
        fs::write(g2.join("EOSSDK-Win64-Shipping.dll"), b"EOS").unwrap();

        // Ignored folder containing only crash handler exe
        let ignored = root.join("NotAGame");
        fs::create_dir_all(&ignored).unwrap();
        fs::write(ignored.join("UnityCrashHandler64.exe"), b"MZ").unwrap();

        // Empty folder
        let empty = root.join("EmptyDir");
        fs::create_dir_all(&empty).unwrap();

        let games = scan_custom_library_root(&root);
        assert_eq!(games.len(), 2);

        let steam_one = games.iter().find(|g| g.name == "StandaloneSteam").unwrap();
        assert_eq!(steam_one.source, GameSource::Custom);
        assert_eq!(steam_one.appid, 777000);
        assert!(steam_one.has_steam_api);
        assert!(!steam_one.has_eos_sdk);

        let gog_one = games.iter().find(|g| g.name == "Preserved Classic").unwrap();
        assert_eq!(gog_one.source, GameSource::Custom);
        assert_eq!(gog_one.appid, 0);
        assert!(!gog_one.has_steam_api);
        assert!(gog_one.has_eos_sdk);

        // Passing a single game folder directly should return that one game.
        let single = scan_custom_library_root(&g1);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].name, "StandaloneSteam");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_all_games_deduplicates_with_manifest_priority() {
        let root = make_temp_dir("dedup");
        let steamapps = root.join("steamapps");
        let game_dir = steamapps.join("common").join("OverlapGame");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"DLL").unwrap();
        fs::write(
            steamapps.join("appmanifest_420.acf"),
            "\"AppState\"\n{\n\"appid\" \"420\"\n\"name\" \"Overlap Official\"\n\"installdir\" \"OverlapGame\"\n}\n",
        )
        .unwrap();

        let epic_dir = root.join("epic_manifests");
        fs::create_dir_all(&epic_dir).unwrap();
        let install_str = game_dir.to_string_lossy().replace('\\', "\\\\");
        fs::write(
            epic_dir.join("overlap.item"),
            format!(
                r#"{{
                    "AppName": "OverlapEpic",
                    "DisplayName": "Overlap Epic Name",
                    "InstallLocation": "{install_str}",
                    "bIsApplication": true
                }}"#
            ),
        )
        .unwrap();

        let opts = LibraryDiscoveryOptions {
            extra_steam_roots: vec![root.clone()],
            extra_epic_manifest_dirs: vec![epic_dir],
            extra_legendary_files: Vec::new(),
            custom_roots: vec![game_dir.clone()],
            include_steam: true,
            include_epic: true,
            include_heroic: false,
            include_legendary: false,
            include_custom: true,
        };
        let found = discover_all_games(&opts);
        let matches: Vec<_> = found
            .iter()
            .filter(|g| g.install_dir == game_dir)
            .collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].source, GameSource::Steam);
        assert_eq!(matches[0].name, "Overlap Official");

        // When Steam is excluded, Epic wins over Custom.
        let mut opts_no_steam = opts;
        opts_no_steam.include_steam = false;
        let found2 = discover_all_games(&opts_no_steam);
        let matches2: Vec<_> = found2
            .iter()
            .filter(|g| g.install_dir == game_dir)
            .collect();
        assert_eq!(matches2.len(), 1);
        assert_eq!(matches2[0].source, GameSource::Epic);
        assert_eq!(matches2[0].name, "Overlap Epic Name");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_epic_v2_installations_jsonl_replays_updates_filters_dlcs_and_resolves_titles() {
        let root = make_temp_dir("epic_v2_jsonl");
        let game_ok = root.join("Brotato");
        let game_removed = root.join("RemovedGame");
        let game_dir_fallback = root.join("FallbackTitle");
        fs::create_dir_all(&game_ok).unwrap();
        fs::create_dir_all(&game_removed).unwrap();
        fs::create_dir_all(&game_dir_fallback).unwrap();
        fs::write(game_ok.join("Brotato.exe"), b"MZ").unwrap();
        fs::write(game_ok.join("EOSSDK-Win64-Shipping.dll"), b"EOS").unwrap();

        let jsonl = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            r#"{"version":1,"writtenAt":"2026-12-20T12:00:00Z","entries":6}"#,
            serde_json::json!({
                "installationId": "INST1",
                "complete": false,
                "dir": game_ok,
                "itemId": "item_brotato",
                "artifactId": "art_brotato",
                "launchExecutable": "Brotato.exe"
            }),
            serde_json::json!({
                "installationId": "INST1",
                "complete": true,
                "dir": game_ok,
                "itemId": "item_brotato",
                "artifactId": "art_brotato",
                "launchExecutable": "Brotato.exe"
            }),
            serde_json::json!({
                "installationId": "INST_DLC",
                "complete": true,
                "dir": game_ok,
                "itemId": "item_dlc",
                "artifactId": "art_dlc",
                "parentInstallationId": "INST1"
            }),
            serde_json::json!({
                "installationId": "INST_REM",
                "complete": true,
                "dir": game_removed,
                "itemId": "item_rem",
                "artifactId": "art_rem"
            }),
            serde_json::json!({
                "installationId": "INST_REM",
                "complete": false,
                "dir": game_removed,
                "itemId": "item_rem",
                "artifactId": "art_rem"
            }),
            serde_json::json!({
                "installationId": "INST_FB",
                "complete": true,
                "dir": game_dir_fallback,
                "itemId": "item_missing_title",
                "artifactId": "art_fb",
                "launchExecutable": "../escape.exe"
            }),
        );

        let mut titles = HashMap::new();
        titles.insert("item_brotato".to_string(), "Brotato Official".to_string());

        let games = parse_epic_v2_installations_jsonl(&jsonl, &titles);
        assert_eq!(games.len(), 2);

        let brotato = games
            .iter()
            .find(|g| g.external_id.as_deref() == Some("art_brotato"))
            .expect("brotato discovered");
        assert_eq!(brotato.source, GameSource::Epic);
        assert_eq!(brotato.name, "Brotato Official");
        assert_eq!(brotato.launch_exe, Some(game_ok.join("Brotato.exe")));
        assert!(brotato.has_eos_sdk);
        assert!(!brotato.has_steam_api);

        let fb = games
            .iter()
            .find(|g| g.external_id.as_deref() == Some("art_fb"))
            .expect("fallback discovered");
        assert_eq!(fb.name, "FallbackTitle");
        assert_eq!(fb.launch_exe, None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_root_classifies_egstore_dir_as_epic() {
        let root = make_temp_dir("egstore_custom");
        let game_dir = root.join("BreadAndFred");
        fs::create_dir_all(game_dir.join(".egstore")).unwrap();
        fs::write(game_dir.join("Bread&Fred.exe"), b"MZ").unwrap();
        fs::write(
            game_dir.join("EOSBootstrapper.ini"),
            "ApplicationPath=Bread&Fred.exe\nWorkingDirectory=\n",
        )
        .unwrap();

        let games = scan_custom_library_root(&root);
        assert_eq!(games.len(), 1);
        assert_eq!(games[0].source, GameSource::Epic);
        assert_eq!(games[0].name, "BreadAndFred");
        assert_eq!(games[0].launch_exe, Some(game_dir.join("Bread&Fred.exe")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn epic_and_legendary_manifests_strip_control_chars_from_title() {
        let root = make_temp_dir("manifest_ctrl_chars");
        let install_dir = root.join("GameDir");
        fs::create_dir_all(&install_dir).unwrap();

        let epic_json = serde_json::json!({
            "bIsIncompleteInstall": false,
            "bIsApplication": true,
            "AppName": "TestEpic",
            "DisplayName": "EpicGame\n[Networking]\nAllowOpenRoom=true",
            "InstallLocation": install_dir,
        })
        .to_string();
        let epic = parse_epic_item_manifest(&epic_json).expect("epic manifest parses");

        let leg_json = serde_json::json!({
            "TestHeroic": {
                "is_dlc": false,
                "app_name": "TestHeroic",
                "title": "HeroicGame\r\nEvil=1",
                "install_path": install_dir,
            }
        })
        .to_string();
        let leg_games = parse_legendary_installed_json(&leg_json, GameSource::Heroic);

        let _ = fs::remove_dir_all(&root);

        assert!(
            !epic.name.chars().any(|c| c.is_control()),
            "epic title must not contain control chars: {:?}",
            epic.name
        );
        assert_eq!(leg_games.len(), 1);
        assert!(
            !leg_games[0].name.chars().any(|c| c.is_control()),
            "legendary title must not contain control chars: {:?}",
            leg_games[0].name
        );
    }
}
