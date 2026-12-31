use crate::patcher::{find_steam_api_libraries, inspect_patch_health_with_libs, PatchState};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstalledSteamGame {
    pub appid: u32,
    pub name: String,
    pub install_dir: PathBuf,
    pub has_steam_api: bool,
    pub is_patched: bool,
    #[serde(default)]
    pub patch_state: PatchState,
}

/// Returns candidate default Steam installation / library root directories on this OS.
pub fn default_steam_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    #[cfg(target_os = "windows")]
    {
        for p in [
            r"C:\Program Files (x86)\Steam",
            r"C:\Program Files\Steam",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                roots.push(pb);
            }
        }
        for letter in b'C'..=b'Z' {
            let candidate = PathBuf::from(format!("{}:\\SteamLibrary", letter as char));
            if candidate.is_dir() {
                roots.push(candidate);
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            for rel in [
                ".local/share/Steam",
                ".steam/steam",
                ".var/app/com.valvesoftware.Steam/.local/share/Steam",
                "Library/Application Support/Steam",
            ] {
                let pb = home.join(rel);
                if pb.is_dir() {
                    roots.push(pb);
                }
            }
        }
    }
    roots
}

/// Parses `"path" "..."` entries from Steam's `libraryfolders.vdf`.
pub fn parse_library_folders_vdf(vdf_text: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in vdf_text.lines() {
        if let Some((key, val)) = parse_vdf_kv(line) {
            if key.eq_ignore_ascii_case("path") && !val.is_empty() {
                paths.push(PathBuf::from(val.replace("\\\\", "\\")));
            }
        }
    }
    paths
}

/// Extracts `(appid, name, installdir)` from a Steam `appmanifest_<id>.acf` file.
pub fn parse_app_manifest_acf(acf_text: &str) -> Option<(u32, String, String)> {
    let mut appid: Option<u32> = None;
    let mut name: Option<String> = None;
    let mut installdir: Option<String> = None;

    for line in acf_text.lines() {
        if let Some((key, val)) = parse_vdf_kv(line) {
            if key.eq_ignore_ascii_case("appid") {
                appid = val.parse::<u32>().ok();
            } else if key.eq_ignore_ascii_case("name") {
                let cleaned: String = val.chars().filter(|c| !c.is_control()).collect();
                let trimmed = cleaned.trim().to_string();
                name = if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed)
                };
            } else if key.eq_ignore_ascii_case("installdir") {
                installdir = Some(val);
            }
        }
    }

    match (appid, name, installdir) {
        (Some(id), Some(n), Some(dir)) if id > 0 && !dir.is_empty() => Some((id, n, dir)),
        _ => None,
    }
}

fn parse_vdf_kv(line: &str) -> Option<(String, String)> {
    let mut tokens = Vec::with_capacity(2);
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut val = String::new();
            while let Some(inner) = chars.next() {
                if inner == '\\' {
                    if let Some(esc) = chars.next() {
                        val.push('\\');
                        val.push(esc);
                    }
                } else if inner == '"' {
                    break;
                } else {
                    val.push(inner);
                }
            }
            tokens.push(val);
            if tokens.len() == 2 {
                return Some((tokens.remove(0), tokens.remove(0)));
            }
        }
    }
    None
}

/// Scans a single Steam library root (containing `steamapps/`) for installed games.
fn is_safe_steam_installdir(installdir: &str) -> bool {
    let trimmed = installdir.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let path = Path::new(trimmed);
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(_) => has_normal = true,
            _ => return false,
        }
    }
    has_normal && !trimmed.contains(':')
}

fn resolve_safe_steam_game_dir(common_dir: &Path, installdir: &str) -> Option<PathBuf> {
    if !is_safe_steam_installdir(installdir) {
        return None;
    }
    let candidate = common_dir.join(installdir);
    if !candidate.is_dir() {
        return None;
    }
    if common_dir.is_dir() {
        let canon_common = fs::canonicalize(common_dir).ok()?;
        let canon_game = fs::canonicalize(&candidate).ok()?;
        if !canon_game.starts_with(&canon_common) || canon_game == canon_common {
            return None;
        }
    }
    Some(candidate)
}

pub fn scan_steam_library_root(library_root: &Path) -> Vec<InstalledSteamGame> {
    let steamapps = library_root.join("steamapps");
    if !steamapps.is_dir() {
        return Vec::new();
    }

    let Ok(entries) = fs::read_dir(&steamapps) else {
        return Vec::new();
    };

    let mut games = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !fname.starts_with("appmanifest_") || !fname.ends_with(".acf") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Some((appid, name, installdir)) = parse_app_manifest_acf(&raw) else {
            continue;
        };
        let Some(game_dir) = resolve_safe_steam_game_dir(&steamapps.join("common"), &installdir) else {
            continue;
        };
        let steam_libs = find_steam_api_libraries(&game_dir);
        let has_steam_api = !steam_libs.is_empty();
        let patch_state = inspect_patch_health_with_libs(&game_dir, &steam_libs).state;
        let is_patched = patch_state == PatchState::Patched;
        games.push(InstalledSteamGame {
            appid,
            name,
            install_dir: game_dir,
            has_steam_api,
            is_patched,
            patch_state,
        });
    }
    games
}

/// Discovers installed Steam games across default Steam paths, `libraryfolders.vdf`, and `extra_roots`.
pub fn discover_installed_steam_games(extra_roots: &[PathBuf]) -> Vec<InstalledSteamGame> {
    let mut all_roots: BTreeSet<PathBuf> = BTreeSet::new();
    let mut seeds = default_steam_roots();
    seeds.extend(extra_roots.iter().cloned());

    for seed in seeds {
        all_roots.insert(seed.clone());
        let vdf_path = seed.join("steamapps").join("libraryfolders.vdf");
        if let Ok(vdf) = fs::read_to_string(&vdf_path) {
            for lib in parse_library_folders_vdf(&vdf) {
                all_roots.insert(lib);
            }
        }
    }

    let mut seen_appids = HashSet::new();
    let mut games = Vec::new();
    for root in all_roots {
        for game in scan_steam_library_root(&root) {
            if seen_appids.insert(game.appid) {
                games.push(game);
            }
        }
    }

    games.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    games
}

pub fn find_steam_cloud_save_dirs_in(roots: &[PathBuf], appid: u32) -> Vec<PathBuf> {
    if appid == 0 {
        return Vec::new();
    }
    let appid_str = appid.to_string();
    let mut found = Vec::new();
    for root in roots {
        let userdata = root.join("userdata");
        let Ok(users) = fs::read_dir(&userdata) else {
            continue;
        };
        for user_entry in users.flatten() {
            let user_dir = user_entry.path();
            if !user_dir.is_dir() {
                continue;
            }
            let remote = user_dir.join(&appid_str).join("remote");
            if remote.is_dir() {
                if let Ok(mut rd) = fs::read_dir(&remote) {
                    if rd.next().is_some() {
                        found.push(remote);
                    }
                }
            }
        }
    }
    found
}

pub fn find_steam_cloud_save_dirs(appid: u32) -> Vec<PathBuf> {
    find_steam_cloud_save_dirs_in(&default_steam_roots(), appid)
}

pub fn gse_saves_remote_dir(appid: u32) -> Result<PathBuf, String> {
    if appid == 0 {
        return Err("INVALID APPID 0".to_string());
    }
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "APPDATA not set".to_string())?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".local").join("share"))
        .ok_or_else(|| "HOME not set".to_string())?;
    Ok(base
        .join("GSE Saves")
        .join(appid.to_string())
        .join("remote"))
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize, String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let mut count = 0;
    let entries = fs::read_dir(src).map_err(|e| e.to_string())?;
    for entry in entries {
        let entry = entry.map_err(|e| e.to_string())?;
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if ft.is_dir() {
            count += copy_dir_recursive(&path, &target)?;
        } else if ft.is_file() {
            fs::copy(&path, &target).map_err(|e| e.to_string())?;
            count += 1;
        }
    }
    Ok(count)
}

pub fn import_steam_cloud_save_from(src: &Path, appid: u32) -> Result<(usize, PathBuf), String> {
    let dst = gse_saves_remote_dir(appid)?;
    let count = copy_dir_recursive(src, &dst)?;
    Ok((count, dst))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SteamAppMultiplayerInfo {
    pub is_singleplayer_only: bool,
    pub has_multiplayer: bool,
    pub categories: Vec<String>,
}

/// Parses Steam Store `appdetails?appids=<id>&filters=categories` JSON to determine if a title
/// is single-player only or supports multiplayer/co-op.
pub fn parse_steam_store_categories_json(
    appid: u32,
    raw_json: &str,
) -> Option<SteamAppMultiplayerInfo> {
    let root: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    let app_obj = root.get(&appid.to_string())?;
    if app_obj.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let cats = app_obj
        .get("data")?
        .get("categories")?
        .as_array()?;

    const MP_IDS: &[u64] = &[1, 9, 27, 36, 38, 47, 48, 49];
    let mut has_sp = false;
    let mut has_mp = false;
    let mut categories = Vec::new();

    for c in cats {
        if let Some(id) = c.get("id").and_then(|v| v.as_u64()) {
            if id == 2 {
                has_sp = true;
            }
            if MP_IDS.contains(&id) {
                has_mp = true;
            }
        }
        if let Some(desc) = c.get("description").and_then(|v| v.as_str()) {
            categories.push(desc.to_string());
        }
    }

    if categories.is_empty() && !has_sp && !has_mp {
        return None;
    }

    Some(SteamAppMultiplayerInfo {
        is_singleplayer_only: has_sp && !has_mp,
        has_multiplayer: has_mp,
        categories,
    })
}

/// Queries the public Steam Store API (no key required) for `appid` multiplayer/singleplayer categories.
pub fn fetch_steam_multiplayer_info(appid: u32) -> Option<SteamAppMultiplayerInfo> {
    const MAX_STEAM_STORE_BYTES: usize = 1024 * 1024;
    if appid == 0 {
        return None;
    }
    let url = format!(
        "https://store.steampowered.com/api/appdetails?appids={appid}&filters=categories"
    );
    let mut cmd = crate::self_updater::new_curl_command().ok()?;
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--max-time",
        "4",
        "--max-filesize",
        "1048576",
        &url,
    ]);
    let out = cmd.output().ok()?;
    if !out.status.success() || out.stdout.len() > MAX_STEAM_STORE_BYTES {
        return None;
    }
    let body = String::from_utf8(out.stdout).ok()?;
    parse_steam_store_categories_json(appid, &body)
}

pub fn import_steam_cloud_save(appid: u32) -> Result<(usize, PathBuf), String> {
    let dirs = find_steam_cloud_save_dirs(appid);
    let src = dirs
        .into_iter()
        .next()
        .ok_or_else(|| format!("NO STEAM CLOUD SAVE FOUND FOR APPID {appid}"))?;
    import_steam_cloud_save_from(&src, appid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_libraryfolders_vdf_paths() {
        let vdf = r#"
"libraryfolders"
{
    "0"
    {
        "path"        "C:\\Program Files (x86)\\Steam"
    }
    "1"
    {
        "path"        "G:\\SteamLibrary"
    }
}
"#;
        let parsed = parse_library_folders_vdf(vdf);
        assert_eq!(
            parsed,
            vec![
                PathBuf::from(r"C:\Program Files (x86)\Steam"),
                PathBuf::from(r"G:\SteamLibrary"),
            ]
        );
    }

    #[test]
    fn parses_appmanifest_acf_fields() {
        let acf = r#"
"AppState"
{
    "appid"     "3892270"
    "name"      "Gamble With Your Friends"
    "installdir" "Gamble With Your Friends"
}
"#;
        let parsed = parse_app_manifest_acf(acf).unwrap();
        assert_eq!(
            parsed,
            (
                3892270,
                "Gamble With Your Friends".to_string(),
                "Gamble With Your Friends".to_string()
            )
        );
    }

    #[test]
    fn scans_temp_steam_library_and_detects_steam_api() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let lib_root = std::env::temp_dir().join(format!("osf_steamlib_{nanos}"));
        let steamapps = lib_root.join("steamapps");
        let game_dir = steamapps.join("common").join("TestCoop");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"DUMMY").unwrap();
        fs::write(
            steamapps.join("appmanifest_1966720.acf"),
            "\"AppState\"\n{\n\"appid\" \"1966720\"\n\"name\" \"Lethal Company\"\n\"installdir\" \"TestCoop\"\n}\n",
        )
        .unwrap();

        let games = scan_steam_library_root(&lib_root);
        assert_eq!(games.len(), 1);
        assert_eq!(games[0].appid, 1966720);
        assert_eq!(games[0].name, "Lethal Company");
        assert!(games[0].has_steam_api);
        assert!(!games[0].is_patched);

        let _ = fs::remove_dir_all(&lib_root);
    }

    #[test]
    fn finds_and_copies_steam_cloud_saves() {
        let root = std::env::temp_dir().join(format!(
            "osf_cloud_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let remote = root.join("userdata").join("12345").join("1966720").join("remote");
        let sub = remote.join("slot1");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("save.dat"), b"SAVE_DATA").unwrap();

        let found = find_steam_cloud_save_dirs_in(&[root.clone()], 1966720);
        assert_eq!(found, vec![remote.clone()]);
        assert!(find_steam_cloud_save_dirs_in(&[root.clone()], 0).is_empty());

        let dst = root.join("gse_out").join("1966720").join("remote");
        let copied = copy_dir_recursive(&found[0], &dst).unwrap();
        assert_eq!(copied, 1);
        assert_eq!(fs::read(dst.join("slot1").join("save.dat")).unwrap(), b"SAVE_DATA");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_steam_store_singleplayer_and_coop_categories() {
        let solo_json = r#"{
            "413150": {
                "success": true,
                "data": {
                    "categories": [
                        {"id": 2, "description": "Single-player"},
                        {"id": 22, "description": "Steam Achievements"}
                    ]
                }
            }
        }"#;
        let solo = parse_steam_store_categories_json(413150, solo_json).unwrap();
        assert!(solo.is_singleplayer_only);
        assert!(!solo.has_multiplayer);

        let coop_json = r#"{
            "1966720": {
                "success": true,
                "data": {
                    "categories": [
                        {"id": 2, "description": "Single-player"},
                        {"id": 1, "description": "Multi-player"},
                        {"id": 38, "description": "Online Co-op"}
                    ]
                }
            }
        }"#;
        let coop = parse_steam_store_categories_json(1966720, coop_json).unwrap();
        assert!(!coop.is_singleplayer_only);
        assert!(coop.has_multiplayer);
    }

    #[test]
    fn steam_installdir_rejects_traversal_and_absolute_paths() {
        let root = std::env::temp_dir().join(format!(
            "osf_steam_dir_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let common = root.join("steamapps").join("common");
        let outside = root.join("outside");
        let valid_game = common.join("ValidGame");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&valid_game).unwrap();

        for bad in ["../outside", "../../outside", r"C:\Windows", "/etc", "a\0b", "", "."] {
            assert!(!is_safe_steam_installdir(bad), "expected reject for {bad:?}");
            assert!(resolve_safe_steam_game_dir(&common, bad).is_none());
        }
        assert!(resolve_safe_steam_game_dir(&common, "ValidGame").is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_app_manifest_acf_strips_control_chars_from_name() {
        let acf = "\"AppState\"\n{\n\"appid\" \"480\"\n\"name\" \"Game\x1b[31m\x07Evil\"\n\"installdir\" \"Spacewar\"\n}\n";
        let (_appid, name, _dir) = parse_app_manifest_acf(acf).expect("acf parses");
        assert!(
            !name.chars().any(|c| c.is_control()),
            "control chars must be stripped from ACF name, got: {name:?}"
        );
    }
}
