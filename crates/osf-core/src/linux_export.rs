//! Export patched games to Heroic Games Launcher and Lutris on Linux/Steam Deck
//! with pre-configured `WINEDLLOVERRIDES` and `openspacefix-heroic.sh`.

use crate::handler::{
    effective_wine_dll_overrides_for_game, format_winedlloverrides_env, read_active_vlan_state,
    read_applied_handler_manifest, resolve_safe_dest, write_active_vlan_state_to_path,
    ACTIVE_VLAN_STATE_FILE,
};
use crate::patcher::detect_launch_exe;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LinuxExportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, LinuxExportError>;

const HEROIC_WRAPPER_SH: &str = include_str!("../../../tools/linux/openspacefix-heroic.sh");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOutcome {
    pub launcher: &'static str,
    pub config_path: PathBuf,
    pub game_config_path: Option<PathBuf>,
    pub exe_path: PathBuf,
    pub wrapper_script_path: PathBuf,
}

fn sanitize_slug(title: &str) -> String {
    let slug: String = title
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let collapsed = slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    if collapsed.is_empty() {
        "openspacefix-game".to_string()
    } else {
        collapsed
    }
}

fn resolve_exe(game_dir: &Path, title: &str, exe_override: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = exe_override {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(LinuxExportError::Message(format!(
            "executable not found: {}",
            p.display()
        )));
    }
    if let Some(handler_exe) = read_applied_handler_manifest(game_dir)
        .and_then(|m| m.launch_exe)
        .and_then(|rel| {
            resolve_safe_dest(game_dir, &rel.to_string_lossy())
                .ok()
                .map(|(_, full)| full)
        })
        .filter(|p| p.is_file())
    {
        return Ok(handler_exe);
    }
    detect_launch_exe(game_dir, title).ok_or_else(|| {
        LinuxExportError::Message(format!(
            "could not auto-detect game executable in {}; pass --exe",
            game_dir.display()
        ))
    })
}

fn install_wrapper_script(dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let script_path = dir.join("openspacefix-heroic.sh");
    fs::write(&script_path, HEROIC_WRAPPER_SH)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms)?;
    }
    Ok(script_path)
}

fn has_heroic_install(dir: &Path) -> bool {
    dir.join("config.json").is_file()
        || dir.join("store").is_dir()
        || dir.join("sideload_apps").is_dir()
        || dir.join("GamesConfig").is_dir()
}

pub fn default_heroic_config_dir_for_home(home: &Path) -> PathBuf {
    let native = home.join(".config/heroic");
    let flatpak = home.join(".var/app/com.heroicgameslauncher.hgl/config/heroic");
    if (has_heroic_install(&flatpak) && !has_heroic_install(&native))
        || (flatpak.is_dir() && !native.is_dir())
    {
        flatpak
    } else {
        native
    }
}

pub fn default_heroic_config_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(default_heroic_config_dir_for_home(&home))
}

pub fn default_lutris_data_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    let native = home.join(".local/share/lutris");
    let flatpak = home.join(".var/app/net.lutris.Lutris/data/lutris");
    if flatpak.is_dir() && !native.is_dir() {
        Some(flatpak)
    } else {
        Some(native)
    }
}

/// Registers a patched game in Heroic's `sideload_apps/library.json` and `GamesConfig/<id>.json`.
pub fn export_to_heroic(
    game_dir: &Path,
    title: &str,
    app_id: Option<u32>,
    exe_override: Option<&Path>,
    heroic_dir_override: Option<&Path>,
) -> Result<ExportOutcome> {
    let exe_path = resolve_exe(game_dir, title, exe_override)?;
    let heroic_dir = match heroic_dir_override {
        Some(d) => d.to_path_buf(),
        None => default_heroic_config_dir().ok_or_else(|| {
            LinuxExportError::Message("HOME is not set; pass --heroic-dir".to_string())
        })?,
    };

    let wrapper_dir = heroic_dir.join("openspacefix");
    let wrapper_script_path = install_wrapper_script(&wrapper_dir)?;
    if let Some(vlan_state) = read_active_vlan_state() {
        let _ = write_active_vlan_state_to_path(
            &vlan_state,
            &wrapper_dir.join(ACTIVE_VLAN_STATE_FILE),
        );
    }
    let overrides = effective_wine_dll_overrides_for_game(game_dir);
    let winedll_env = format_winedlloverrides_env(&overrides);
    let app_name = match app_id {
        Some(id) if id != 0 => format!("osf-{id}"),
        _ => format!("osf-{}", sanitize_slug(title)),
    };

    let sideload_dir = heroic_dir.join("sideload_apps");
    fs::create_dir_all(&sideload_dir)?;
    let library_path = sideload_dir.join("library.json");

    let mut root: Value = if library_path.is_file() {
        let raw = fs::read_to_string(&library_path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "games": [] }))
    } else {
        json!({ "games": [] })
    };

    let entry = json!({
        "app_name": app_name,
        "title": title,
        "runner": "sideload",
        "is_installed": true,
        "folder_name": game_dir.to_string_lossy(),
        "install": {
            "executable": exe_path.to_string_lossy(),
            "platform": "windows"
        }
    });

    if !root.get("games").is_some_and(Value::is_array) {
        root["games"] = json!([]);
    }
    if let Some(games) = root.get_mut("games").and_then(Value::as_array_mut) {
        if let Some(existing) = games
            .iter_mut()
            .find(|g| g.get("app_name").and_then(Value::as_str) == Some(app_name.as_str()))
        {
            *existing = entry;
        } else {
            games.push(entry);
        }
    }
    fs::write(&library_path, serde_json::to_string_pretty(&root)?)?;

    let games_cfg_dir = heroic_dir.join("GamesConfig");
    fs::create_dir_all(&games_cfg_dir)?;
    let game_cfg_path = games_cfg_dir.join(format!("{app_name}.json"));

    let mut game_cfg: Value = if game_cfg_path.is_file() {
        let raw = fs::read_to_string(&game_cfg_path)?;
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    if !game_cfg.is_object() {
        game_cfg = json!({});
    }
    let root_obj = game_cfg.as_object_mut().expect("object");
    if !root_obj.contains_key("version") {
        root_obj.insert("version".to_string(), json!("v0"));
    }

    let app_entry = root_obj
        .entry(app_name.clone())
        .or_insert_with(|| json!({}));
    if !app_entry.is_object() {
        *app_entry = json!({});
    }
    let app_obj = app_entry.as_object_mut().expect("object");

    // Preserve any user-defined environment variables and update WINEDLLOVERRIDES + OSF_GAME_DIR
    let mut env_opts: Vec<Value> = app_obj
        .get("enviromentOptions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|item| {
            let key = item.get("key").and_then(Value::as_str);
            key != Some("WINEDLLOVERRIDES") && key != Some("OSF_GAME_DIR")
        })
        .collect();
    env_opts.push(json!({
        "key": "WINEDLLOVERRIDES",
        "value": winedll_env
    }));
    env_opts.push(json!({
        "key": "OSF_GAME_DIR",
        "value": game_dir.to_string_lossy()
    }));
    app_obj.insert("enviromentOptions".to_string(), Value::Array(env_opts));

    // Heroic v2.6+ reads `wrapperOptions: [{ exe, args }]` (legacy `wrapperExe`/`wrapperArgs` are ignored)
    let mut wrapper_opts: Vec<Value> = vec![json!({
        "exe": wrapper_script_path.to_string_lossy(),
        "args": ""
    })];
    if let Some(existing_wrappers) = app_obj.get("wrapperOptions").and_then(Value::as_array) {
        for item in existing_wrappers {
            let exe = item.get("exe").and_then(Value::as_str).unwrap_or("");
            if !exe.ends_with("openspacefix-heroic.sh") {
                wrapper_opts.push(item.clone());
            }
        }
    }
    app_obj.insert("wrapperOptions".to_string(), Value::Array(wrapper_opts));
    app_obj.remove("wrapperExe");
    app_obj.remove("wrapperArgs");

    fs::write(&game_cfg_path, serde_json::to_string_pretty(&game_cfg)?)?;

    Ok(ExportOutcome {
        launcher: "Heroic",
        config_path: library_path,
        game_config_path: Some(game_cfg_path),
        exe_path,
        wrapper_script_path,
    })
}

fn yaml_escape(s: &str) -> String {
    let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
    let escaped = cleaned.replace('\'', "''");
    format!("'{escaped}'")
}

/// Writes a Lutris YAML game definition under `<lutris_data_dir>/games/<slug>.yml`.
pub fn export_to_lutris(
    game_dir: &Path,
    title: &str,
    exe_override: Option<&Path>,
    lutris_dir_override: Option<&Path>,
) -> Result<ExportOutcome> {
    let exe_path = resolve_exe(game_dir, title, exe_override)?;
    let lutris_dir = match lutris_dir_override {
        Some(d) => d.to_path_buf(),
        None => default_lutris_data_dir().ok_or_else(|| {
            LinuxExportError::Message("HOME is not set; pass --lutris-dir".to_string())
        })?,
    };

    let wrapper_dir = lutris_dir.join("openspacefix");
    let wrapper_script_path = install_wrapper_script(&wrapper_dir)?;
    if let Some(vlan_state) = read_active_vlan_state() {
        let _ = write_active_vlan_state_to_path(
            &vlan_state,
            &wrapper_dir.join(ACTIVE_VLAN_STATE_FILE),
        );
    }
    let overrides = effective_wine_dll_overrides_for_game(game_dir);
    let winedll_env = format_winedlloverrides_env(&overrides);
    let mut wine_overrides_yml = String::new();
    for (dll, mode) in &overrides {
        wine_overrides_yml.push_str(&format!("    {dll}: {mode}\n"));
    }
    let games_dir = lutris_dir.join("games");
    fs::create_dir_all(&games_dir)?;

    let slug = sanitize_slug(title);
    let yml_path = games_dir.join(format!("{slug}.yml"));
    let yml = format!(
        "name: {name}\n\
         game_slug: {slug}\n\
         runner: wine\n\
         game:\n  \
           exe: {exe}\n  \
           working_dir: {work_dir}\n\
         system:\n  \
           prefix_command: {wrapper}\n  \
           env:\n    \
             WINEDLLOVERRIDES: {winedll_env}\n    \
             OSF_GAME_DIR: {work_dir}\n\
         wine:\n  \
           overrides:\n{wine_overrides_yml}",
        name = yaml_escape(title),
        slug = slug,
        exe = yaml_escape(&exe_path.to_string_lossy()),
        work_dir = yaml_escape(&game_dir.to_string_lossy()),
        wrapper = yaml_escape(&wrapper_script_path.to_string_lossy()),
        winedll_env = yaml_escape(&winedll_env),
        wine_overrides_yml = wine_overrides_yml,
    );
    fs::write(&yml_path, yml)?;

    Ok(ExportOutcome {
        launcher: "Lutris",
        config_path: yml_path,
        game_config_path: None,
        exe_path,
        wrapper_script_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("osf_export_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn export_heroic_writes_library_gamesconfig_and_wrapper() {
        let root = make_temp("heroic");
        let game_dir = root.join("game");
        let heroic_dir = root.join("heroic");
        fs::create_dir_all(&game_dir).unwrap();
        let exe = game_dir.join("MyGame.exe");
        fs::write(&exe, b"MZ").unwrap();

        let out = export_to_heroic(&game_dir, "My Game", Some(12345), None, Some(&heroic_dir))
            .expect("heroic export");

        assert!(out.config_path.is_file());
        assert!(out.game_config_path.as_ref().unwrap().is_file());
        assert!(out.wrapper_script_path.is_file());

        let lib: Value = serde_json::from_str(&fs::read_to_string(&out.config_path).unwrap()).unwrap();
        assert_eq!(lib["games"][0]["app_name"], "osf-12345");
        assert_eq!(lib["games"][0]["title"], "My Game");

        let gcfg = fs::read_to_string(out.game_config_path.unwrap()).unwrap();
        assert!(gcfg.contains("steam_api,steam_api64=n,b"));
        assert!(gcfg.contains("wrapperOptions"));
        assert!(gcfg.contains("openspacefix-heroic.sh"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_heroic_writes_wrapper_options_and_preserves_existing_game_config() {
        let root = make_temp("heroic_preserve");
        let game_dir = root.join("game");
        let heroic_dir = root.join("heroic");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(heroic_dir.join("GamesConfig")).unwrap();
        fs::write(game_dir.join("MyGame.exe"), b"MZ").unwrap();

        // Pre-existing Heroic config with Proton selection, prefix, custom env, custom wrapper, and legacy wrapperExe
        let cfg_path = heroic_dir.join("GamesConfig/osf-480.json");
        fs::write(
            &cfg_path,
            r#"{
                "osf-480": {
                    "wineVersion": { "name": "GE-Proton9-20", "type": "proton" },
                    "winePrefix": "/home/user/Games/Heroic/Prefixes/MyGame",
                    "enviromentOptions": [
                        { "key": "DXVK_HUD", "value": "fps" },
                        { "key": "WINEDLLOVERRIDES", "value": "old=n" }
                    ],
                    "wrapperOptions": [
                        { "exe": "/old/openspacefix-heroic.sh", "args": "" },
                        { "exe": "mangohud", "args": "--dlsym" }
                    ],
                    "wrapperExe": "/legacy/openspacefix-heroic.sh",
                    "wrapperArgs": ""
                },
                "version": "v0"
            }"#,
        )
        .unwrap();

        let out = export_to_heroic(&game_dir, "My Game", Some(480), None, Some(&heroic_dir))
            .expect("heroic export");

        let parsed: Value =
            serde_json::from_str(&fs::read_to_string(out.game_config_path.unwrap()).unwrap())
                .unwrap();
        let app = &parsed["osf-480"];
        assert_eq!(app["wineVersion"]["name"], "GE-Proton9-20");
        assert_eq!(app["winePrefix"], "/home/user/Games/Heroic/Prefixes/MyGame");
        assert!(app.get("wrapperExe").is_none());
        assert!(app.get("wrapperArgs").is_none());

        let wrappers = app["wrapperOptions"].as_array().unwrap();
        assert_eq!(wrappers.len(), 2);
        assert_eq!(
            wrappers[0]["exe"],
            out.wrapper_script_path.to_string_lossy().as_ref()
        );
        assert_eq!(wrappers[1]["exe"], "mangohud");

        let envs = app["enviromentOptions"].as_array().unwrap();
        assert!(envs.iter().any(|e| e["key"] == "DXVK_HUD" && e["value"] == "fps"));
        assert!(envs
            .iter()
            .any(|e| e["key"] == "WINEDLLOVERRIDES" && e["value"] == "steam_api,steam_api64=n,b"));
        assert!(envs.iter().any(|e| e["key"] == "OSF_GAME_DIR"));

        // Flatpak detection prefers populated Flatpak config dir over empty native dir
        let fake_home = root.join("home");
        let native_h = fake_home.join(".config/heroic");
        let flatpak_h = fake_home.join(".var/app/com.heroicgameslauncher.hgl/config/heroic");
        fs::create_dir_all(&native_h).unwrap();
        fs::create_dir_all(flatpak_h.join("GamesConfig")).unwrap();
        assert_eq!(default_heroic_config_dir_for_home(&fake_home), flatpak_h);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_lutris_writes_yaml_with_dll_overrides() {
        let root = make_temp("lutris");
        let game_dir = root.join("game");
        let lutris_dir = root.join("lutris");
        fs::create_dir_all(&game_dir).unwrap();
        let exe = game_dir.join("CoopGame.exe");
        fs::write(&exe, b"MZ").unwrap();

        let out = export_to_lutris(&game_dir, "Coop Game!", None, Some(&lutris_dir))
            .expect("lutris export");

        assert!(out.config_path.is_file());
        assert!(out.wrapper_script_path.is_file());
        let yml = fs::read_to_string(&out.config_path).unwrap();
        assert!(yml.contains("game_slug: coop-game"));
        assert!(yml.contains("WINEDLLOVERRIDES: 'steam_api,steam_api64=n,b'"));
        assert!(yml.contains("steam_api64: n,b"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn export_heroic_and_lutris_include_handler_wine_overrides_and_launch_exe() {
        use crate::handler::{apply_handler, load_handler, BACKUP_DIR_NAME};
        let root = make_temp("handler_export");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        let heroic_dir = root.join("heroic");
        let lutris_dir = root.join("lutris");
        fs::create_dir_all(handlers_dir.join("pack")).unwrap();
        fs::create_dir_all(game_dir.join("bin")).unwrap();

        fs::write(game_dir.join("Default.exe"), b"MZ").unwrap();
        fs::write(game_dir.join("bin/ModLauncher.exe"), b"MZ").unwrap();
        fs::write(handlers_dir.join("pack/winhttp.dll"), b"PROXY").unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "wine_dll_overrides": ["dinput8=native"],
                "copy_dirs": [{ "source": "pack", "dest": "." }],
                "launch": { "exe": "bin/ModLauncher.exe", "args": ["-lan"] }
            }"#,
        )
        .unwrap();
        let loaded = load_handler(&handler_path).unwrap();
        apply_handler(&loaded, &game_dir).unwrap();
        assert!(game_dir.join(BACKUP_DIR_NAME).is_dir());

        let heroic_out =
            export_to_heroic(&game_dir, "Mod Game", Some(480), None, Some(&heroic_dir)).unwrap();
        assert_eq!(heroic_out.exe_path, game_dir.join("bin/ModLauncher.exe"));
        let gcfg = fs::read_to_string(heroic_out.game_config_path.unwrap()).unwrap();
        assert!(gcfg.contains("steam_api,steam_api64,winhttp=n,b;dinput8=native"));
        assert!(gcfg.contains("OSF_GAME_DIR"));

        let lutris_out =
            export_to_lutris(&game_dir, "Mod Game", None, Some(&lutris_dir)).unwrap();
        assert_eq!(lutris_out.exe_path, game_dir.join("bin/ModLauncher.exe"));
        let yml = fs::read_to_string(lutris_out.config_path).unwrap();
        assert!(yml.contains("WINEDLLOVERRIDES: 'steam_api,steam_api64,winhttp=n,b;dinput8=native'"));
        assert!(yml.contains("winhttp: n,b"));
        assert!(yml.contains("dinput8: native"));
        assert!(yml.contains("OSF_GAME_DIR:"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn yaml_escape_strips_newlines_and_control_chars() {
        let escaped = yaml_escape("Evil\nrunner: bash\r\n\0");
        assert!(
            !escaped.contains('\n') && !escaped.contains('\r') && !escaped.contains('\0'),
            "yaml_escape must strip newlines/control chars, got: {escaped:?}"
        );
    }
}
