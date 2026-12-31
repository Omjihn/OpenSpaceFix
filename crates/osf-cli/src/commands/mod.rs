pub mod net;
pub mod patch;
pub mod room;

use anyhow::Result;
use osf_core::config::OsfConfig;
use osf_core::patcher::resolve_config_paths;
use std::fs;
use std::path::{Path, PathBuf};

pub fn sanitize_dir_path(p: PathBuf) -> PathBuf {
    let raw = p.to_string_lossy();
    let cleaned = raw.trim().trim_end_matches('"').trim();
    if cleaned.len() != raw.len() {
        PathBuf::from(cleaned)
    } else {
        p
    }
}

pub fn load_config_for_dir(game_dir: Option<&Path>) -> (OsfConfig, Option<PathBuf>) {
    if let Some(dir) = game_dir {
        for ini in resolve_config_paths(dir) {
            if ini.is_file() {
                if let Ok(cfg) = OsfConfig::from_file(&ini) {
                    return (cfg, Some(dir.to_path_buf()));
                }
            }
        }
        let legacy_ini = dir.join("openspacefix.ini");
        if legacy_ini.is_file() {
            if let Ok(cfg) = OsfConfig::from_file(&legacy_ini) {
                return (cfg, Some(dir.to_path_buf()));
            }
        }
        return (OsfConfig::default(), Some(dir.to_path_buf()));
    }
    let cwd_ini = PathBuf::from("openspacefix.ini");
    if cwd_ini.is_file() {
        if let Ok(cfg) = OsfConfig::from_file(&cwd_ini) {
            return (cfg, Some(PathBuf::from(".")));
        }
    }
    (OsfConfig::default(), None)
}

pub fn save_config_to_dll_dirs(dir: &Path, cfg: &OsfConfig) -> Result<PathBuf> {
    let paths = resolve_config_paths(dir);
    for p in &paths {
        cfg.save_to_file(p)?;
    }
    let root_ini = dir.join("openspacefix.ini");
    if !paths.iter().any(|p| p == &root_ini) {
        let _ = fs::remove_file(&root_ini);
    }
    Ok(paths.into_iter().next().unwrap_or(root_ini))
}
