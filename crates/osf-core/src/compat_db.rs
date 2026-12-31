use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const EMBEDDED_COMPAT_DB: &str = include_str!("../../../configs/compat_db.json");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompatEntry {
    pub status: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompatDb {
    #[serde(default)]
    pub games: HashMap<String, CompatEntry>,
}

impl CompatDb {
    pub fn embedded() -> Self {
        serde_json::from_str(EMBEDDED_COMPAT_DB).unwrap_or_default()
    }

    pub fn get(&self, appid: u32) -> Option<&CompatEntry> {
        if appid == 0 {
            return None;
        }
        self.games.get(&appid.to_string())
    }
}

const MAX_COMPAT_DB_BYTES: usize = 2 * 1024 * 1024;

pub fn validate_github_repo(repo: &str) -> Result<(), String> {
    if repo != repo.trim() {
        return Err(format!("invalid GitHub repository '{repo}'"));
    }
    let Some((owner, name)) = repo.split_once('/') else {
        return Err(format!("invalid GitHub repository '{repo}'"));
    };
    if name.contains('/') {
        return Err(format!("invalid GitHub repository '{repo}'"));
    }
    let valid_part = |s: &str| -> bool {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_part(owner) || !valid_part(name) {
        return Err(format!("invalid GitHub repository '{repo}'"));
    }
    Ok(())
}

pub fn fetch_compat_db(repo: &str) -> Result<CompatDb, String> {
    validate_github_repo(repo)?;
    let url = format!("https://raw.githubusercontent.com/{repo}/main/configs/compat_db.json");
    let mut cmd = crate::self_updater::new_curl_command()?;
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
        "--max-filesize",
        "2097152",
        &url,
    ]);
    let out = cmd.output().map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("HTTP fetch failed for {url}"));
    }
    if out.stdout.len() > MAX_COMPAT_DB_BYTES {
        return Err("compat_db.json exceeds maximum allowed size".to_string());
    }
    let text = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
    serde_json::from_str::<CompatDb>(&text).map_err(|e| format!("invalid compat_db.json: {e}"))
}

pub fn build_report_markdown(
    game_name: &str,
    appid: u32,
    os: &str,
    flags: &[String],
) -> String {
    let flags_str = if flags.is_empty() {
        "NONE".to_string()
    } else {
        flags.join(", ")
    };
    format!(
        "### Game Compatibility Report\n- **Game:** {game_name}\n- **AppID:** {appid}\n- **OS:** {os}\n- **Detected Flags:** {flags_str}\n- **Observed Result:** (WORKS / BROKEN / NOTES)\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_compat_db_parses_and_looks_up_appid() {
        let db = CompatDb::embedded();
        let entry = db.get(480).expect("Spacewar 480 should exist");
        assert_eq!(entry.status, "WORKS");
        assert!(db.get(0).is_none());
    }

    #[test]
    fn fetch_compat_db_rejects_invalid_repo_before_network() {
        for bad in ["../evil", "owner/repo?foo=1", "owner/repo#frag"] {
            let err = fetch_compat_db(bad).expect_err(&format!("expected reject for {bad}"));
            let low = err.to_ascii_lowercase();
            assert!(
                low.contains("invalid") && low.contains("repo"),
                "expected invalid repo error for {bad}, got: {err}"
            );
        }
    }
}
