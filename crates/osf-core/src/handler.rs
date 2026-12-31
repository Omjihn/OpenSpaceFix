//! Local-only user-supplied `<appid>.json` game handlers (Nucleus-style declarative recipes).
//!
//! OpenSpaceFix does NOT bundle or distribute third-party mods, plugins, or handler JSONs.
//! Users may place local handler definitions under:
//! - Windows: `%APPDATA%\OpenSpaceFix\handlers\<appid>.json`
//! - Linux/macOS: `~/.config/OpenSpaceFix/handlers/<appid>.json`
//! or pass an explicit path via `--handler <path>`.
//!
//! Every handler is hashed (SHA-256), path-validated against traversal and symlink escapes,
//! previewed before applying so the user sees an explicit unverified-risk warning, and
//! tracked in `.osf_backup/.osf_handler_manifest.json` for clean rollback on `unpatch`.

use crate::config::{
    NetworkingMode, OsfConfig, MAX_AUTO_INVITE_DELAY_MS, MAX_AUTO_INVITE_MAX_RETRIES,
    MAX_AUTO_INVITE_RETRY_COOLDOWN_MS,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

pub const BACKUP_DIR_NAME: &str = ".osf_backup";
pub const HANDLER_MANIFEST_FILE: &str = ".osf_handler_manifest.json";
pub const HANDLER_BACKUP_SUBDIR: &str = ".osf_handler_files";
pub const HANDLER_TEMPLATE_SUBDIR: &str = ".osf_handler_templates";
pub const ACTIVE_VLAN_STATE_FILE: &str = "active_vlan.json";

pub const TOKEN_LOCAL_VLAN_IP: &str = "{{LOCAL_VLAN_IP}}";
pub const TOKEN_HOST_VLAN_IP: &str = "{{HOST_VLAN_IP}}";
pub const TOKEN_PLAYER_NAME: &str = "{{PLAYER_NAME}}";

pub const COMMON_WINE_PROXY_DLLS: &[&str] = &[
    "winmm",
    "version",
    "winhttp",
    "dinput8",
    "dxgi",
    "d3d9",
    "d3d11",
    "ddraw",
    "dsound",
    "opengl32",
    "xinput1_3",
    "xinput1_4",
    "msacm32",
    "dbghelp",
    "wsock32",
    "iphlpapi",
];

const MAX_DIR_COPY_DEPTH: usize = 32;
const MAX_DIR_COPY_FILES: usize = 10_000;
const MAX_COMPANION_STARTUP_DELAY_MS: u64 = 15_000;

const PROTECTED_FILENAMES: &[&str] = &[
    "steam_api64.dll",
    "steam_api.dll",
    "libsteam_api.so",
    "openspacefix.ini",
];

#[derive(Debug, Error)]
pub enum HandlerError {
    #[error("handler file not found: {0}")]
    NotFound(PathBuf),
    #[error("game directory does not exist: {0}")]
    MissingGameDir(PathBuf),
    #[error("invalid handler JSON in {path}: {message}")]
    InvalidJson { path: PathBuf, message: String },
    #[error("unsafe or invalid path '{raw}': {reason}")]
    UnsafePath { raw: String, reason: String },
    #[error("symlink traversal is not allowed: {0}")]
    SymlinkNotAllowed(PathBuf),
    #[error("handler source file does not exist: {0}")]
    MissingSourceFile(PathBuf),
    #[error("invalid handler configuration: {0}")]
    InvalidConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerNetworking {
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub tunnel_appid: Option<u32>,
    #[serde(default)]
    pub experimental: Option<bool>,
    /// Explicit override for whether this handler requires an active Virtual LAN (`osf-vlan`).
    /// When omitted (`None`), OpenSpaceFix auto-infers it from dynamic VLAN IP tokens
    /// (`{{LOCAL_VLAN_IP}}` / `{{HOST_VLAN_IP}}`) or `host_only` companion processes.
    #[serde(default)]
    pub requires_vlan: Option<bool>,
    #[serde(default)]
    pub auto_invite_delay_ms: Option<u32>,
    #[serde(default)]
    pub auto_invite_retry_cooldown_ms: Option<u32>,
    #[serde(default)]
    pub auto_invite_max_retries: Option<u32>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerFileCopy {
    /// Relative path inside the handler's directory (no `..` or absolute paths).
    pub source: String,
    /// Relative destination path inside `game_dir`.
    pub dest: String,
    #[serde(default = "default_true")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerDirCopy {
    /// Relative directory inside the handler's directory (no `..` or absolute paths).
    pub source: String,
    /// Relative destination directory inside `game_dir` (use `"."` to merge into `game_dir` root).
    pub dest: String,
    #[serde(default = "default_true")]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerCompanionProcess {
    /// Relative executable path inside `game_dir` (e.g. `"luxon/luxon.exe"`).
    pub exe: String,
    /// Optional command-line arguments (supports `{{LOCAL_VLAN_IP}}` and `{{HOST_VLAN_IP}}`).
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional relative working directory inside `game_dir` (defaults to executable's parent dir).
    #[serde(default)]
    pub working_dir: Option<String>,
    /// Only start this companion when this peer is the active VLAN room host (or `--host` in CLI).
    #[serde(default)]
    pub host_only: bool,
    /// Terminate the companion automatically when the game exits (default `true`).
    #[serde(default = "default_true")]
    pub kill_on_game_exit: bool,
    /// Hide companion console window on Windows (`CREATE_NO_WINDOW`, default `true`).
    #[serde(default = "default_true")]
    pub hide_window: bool,
    /// Optional delay in milliseconds after spawning before starting the game (clamped <= 15000ms).
    #[serde(default)]
    pub startup_delay_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HandlerTemplateVars {
    pub local_vlan_ip: Option<String>,
    pub host_vlan_ip: Option<String>,
    pub player_name: Option<String>,
}

impl HandlerTemplateVars {
    pub fn is_empty(&self) -> bool {
        self.local_vlan_ip
            .as_deref()
            .map(str::trim)
            .map_or(true, str::is_empty)
            && self
                .host_vlan_ip
                .as_deref()
                .map(str::trim)
                .map_or(true, str::is_empty)
            && self
                .player_name
                .as_deref()
                .map(str::trim)
                .map_or(true, str::is_empty)
    }
}

pub fn substitute_tokens(input: &str, vars: &HandlerTemplateVars) -> String {
    let mut out = input.to_string();
    if let Some(local_ip) = vars
        .local_vlan_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out = out.replace(TOKEN_LOCAL_VLAN_IP, local_ip);
    }
    if let Some(host_ip) = vars
        .host_vlan_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out = out.replace(TOKEN_HOST_VLAN_IP, host_ip);
    }
    if let Some(player_name) = vars
        .player_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        out = out.replace(TOKEN_PLAYER_NAME, player_name);
    }
    out
}

fn string_has_vlan_token(s: &str) -> bool {
    s.contains(TOKEN_LOCAL_VLAN_IP) || s.contains(TOKEN_HOST_VLAN_IP)
}

fn string_has_dynamic_token(s: &str) -> bool {
    string_has_vlan_token(s) || s.contains(TOKEN_PLAYER_NAME)
}

fn json_value_has_vlan_token(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => string_has_vlan_token(s),
        serde_json::Value::Array(arr) => arr.iter().any(json_value_has_vlan_token),
        serde_json::Value::Object(map) => map.values().any(json_value_has_vlan_token),
        _ => false,
    }
}

fn json_value_has_dynamic_token(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::String(s) => string_has_dynamic_token(s),
        serde_json::Value::Array(arr) => arr.iter().any(json_value_has_dynamic_token),
        serde_json::Value::Object(map) => map.values().any(json_value_has_dynamic_token),
        _ => false,
    }
}

fn substitute_json_value(val: &serde_json::Value, vars: &HandlerTemplateVars) -> serde_json::Value {
    match val {
        serde_json::Value::String(s) => serde_json::Value::String(substitute_tokens(s, vars)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(|v| substitute_json_value(v, vars)).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), substitute_json_value(v, vars)))
                .collect(),
        ),
        other => other.clone(),
    }
}

pub fn tweak_uses_vlan_tokens(tw: &HandlerConfigTweak) -> bool {
    tw.value.as_ref().is_some_and(json_value_has_vlan_token)
        || tw.with.as_deref().is_some_and(string_has_vlan_token)
        || tw
            .append_line
            .as_deref()
            .is_some_and(string_has_vlan_token)
}

pub fn args_use_vlan_tokens(args: &[String]) -> bool {
    args.iter().any(|a| string_has_vlan_token(a))
}

pub fn tweak_uses_dynamic_tokens(tw: &HandlerConfigTweak) -> bool {
    tw.value.as_ref().is_some_and(json_value_has_dynamic_token)
        || tw.with.as_deref().is_some_and(string_has_dynamic_token)
        || tw
            .append_line
            .as_deref()
            .is_some_and(string_has_dynamic_token)
}

pub fn args_use_dynamic_tokens(args: &[String]) -> bool {
    args.iter().any(|a| string_has_dynamic_token(a))
}

fn tweak_uses_player_name_token(tw: &HandlerConfigTweak) -> bool {
    fn json_has(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(s) => s.contains(TOKEN_PLAYER_NAME),
            serde_json::Value::Array(arr) => arr.iter().any(json_has),
            serde_json::Value::Object(map) => map.values().any(json_has),
            _ => false,
        }
    }
    tw.value.as_ref().is_some_and(json_has)
        || tw.with.as_deref().is_some_and(|s| s.contains(TOKEN_PLAYER_NAME))
        || tw
            .append_line
            .as_deref()
            .is_some_and(|s| s.contains(TOKEN_PLAYER_NAME))
}

pub fn resolve_launch_args(args: &[String], vars: &HandlerTemplateVars) -> Vec<String> {
    args.iter().map(|a| substitute_tokens(a, vars)).collect()
}

/// Returns human-readable reasons why an applied handler manifest requires Virtual LAN.
pub fn manifest_vlan_reasons(m: &HandlerManifest) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    let has_tokens = m.dynamic_config_tweaks.iter().any(tweak_uses_vlan_tokens)
        || args_use_vlan_tokens(&m.launch_args)
        || m.companion_processes
            .iter()
            .any(|cp| args_use_vlan_tokens(&cp.args));
    if has_tokens {
        reasons.push("uses {{LOCAL_VLAN_IP}} / {{HOST_VLAN_IP}} tokens");
    }
    if m.companion_processes.iter().any(|cp| cp.host_only) {
        reasons.push("has host_only companion process");
    }
    if m.requires_vlan == Some(true) && reasons.is_empty() {
        reasons.push("handler sets networking.requires_vlan=true");
    }
    reasons
}

/// Returns whether an applied handler manifest requires an active Virtual LAN session.
///
/// Explicit `requires_vlan: Some(val)` overrides auto-inference. When `None` (including
/// older manifests written before this field existed), auto-infers from dynamic VLAN
/// tokens or `host_only` companions (`{{PLAYER_NAME}}` alone does NOT require VLAN).
pub fn manifest_requires_vlan(m: &HandlerManifest) -> bool {
    if let Some(explicit) = m.requires_vlan {
        return explicit;
    }
    m.dynamic_config_tweaks.iter().any(tweak_uses_vlan_tokens)
        || args_use_vlan_tokens(&m.launch_args)
        || m.companion_processes
            .iter()
            .any(|cp| cp.host_only || args_use_vlan_tokens(&cp.args))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ConfigTweakFormat {
    Ini,
    Json,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HandlerConfigTweak {
    /// Relative target config path inside `game_dir`.
    pub file: String,
    pub format: ConfigTweakFormat,
    /// INI section name (optional for top-level INI keys).
    #[serde(default)]
    pub section: Option<String>,
    /// INI key name.
    #[serde(default)]
    pub key: Option<String>,
    /// INI string value, or JSON value for `json` format.
    #[serde(default)]
    pub value: Option<serde_json::Value>,
    /// RFC-6901 JSON Pointer (`/a/b`) or dot-path (`a.b`) for `json` format.
    #[serde(default)]
    pub json_pointer: Option<String>,
    /// Substring to replace for `text` format.
    #[serde(default)]
    pub replace: Option<String>,
    /// Replacement string for `text` format.
    #[serde(default)]
    pub with: Option<String>,
    /// Line to append (if not already present) for `text` format.
    #[serde(default)]
    pub append_line: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandlerLaunch {
    /// Optional relative path inside `game_dir` to override the launch executable.
    #[serde(default)]
    pub exe: Option<String>,
    /// Optional command-line arguments appended when launching (supports `{{LOCAL_VLAN_IP}}` and `{{HOST_VLAN_IP}}`).
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LocalHandler {
    #[serde(default)]
    pub schema_version: Option<u32>,
    #[serde(default)]
    pub app_id: Option<u32>,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub folder_name: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub networking: Option<HandlerNetworking>,
    #[serde(default)]
    pub copy_files: Vec<HandlerFileCopy>,
    #[serde(default)]
    pub copy_dirs: Vec<HandlerDirCopy>,
    #[serde(default)]
    pub config_tweaks: Vec<HandlerConfigTweak>,
    #[serde(default)]
    pub companion_processes: Vec<HandlerCompanionProcess>,
    #[serde(default)]
    pub wine_dll_overrides: Vec<String>,
    #[serde(default)]
    pub launch: Option<HandlerLaunch>,
}

#[derive(Debug, Clone)]
pub struct LoadedHandler {
    pub path: PathBuf,
    pub handler_dir: PathBuf,
    pub sha256: String,
    pub handler: LocalHandler,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFileCopy {
    pub source_rel: PathBuf,
    pub dest_rel: PathBuf,
    pub will_overwrite: bool,
    pub skipped_exists: bool,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDirCopy {
    pub source_rel: PathBuf,
    pub dest_rel: PathBuf,
    pub file_count: usize,
    pub overwrite_count: usize,
    pub skipped_count: usize,
    pub source_file_hashes: BTreeMap<PathBuf, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedCompanionProcess {
    pub exe_rel: PathBuf,
    pub args: Vec<String>,
    pub working_dir_rel: Option<PathBuf>,
    pub host_only: bool,
    pub kill_on_game_exit: bool,
    pub startup_delay_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedConfigTweak {
    pub file_rel: PathBuf,
    pub format: ConfigTweakFormat,
    pub summary: String,
    pub file_exists: bool,
}

#[derive(Debug, Clone)]
pub struct HandlerPlan {
    pub handler_path: PathBuf,
    pub sha256: String,
    pub display_name: String,
    pub description: Option<String>,
    pub networking_summary: Vec<String>,
    pub file_copies: Vec<PlannedFileCopy>,
    pub dir_copies: Vec<PlannedDirCopy>,
    pub config_tweaks: Vec<PlannedConfigTweak>,
    pub companion_processes: Vec<PlannedCompanionProcess>,
    pub uses_dynamic_vlan_tokens: bool,
    pub uses_player_name_token: bool,
    pub requires_vlan: bool,
    pub wine_dll_overrides: Vec<String>,
    pub launch_exe_rel: Option<PathBuf>,
    pub launch_args: Vec<String>,
}

impl HandlerPlan {
    /// Renders a concise multi-line audit list of every action the unverified handler will take.
    pub fn format_audit_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("Handler: {} (SHA-256: {})", self.display_name, self.sha256));
        lines.push(format!("File:    {}", self.handler_path.display()));
        if let Some(ref desc) = self.description {
            if !desc.trim().is_empty() {
                lines.push(format!("Note:    {}", desc.trim()));
            }
        }
        for net in &self.networking_summary {
            lines.push(format!("  [NET]    {net}"));
        }
        for cp in &self.file_copies {
            let tag = if cp.skipped_exists {
                "SKIP (exists)"
            } else if cp.will_overwrite {
                "OVERWRITE"
            } else {
                "COPY NEW"
            };
            lines.push(format!(
                "  [FILE]   {tag}: {} -> {}",
                cp.source_rel.display(),
                cp.dest_rel.display()
            ));
        }
        for dc in &self.dir_copies {
            let new_cnt = dc
                .file_count
                .saturating_sub(dc.overwrite_count)
                .saturating_sub(dc.skipped_count);
            let dst_disp = if dc.dest_rel.as_os_str().is_empty() {
                ".".to_string()
            } else {
                dc.dest_rel.display().to_string()
            };
            lines.push(format!(
                "  [DIR]    {} -> {dst_disp} ({} file(s): {new_cnt} new, {} overwrite, {} skip)",
                dc.source_rel.display(),
                dc.file_count,
                dc.overwrite_count,
                dc.skipped_count
            ));
        }
        for tw in &self.config_tweaks {
            let tag = if tw.file_exists { "EDIT" } else { "CREATE" };
            lines.push(format!(
                "  [CFG]    {tag} {}: {}",
                tw.file_rel.display(),
                tw.summary
            ));
        }
        if self.uses_dynamic_vlan_tokens {
            lines.push(format!(
                "  [VLAN]   Dynamic IP tokens ({TOKEN_LOCAL_VLAN_IP} / {TOKEN_HOST_VLAN_IP}) auto-update on patch & launch"
            ));
        }
        if self.uses_player_name_token {
            lines.push(format!(
                "  [NAME]   Player name token ({TOKEN_PLAYER_NAME}) auto-fills from your profile on patch & launch"
            ));
        }
        if self.requires_vlan {
            lines.push("  [VLAN]   Requires active Virtual LAN before launching".to_string());
        }
        for proc_plan in &self.companion_processes {
            let args_str = if proc_plan.args.is_empty() {
                String::new()
            } else {
                format!(" args=[{}]", proc_plan.args.join(" "))
            };
            let scope = if proc_plan.host_only {
                "host_only"
            } else {
                "all_peers"
            };
            let kill = if proc_plan.kill_on_game_exit {
                "kill_on_exit"
            } else {
                "keep_running"
            };
            let delay = if proc_plan.startup_delay_ms > 0 {
                format!(", delay={}ms", proc_plan.startup_delay_ms)
            } else {
                String::new()
            };
            lines.push(format!(
                "  [PROC]   {}{args_str} ({scope}, {kill}{delay})",
                proc_plan.exe_rel.display()
            ));
        }
        if !self.wine_dll_overrides.is_empty() {
            lines.push(format!(
                "  [WINE]   dll_overrides={}",
                self.wine_dll_overrides.join(";")
            ));
        }
        if let Some(ref exe) = self.launch_exe_rel {
            lines.push(format!("  [LAUNCH] exe={}", exe.display()));
        }
        if !self.launch_args.is_empty() {
            lines.push(format!("  [LAUNCH] args={}", self.launch_args.join(" ")));
        }
        lines
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HandlerManifest {
    pub handler_path: PathBuf,
    pub handler_sha256: String,
    #[serde(default)]
    pub created_files: Vec<PathBuf>,
    #[serde(default)]
    pub modified_files: Vec<PathBuf>,
    #[serde(default)]
    pub created_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub companion_processes: Vec<HandlerCompanionProcess>,
    #[serde(default)]
    pub dynamic_config_tweaks: Vec<HandlerConfigTweak>,
    #[serde(default)]
    pub wine_dll_overrides: Vec<String>,
    #[serde(default)]
    pub launch_exe: Option<PathBuf>,
    #[serde(default)]
    pub launch_args: Vec<String>,
    /// Stored explicit `networking.requires_vlan` override (if any).
    /// `None` auto-infers from dynamic VLAN tokens or `host_only` companions.
    #[serde(default)]
    pub requires_vlan: Option<bool>,
    #[serde(default)]
    pub auto_invite_delay_ms: Option<u32>,
    #[serde(default)]
    pub auto_invite_retry_cooldown_ms: Option<u32>,
    #[serde(default)]
    pub auto_invite_max_retries: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct HandlerApplyOutcome {
    pub manifest_path: PathBuf,
    pub copied_files: Vec<PathBuf>,
    pub copied_dir_files: Vec<PathBuf>,
    pub tweaked_files: Vec<PathBuf>,
    pub companion_processes: Vec<HandlerCompanionProcess>,
    pub wine_dll_overrides: Vec<String>,
    pub launch_exe: Option<PathBuf>,
    pub launch_args: Vec<String>,
}

/// Validates and normalizes a Wine DLL override entry (e.g. `"winhttp"` -> `("winhttp", "n,b")`,
/// `"winmm.dll=native,builtin"` -> `("winmm", "native,builtin")`, or `"dbghelp="` -> `("dbghelp", "")`).
pub fn normalize_wine_dll_override(raw: &str) -> Result<(String, String), HandlerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HandlerError::InvalidConfig(
            "wine_dll_overrides entry cannot be empty".to_string(),
        ));
    }
    if trimmed.contains('\0')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.contains([';', '"', '\'', '$', '`', '\\', '/'])
    {
        return Err(HandlerError::InvalidConfig(format!(
            "unsafe characters in wine_dll_overrides entry '{raw}'"
        )));
    }

    let (raw_dll, raw_mode) = match trimmed.split_once('=') {
        Some((d, m)) => (d.trim(), Some(m.trim())),
        None => (trimmed, None),
    };

    let dll_no_ext = if raw_dll.len() >= 4 && raw_dll[raw_dll.len() - 4..].eq_ignore_ascii_case(".dll")
    {
        &raw_dll[..raw_dll.len() - 4]
    } else {
        raw_dll
    };
    let dll_name = dll_no_ext.to_ascii_lowercase();
    if dll_name.is_empty()
        || dll_name.starts_with('.')
        || dll_name.ends_with('.')
        || !dll_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(HandlerError::InvalidConfig(format!(
            "invalid DLL name in wine_dll_overrides entry '{raw}'"
        )));
    }

    let mode = match raw_mode {
        None => "n,b".to_string(),
        Some("") => String::new(),
        Some(m) => {
            let lower = m.to_ascii_lowercase();
            let mut normalized_tokens = Vec::new();
            for tok in lower.split(',') {
                if !matches!(tok, "n" | "b" | "native" | "builtin") {
                    return Err(HandlerError::InvalidConfig(format!(
                        "invalid mode '{m}' in wine_dll_overrides entry '{raw}' (expected n, b, native, builtin, or empty)"
                    )));
                }
                normalized_tokens.push(tok);
            }
            normalized_tokens.join(",")
        }
    };

    Ok((dll_name, mode))
}

pub fn parse_wine_dll_override(raw: &str) -> Option<(String, String)> {
    normalize_wine_dll_override(raw).ok()
}

fn collect_effective_handler_wine_overrides(
    explicit: &[String],
    copied_dest_paths: &[PathBuf],
) -> Result<Vec<String>, HandlerError> {
    let mut entries: Vec<(String, String)> = Vec::new();
    for raw in explicit {
        let (dll, mode) = normalize_wine_dll_override(raw)?;
        if let Some(existing) = entries.iter_mut().find(|(d, _)| d == &dll) {
            existing.1 = mode;
        } else {
            entries.push((dll, mode));
        }
    }
    for path in copied_dest_paths {
        let is_dll = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
        if !is_dll {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = stem.to_ascii_lowercase();
        if COMMON_WINE_PROXY_DLLS.contains(&lower.as_str())
            && !entries.iter().any(|(d, _)| d == &lower)
        {
            entries.push((lower, "n,b".to_string()));
        }
    }
    Ok(entries
        .into_iter()
        .map(|(dll, mode)| format!("{dll}={mode}"))
        .collect())
}

/// Returns the ordered `(dll, mode)` overrides for launching a patched game on Wine/Proton,
/// always starting with `steam_api=n,b` and `steam_api64=n,b` and merging any applied handler
/// `wine_dll_overrides`.
pub fn effective_wine_dll_overrides_for_game(game_dir: &Path) -> Vec<(String, String)> {
    let mut overrides = vec![
        ("steam_api".to_string(), "n,b".to_string()),
        ("steam_api64".to_string(), "n,b".to_string()),
    ];
    if let Some(manifest) = read_applied_handler_manifest(game_dir) {
        for raw in &manifest.wine_dll_overrides {
            if let Some((dll, mode)) = parse_wine_dll_override(raw) {
                if let Some(existing) = overrides.iter_mut().find(|(d, _)| d == &dll) {
                    existing.1 = mode;
                } else {
                    overrides.push((dll, mode));
                }
            }
        }
    }
    overrides
}

/// Formats `(dll, mode)` pairs into a compact `WINEDLLOVERRIDES` environment value.
pub fn format_winedlloverrides_env(overrides: &[(String, String)]) -> String {
    let mut nb_dlls: Vec<&str> = Vec::new();
    let mut custom: Vec<String> = Vec::new();
    for (dll, mode) in overrides {
        if mode == "n,b" {
            nb_dlls.push(dll.as_str());
        } else {
            custom.push(format!("{dll}={mode}"));
        }
    }
    let mut parts = Vec::new();
    if !nb_dlls.is_empty() {
        parts.push(format!("{}=n,b", nb_dlls.join(",")));
    }
    parts.extend(custom);
    parts.join(";")
}

/// Live Virtual LAN state published by `osf-gui`, `openspacefix vlan up`, and `osf-vlan` so
/// external Linux launchers (Heroic/Lutris/Steam) and `openspacefix launch` can bind dynamic IPs
/// and `host_only` companion processes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveVlanState {
    pub local_vlan_ip: String,
    #[serde(default)]
    pub host_vlan_ip: Option<String>,
    #[serde(default)]
    pub is_host: bool,
    #[serde(default)]
    pub room_code: Option<String>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

impl ActiveVlanState {
    pub fn new(
        local_vlan_ip: String,
        host_vlan_ip: Option<String>,
        is_host: bool,
        room_code: Option<String>,
    ) -> Self {
        let updated_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            local_vlan_ip,
            host_vlan_ip,
            is_host,
            room_code,
            updated_at_unix,
        }
    }

    pub fn semantic_key(&self) -> (String, Option<String>, bool, Option<String>) {
        (
            self.local_vlan_ip.clone(),
            self.host_vlan_ip.clone(),
            self.is_host,
            self.room_code.clone(),
        )
    }

    pub fn to_template_vars(&self) -> HandlerTemplateVars {
        let local = self.local_vlan_ip.trim();
        let host = self
            .host_vlan_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        HandlerTemplateVars {
            local_vlan_ip: (!local.is_empty()).then(|| local.to_string()),
            host_vlan_ip: host,
            player_name: None,
        }
    }
}

pub fn active_vlan_state_paths_for_home(home: &Path, xdg_config_home: Option<&Path>) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };

    if let Some(xdg) = xdg_config_home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique(xdg.join("OpenSpaceFix").join(ACTIVE_VLAN_STATE_FILE));
    }
    push_unique(home.join(".config").join("OpenSpaceFix").join(ACTIVE_VLAN_STATE_FILE));

    let flatpak_heroic_cfg = home.join(".var/app/com.heroicgameslauncher.hgl/config/heroic");
    let flatpak_heroic_root = home.join(".var/app/com.heroicgameslauncher.hgl");
    if flatpak_heroic_cfg.is_dir() || flatpak_heroic_root.is_dir() {
        push_unique(
            flatpak_heroic_cfg
                .join("openspacefix")
                .join(ACTIVE_VLAN_STATE_FILE),
        );
    }

    let native_heroic = home.join(".config/heroic");
    if native_heroic.is_dir() {
        push_unique(native_heroic.join("openspacefix").join(ACTIVE_VLAN_STATE_FILE));
    }

    let flatpak_lutris_data = home.join(".var/app/net.lutris.Lutris/data/lutris");
    let flatpak_lutris_root = home.join(".var/app/net.lutris.Lutris");
    if flatpak_lutris_data.is_dir() || flatpak_lutris_root.is_dir() {
        push_unique(
            flatpak_lutris_data
                .join("openspacefix")
                .join(ACTIVE_VLAN_STATE_FILE),
        );
    }

    let native_lutris = home.join(".local/share/lutris");
    if native_lutris.is_dir() {
        push_unique(native_lutris.join("openspacefix").join(ACTIVE_VLAN_STATE_FILE));
    }

    paths
}

pub fn active_vlan_state_paths() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .map(|d| vec![PathBuf::from(d).join("OpenSpaceFix").join(ACTIVE_VLAN_STATE_FILE)])
            .unwrap_or_default()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return Vec::new();
        };
        let xdg = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty());
        active_vlan_state_paths_for_home(&home, xdg.as_deref())
    }
}

pub fn write_active_vlan_state_to_path(
    state: &ActiveVlanState,
    path: &Path,
) -> Result<(), HandlerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| HandlerError::InvalidConfig(e.to_string()))?;
    let payload = format!("{json}\n");
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(ACTIVE_VLAN_STATE_FILE),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        f.write_all(payload.as_bytes())?;
        let _ = f.sync_all();
    }
    #[cfg(not(unix))]
    fs::write(&tmp_path, payload.as_bytes())?;
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        fs::write(path, payload.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

pub fn write_active_vlan_state_to_paths(state: &ActiveVlanState, paths: &[PathBuf]) -> usize {
    let mut written = 0usize;
    for path in paths {
        if write_active_vlan_state_to_path(state, path).is_ok() {
            written += 1;
        }
    }
    written
}

pub fn write_active_vlan_state(state: &ActiveVlanState) -> usize {
    let paths = active_vlan_state_paths();
    write_active_vlan_state_to_paths(state, &paths)
}

pub fn clear_active_vlan_state_at_paths(paths: &[PathBuf]) -> usize {
    let mut removed = 0usize;
    for path in paths {
        if path.exists() && fs::remove_file(path).is_ok() {
            removed += 1;
        }
    }
    removed
}

pub fn clear_active_vlan_state() -> usize {
    let paths = active_vlan_state_paths();
    clear_active_vlan_state_at_paths(&paths)
}

pub fn read_active_vlan_state_from_paths(paths: &[PathBuf]) -> Option<ActiveVlanState> {
    for path in paths {
        let Ok(raw) = fs::read(path) else {
            continue;
        };
        let Ok(state) = serde_json::from_slice::<ActiveVlanState>(&raw) else {
            continue;
        };
        if !state.local_vlan_ip.trim().is_empty() {
            return Some(state);
        }
    }
    None
}

pub fn read_active_vlan_state() -> Option<ActiveVlanState> {
    let paths = active_vlan_state_paths();
    read_active_vlan_state_from_paths(&paths)
}

/// Returns the user's local handlers directory:
/// - Windows: `%APPDATA%\OpenSpaceFix\handlers`
/// - Linux/macOS: `~/.config/OpenSpaceFix/handlers`
pub fn default_handlers_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))?;
    Some(base.join("OpenSpaceFix").join("handlers"))
}

/// Looks for a local user-supplied `<appid>.json` handler in `default_handlers_dir()`.
pub fn discover_handler_for_appid(appid: u32) -> Option<PathBuf> {
    if appid == 0 {
        return None;
    }
    let dir = default_handlers_dir()?;
    discover_handler_in_dir(&dir, appid)
}

pub fn discover_handler_in_dir(handlers_dir: &Path, appid: u32) -> Option<PathBuf> {
    if appid == 0 {
        return None;
    }
    let candidate = handlers_dir.join(format!("{appid}.json"));
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

fn is_windows_reserved_name(key: &str) -> bool {
    let base = key.split('.').next().unwrap_or(key).to_ascii_lowercase();
    matches!(
        base.as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Sanitizes an external game ID (e.g. Epic `AppName`) or folder basename into a safe,
/// single-segment ASCII handler filename key (`[A-Za-z0-9_-]`). Rejects empty values,
/// traversal markers, and Windows reserved device names.
pub fn sanitize_handler_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return None;
    }

    let mut out = String::with_capacity(trimmed.len());
    let mut prev_underscore = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
            prev_underscore = ch == '_';
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let cleaned = out.trim_matches('_').to_string();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." || is_windows_reserved_name(&cleaned)
    {
        return None;
    }
    Some(cleaned)
}

/// Looks for a local user-supplied handler in `default_handlers_dir()` using priority order:
/// `<appid>.json`, `epic_<external_id>.json`, `<external_id>.json`, `dir_<folder>.json`, `<folder>.json`.
pub fn discover_handler_for_game(
    appid: u32,
    external_id: Option<&str>,
    install_dir: &Path,
) -> Option<PathBuf> {
    let dir = default_handlers_dir()?;
    discover_handler_for_game_in_dir(&dir, appid, external_id, install_dir)
}

pub fn discover_handler_for_game_in_dir(
    handlers_dir: &Path,
    appid: u32,
    external_id: Option<&str>,
    install_dir: &Path,
) -> Option<PathBuf> {
    if let Some(found) = discover_handler_in_dir(handlers_dir, appid) {
        return Some(found);
    }

    let mut candidates: Vec<String> = Vec::new();
    let mut push_unique = |name: String| {
        if !candidates.contains(&name) {
            candidates.push(name);
        }
    };

    if let Some(ext) = external_id {
        if let Some(key) = sanitize_handler_key(ext) {
            let lower = key.to_ascii_lowercase();
            push_unique(format!("epic_{key}.json"));
            if lower != key {
                push_unique(format!("epic_{lower}.json"));
            }
            push_unique(format!("{key}.json"));
            if lower != key {
                push_unique(format!("{lower}.json"));
            }
        }
    }

    if let Some(folder) = install_dir.file_name().and_then(|n| n.to_str()) {
        if let Some(key) = sanitize_handler_key(folder) {
            let slug = key.to_ascii_lowercase();
            push_unique(format!("dir_{slug}.json"));
            push_unique(format!("{slug}.json"));
        }
    }

    candidates
        .into_iter()
        .map(|name| handlers_dir.join(name))
        .find(|p| p.is_file())
}

/// Returns the preferred local handler filename for a game (for UI/CLI hints).
pub fn suggested_handler_filename(
    appid: u32,
    external_id: Option<&str>,
    install_dir: &Path,
) -> String {
    if appid > 0 {
        format!("{appid}.json")
    } else if let Some(key) = external_id.and_then(sanitize_handler_key) {
        format!("epic_{key}.json")
    } else if let Some(key) = install_dir
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(sanitize_handler_key)
    {
        format!("dir_{}.json", key.to_ascii_lowercase())
    } else {
        "handler.json".to_string()
    }
}

pub fn load_handler(path: &Path) -> Result<LoadedHandler, HandlerError> {
    if !path.is_file() {
        return Err(HandlerError::NotFound(path.to_path_buf()));
    }
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256 = hex::encode(hasher.finalize());

    let handler: LocalHandler =
        serde_json::from_slice(&bytes).map_err(|e| HandlerError::InvalidJson {
            path: path.to_path_buf(),
            message: e.to_string(),
        })?;
    let handler_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    Ok(LoadedHandler {
        path: path.to_path_buf(),
        handler_dir,
        sha256,
        handler,
    })
}

/// Validates that `raw` is a clean relative path with no traversal (`..`), no root/drive prefix,
/// and no NUL bytes. Normalizes both `/` and `\` separators across platforms.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf, HandlerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(HandlerError::UnsafePath {
            raw: raw.to_string(),
            reason: "path cannot be empty".to_string(),
        });
    }
    if trimmed.contains('\0') {
        return Err(HandlerError::UnsafePath {
            raw: raw.to_string(),
            reason: "path contains NUL byte".to_string(),
        });
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(HandlerError::UnsafePath {
            raw: raw.to_string(),
            reason: "absolute paths are not allowed".to_string(),
        });
    }
    // Reject Windows drive-letter prefixes (e.g. `C:foo` or `C:\foo`) on every OS
    if trimmed.len() >= 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return Err(HandlerError::UnsafePath {
            raw: raw.to_string(),
            reason: "drive-letter paths are not allowed".to_string(),
        });
    }

    let mut clean = PathBuf::new();
    for seg in trimmed.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(HandlerError::UnsafePath {
                raw: raw.to_string(),
                reason: "parent directory traversal ('..') is not allowed".to_string(),
            });
        }
        clean.push(seg);
    }

    for comp in clean.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(HandlerError::UnsafePath {
                    raw: raw.to_string(),
                    reason: "non-normal path component is not allowed".to_string(),
                });
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(HandlerError::UnsafePath {
            raw: raw.to_string(),
            reason: "path resolves to empty".to_string(),
        });
    }
    Ok(clean)
}

/// Validates a relative directory path, allowing `"."` (representing the root directory)
/// while rejecting empty paths, `..`, absolute paths, drive letters, and NUL bytes.
pub fn validate_relative_dir_path(raw: &str) -> Result<PathBuf, HandlerError> {
    let trimmed = raw.trim();
    if trimmed == "." || trimmed == "./" || trimmed == ".\\" {
        return Ok(PathBuf::new());
    }
    validate_relative_path(raw)
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn sha256_file_hex(path: &Path) -> Result<String, HandlerError> {
    let bytes = fs::read(path)?;
    Ok(sha256_bytes_hex(&bytes))
}

fn split_stem_ext(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, e),
        _ => (name, ""),
    }
}

fn matches_8_3_short_name(candidate_lower: &str, protected_lower: &str) -> bool {
    let (cand_stem, cand_ext) = split_stem_ext(candidate_lower);
    let (prot_stem, prot_ext) = split_stem_ext(protected_lower);
    let Some((prefix, digits)) = cand_stem.split_once('~') else {
        return false;
    };
    if prefix.is_empty() || digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let ext_match = if prot_ext.is_empty() {
        cand_ext.is_empty()
    } else {
        cand_ext == prot_ext || (prot_ext.len() > 3 && cand_ext == &prot_ext[..3])
    };
    if !ext_match {
        return false;
    }
    let prot_norm = prot_stem.strip_prefix('.').unwrap_or(prot_stem);
    prot_stem.starts_with(prefix) || prot_norm.starts_with(prefix)
}

fn ensure_not_protected_game_target(raw: &str, rel: &Path) -> Result<(), HandlerError> {
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            let s = os.to_string_lossy();
            if s.contains(':') {
                return Err(HandlerError::UnsafePath {
                    raw: raw.to_string(),
                    reason: "alternate data stream or ':' is not allowed in handler target path"
                        .to_string(),
                });
            }
        }
    }
    if let Some(first) = rel.components().next() {
        if let Component::Normal(os) = first {
            let raw_first = os.to_string_lossy();
            let trimmed_first = raw_first.trim_end_matches(|c| c == '.' || c == ' ');
            let first_lower = trimmed_first.to_ascii_lowercase();
            let backup_lower = BACKUP_DIR_NAME.to_ascii_lowercase();
            if first_lower == backup_lower || matches_8_3_short_name(&first_lower, &backup_lower) {
                return Err(HandlerError::UnsafePath {
                    raw: raw.to_string(),
                    reason: format!("cannot target internal backup directory '{BACKUP_DIR_NAME}'"),
                });
            }
        }
    }
    if let Some(fname) = rel.file_name().and_then(|n| n.to_str()) {
        let trimmed = fname.trim_end_matches(|c| c == '.' || c == ' ');
        let lower = trimmed.to_ascii_lowercase();
        for &prot in PROTECTED_FILENAMES {
            if lower == prot || matches_8_3_short_name(&lower, prot) {
                return Err(HandlerError::UnsafePath {
                    raw: raw.to_string(),
                    reason: format!(
                        "cannot target OpenSpaceFix-managed file '{fname}' from a handler"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Returns `true` if `meta` is a symlink or (on Windows) any NTFS reparse point / directory junction.
pub(crate) fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Ensures `root.join(rel)` has no symlink/junction along any existing segment and that its deepest
/// existing ancestor canonicalizes inside `canonicalize(root)`.
pub(crate) fn ensure_path_within_root(root: &Path, rel: &Path) -> Result<PathBuf, HandlerError> {
    let canonical_root = fs::canonicalize(root)?;
    let mut cur = root.to_path_buf();
    let mut deepest_existing = root.to_path_buf();

    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if is_symlink_or_reparse_point(&meta) {
                return Err(HandlerError::SymlinkNotAllowed(cur));
            }
            deepest_existing = cur.clone();
        }
    }

    let canonical_ancestor = fs::canonicalize(&deepest_existing)?;
    if !canonical_ancestor.starts_with(&canonical_root) {
        return Err(HandlerError::UnsafePath {
            raw: rel.display().to_string(),
            reason: "resolved path escapes root directory".to_string(),
        });
    }
    Ok(cur)
}

pub fn resolve_safe_source(
    handler_dir: &Path,
    raw_rel: &str,
) -> Result<(PathBuf, PathBuf), HandlerError> {
    let rel = validate_relative_path(raw_rel)?;
    let full = ensure_path_within_root(handler_dir, &rel)?;
    if !full.is_file() {
        return Err(HandlerError::MissingSourceFile(full));
    }
    Ok((rel, full))
}

pub fn resolve_safe_dest(
    game_dir: &Path,
    raw_rel: &str,
) -> Result<(PathBuf, PathBuf), HandlerError> {
    let rel = validate_relative_path(raw_rel)?;
    ensure_not_protected_game_target(raw_rel, &rel)?;
    let full = ensure_path_within_root(game_dir, &rel)?;
    Ok((rel, full))
}

pub fn resolve_safe_source_dir(
    handler_dir: &Path,
    raw_rel: &str,
) -> Result<(PathBuf, PathBuf), HandlerError> {
    let rel = validate_relative_path(raw_rel)?;
    let full = ensure_path_within_root(handler_dir, &rel)?;
    let meta = fs::symlink_metadata(&full).map_err(|_| HandlerError::MissingSourceFile(full.clone()))?;
    if is_symlink_or_reparse_point(&meta) {
        return Err(HandlerError::SymlinkNotAllowed(full));
    }
    if !meta.is_dir() {
        return Err(HandlerError::MissingSourceFile(full));
    }
    Ok((rel, full))
}

pub fn resolve_safe_dest_dir(
    game_dir: &Path,
    raw_rel: &str,
) -> Result<(PathBuf, PathBuf), HandlerError> {
    let rel = validate_relative_dir_path(raw_rel)?;
    if rel.as_os_str().is_empty() {
        return Ok((rel, game_dir.to_path_buf()));
    }
    ensure_not_protected_game_target(raw_rel, &rel)?;
    let full = ensure_path_within_root(game_dir, &rel)?;
    Ok((rel, full))
}

#[allow(clippy::type_complexity)]
fn collect_safe_dir_entries(
    src_root: &Path,
    dest_base_rel: &Path,
    game_dir: &Path,
) -> Result<(Vec<(PathBuf, PathBuf, PathBuf)>, Vec<PathBuf>), HandlerError> {
    fn walk(
        cur_src: &Path,
        cur_rel_inside: &Path,
        dest_base_rel: &Path,
        game_dir: &Path,
        depth: usize,
        files_out: &mut Vec<(PathBuf, PathBuf, PathBuf)>,
        dirs_out: &mut Vec<PathBuf>,
    ) -> Result<(), HandlerError> {
        if depth > MAX_DIR_COPY_DEPTH {
            return Err(HandlerError::InvalidConfig(format!(
                "copy_dirs exceeded maximum nesting depth of {MAX_DIR_COPY_DEPTH}"
            )));
        }
        let mut entries: Vec<fs::DirEntry> = fs::read_dir(cur_src)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let src_path = entry.path();
            let meta = fs::symlink_metadata(&src_path)?;
            if is_symlink_or_reparse_point(&meta) {
                return Err(HandlerError::SymlinkNotAllowed(src_path));
            }
            let rel_inside = cur_rel_inside.join(entry.file_name());
            let dst_rel = if dest_base_rel.as_os_str().is_empty() {
                rel_inside.clone()
            } else {
                dest_base_rel.join(&rel_inside)
            };
            let dst_rel_str = dst_rel.to_string_lossy();
            if meta.is_dir() {
                let (clean_dir_rel, _) = resolve_safe_dest_dir(game_dir, &dst_rel_str)?;
                dirs_out.push(clean_dir_rel);
                walk(
                    &src_path,
                    &rel_inside,
                    dest_base_rel,
                    game_dir,
                    depth + 1,
                    files_out,
                    dirs_out,
                )?;
            } else if meta.is_file() {
                if files_out.len() >= MAX_DIR_COPY_FILES {
                    return Err(HandlerError::InvalidConfig(format!(
                        "copy_dirs exceeded maximum file count of {MAX_DIR_COPY_FILES}"
                    )));
                }
                let (clean_rel, dst_full) = resolve_safe_dest(game_dir, &dst_rel_str)?;
                files_out.push((src_path, clean_rel, dst_full));
            }
        }
        Ok(())
    }

    let mut files_out = Vec::new();
    let mut dirs_out = Vec::new();
    if !dest_base_rel.as_os_str().is_empty() {
        let (clean_base_rel, _) = resolve_safe_dest_dir(game_dir, &dest_base_rel.to_string_lossy())?;
        dirs_out.push(clean_base_rel);
    }
    walk(
        src_root,
        Path::new(""),
        dest_base_rel,
        game_dir,
        0,
        &mut files_out,
        &mut dirs_out,
    )?;
    Ok((files_out, dirs_out))
}

/// Applies a handler's networking defaults onto `cfg` and `experimental` when present.
pub fn apply_handler_networking_defaults(
    handler: &LocalHandler,
    cfg: &mut OsfConfig,
    experimental: &mut bool,
) -> Result<(), HandlerError> {
    let Some(ref net) = handler.networking else {
        return Ok(());
    };
    if let Some(ref mode_raw) = net.mode {
        let parsed = NetworkingMode::parse(mode_raw).ok_or_else(|| {
            HandlerError::InvalidConfig(format!("unknown networking mode '{mode_raw}'"))
        })?;
        cfg.mode = parsed;
    }
    if let Some(tunnel) = net.tunnel_appid {
        cfg.tunnel_app_id = tunnel;
    }
    if let Some(exp) = net.experimental {
        *experimental = exp;
    }
    if let Some(delay) = net.auto_invite_delay_ms {
        cfg.auto_invite_delay_ms = delay.min(MAX_AUTO_INVITE_DELAY_MS);
    }
    if let Some(cooldown) = net.auto_invite_retry_cooldown_ms {
        cfg.auto_invite_retry_cooldown_ms = cooldown.min(MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
    }
    if let Some(retries) = net.auto_invite_max_retries {
        cfg.auto_invite_max_retries = retries.min(MAX_AUTO_INVITE_MAX_RETRIES);
    }
    Ok(())
}

/// Validates every source/destination path, config tweak, and launch override in `loaded`
/// without mutating disk, returning an auditable `HandlerPlan`.
pub fn preview_handler_plan(
    loaded: &LoadedHandler,
    game_dir: &Path,
) -> Result<HandlerPlan, HandlerError> {
    if !game_dir.is_dir() {
        return Err(HandlerError::MissingGameDir(game_dir.to_path_buf()));
    }
    let h = &loaded.handler;

    let mut networking_summary = Vec::new();
    if let Some(ref net) = h.networking {
        if let Some(ref m) = net.mode {
            if NetworkingMode::parse(m).is_none() {
                return Err(HandlerError::InvalidConfig(format!(
                    "unknown networking mode '{m}'"
                )));
            }
            networking_summary.push(format!("mode={m}"));
        }
        if let Some(t) = net.tunnel_appid {
            networking_summary.push(format!("tunnel_appid={t}"));
        }
        if let Some(exp) = net.experimental {
            networking_summary.push(format!("experimental={exp}"));
        }
        if let Some(delay) = net.auto_invite_delay_ms {
            networking_summary.push(format!(
                "auto_invite_delay_ms={}",
                delay.min(MAX_AUTO_INVITE_DELAY_MS)
            ));
        }
        if let Some(cooldown) = net.auto_invite_retry_cooldown_ms {
            networking_summary.push(format!(
                "auto_invite_retry_cooldown_ms={}",
                cooldown.min(MAX_AUTO_INVITE_RETRY_COOLDOWN_MS)
            ));
        }
        if let Some(retries) = net.auto_invite_max_retries {
            networking_summary.push(format!(
                "auto_invite_max_retries={}",
                retries.min(MAX_AUTO_INVITE_MAX_RETRIES)
            ));
        }
    }

    let mut copied_dest_paths: Vec<PathBuf> = Vec::with_capacity(h.copy_files.len());
    let mut file_copies = Vec::with_capacity(h.copy_files.len());
    for cp in &h.copy_files {
        let (src_rel, src_full) = resolve_safe_source(&loaded.handler_dir, &cp.source)?;
        let (dst_rel, dst_full) = resolve_safe_dest(game_dir, &cp.dest)?;
        let exists = dst_full.exists();
        let source_sha256 = sha256_file_hex(&src_full)?;
        copied_dest_paths.push(dst_rel.clone());
        file_copies.push(PlannedFileCopy {
            source_rel: src_rel,
            dest_rel: dst_rel,
            will_overwrite: exists && cp.overwrite,
            skipped_exists: exists && !cp.overwrite,
            source_sha256,
        });
    }

    let mut dir_copies = Vec::with_capacity(h.copy_dirs.len());
    for dc in &h.copy_dirs {
        let (src_rel, src_full) = resolve_safe_source_dir(&loaded.handler_dir, &dc.source)?;
        let (dst_rel, _) = resolve_safe_dest_dir(game_dir, &dc.dest)?;
        let (files, _) = collect_safe_dir_entries(&src_full, &dst_rel, game_dir)?;
        let mut overwrite_count = 0usize;
        let mut skipped_count = 0usize;
        let mut source_file_hashes = BTreeMap::new();
        for (src_file, clean_rel, dst_full) in &files {
            copied_dest_paths.push(clean_rel.clone());
            source_file_hashes.insert(clean_rel.clone(), sha256_file_hex(src_file)?);
            if dst_full.exists() {
                if dc.overwrite {
                    overwrite_count += 1;
                } else {
                    skipped_count += 1;
                }
            }
        }
        dir_copies.push(PlannedDirCopy {
            source_rel: src_rel,
            dest_rel: dst_rel,
            file_count: files.len(),
            overwrite_count,
            skipped_count,
            source_file_hashes,
        });
    }

    let mut config_tweaks = Vec::with_capacity(h.config_tweaks.len());
    let mut uses_dynamic_vlan_tokens = false;
    let mut uses_player_name_token = false;
    for tw in &h.config_tweaks {
        let (file_rel, file_full) = resolve_safe_dest(game_dir, &tw.file)?;
        if tw.section.as_deref().is_some_and(|s| s.contains('\0'))
            || tw.key.as_deref().is_some_and(|s| s.contains('\0'))
            || tw.json_pointer.as_deref().is_some_and(|s| s.contains('\0'))
            || tw.replace.as_deref().is_some_and(|s| s.contains('\0'))
            || tw.with.as_deref().is_some_and(|s| s.contains('\0'))
            || tw.append_line.as_deref().is_some_and(|s| s.contains('\0'))
            || tw
                .value
                .as_ref()
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.contains('\0'))
        {
            return Err(HandlerError::InvalidConfig(format!(
                "config tweak for '{}' contains forbidden NUL byte",
                tw.file
            )));
        }
        let summary = describe_tweak(tw)?;
        if tweak_uses_vlan_tokens(tw) {
            uses_dynamic_vlan_tokens = true;
        }
        if tweak_uses_player_name_token(tw) {
            uses_player_name_token = true;
        }
        config_tweaks.push(PlannedConfigTweak {
            file_rel,
            format: tw.format,
            summary,
            file_exists: file_full.exists(),
        });
    }

    let mut companion_processes = Vec::with_capacity(h.companion_processes.len());
    for proc_cfg in &h.companion_processes {
        let (exe_rel, _) = resolve_safe_dest(game_dir, &proc_cfg.exe)?;
        let working_dir_rel = match proc_cfg
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(wd) => Some(resolve_safe_dest_dir(game_dir, wd)?.0),
            None => None,
        };
        if proc_cfg.args.iter().any(|a| a.contains('\0')) {
            return Err(HandlerError::InvalidConfig(format!(
                "companion process '{}' args contain forbidden NUL byte",
                proc_cfg.exe
            )));
        }
        if proc_cfg.args.iter().any(|a| string_has_vlan_token(a)) {
            uses_dynamic_vlan_tokens = true;
        }
        if proc_cfg.args.iter().any(|a| a.contains(TOKEN_PLAYER_NAME)) {
            uses_player_name_token = true;
        }
        companion_processes.push(PlannedCompanionProcess {
            exe_rel,
            args: proc_cfg.args.clone(),
            working_dir_rel,
            host_only: proc_cfg.host_only,
            kill_on_game_exit: proc_cfg.kill_on_game_exit,
            startup_delay_ms: proc_cfg
                .startup_delay_ms
                .min(MAX_COMPANION_STARTUP_DELAY_MS),
        });
    }

    let (launch_exe_rel, launch_args) = if let Some(ref launch) = h.launch {
        let exe_rel = match launch.exe.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let (rel, _) = resolve_safe_dest(game_dir, raw)?;
                Some(rel)
            }
            None => None,
        };
        if launch.args.iter().any(|a| a.contains('\0')) {
            return Err(HandlerError::InvalidConfig(
                "launch.args contain forbidden NUL byte".to_string(),
            ));
        }
        if args_use_vlan_tokens(&launch.args) {
            uses_dynamic_vlan_tokens = true;
        }
        if launch.args.iter().any(|a| a.contains(TOKEN_PLAYER_NAME)) {
            uses_player_name_token = true;
        }
        (exe_rel, launch.args.clone())
    } else {
        (None, Vec::new())
    };

    let wine_dll_overrides =
        collect_effective_handler_wine_overrides(&h.wine_dll_overrides, &copied_dest_paths)?;

    let display_name = h
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| {
            loaded
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("local-handler.json")
                .to_string()
        });

    let explicit_requires_vlan = h.networking.as_ref().and_then(|n| n.requires_vlan);
    let inferred_requires_vlan =
        uses_dynamic_vlan_tokens || companion_processes.iter().any(|cp| cp.host_only);
    let requires_vlan = explicit_requires_vlan.unwrap_or(inferred_requires_vlan);
    if requires_vlan {
        networking_summary.push("requires_vlan=true".to_string());
    } else if explicit_requires_vlan == Some(false) {
        networking_summary.push("requires_vlan=false".to_string());
    }

    Ok(HandlerPlan {
        handler_path: loaded.path.clone(),
        sha256: loaded.sha256.clone(),
        display_name,
        description: h.description.clone(),
        networking_summary,
        file_copies,
        dir_copies,
        config_tweaks,
        companion_processes,
        uses_dynamic_vlan_tokens,
        uses_player_name_token,
        requires_vlan,
        wine_dll_overrides,
        launch_exe_rel,
        launch_args,
    })
}

fn describe_tweak(tw: &HandlerConfigTweak) -> Result<String, HandlerError> {
    match tw.format {
        ConfigTweakFormat::Ini => {
            let key = tw
                .key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HandlerError::InvalidConfig(format!("INI tweak for '{}' missing 'key'", tw.file))
                })?;
            let val = json_val_to_ini_string(tw.value.as_ref())?;
            let sec = tw
                .section
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("[{s}] "))
                .unwrap_or_default();
            Ok(format!("INI {sec}{key}={val}"))
        }
        ConfigTweakFormat::Json => {
            let ptr = tw
                .json_pointer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HandlerError::InvalidConfig(format!(
                        "JSON tweak for '{}' missing 'json_pointer'",
                        tw.file
                    ))
                })?;
            let val = tw.value.as_ref().ok_or_else(|| {
                HandlerError::InvalidConfig(format!("JSON tweak for '{}' missing 'value'", tw.file))
            })?;
            Ok(format!("JSON {ptr} = {val}"))
        }
        ConfigTweakFormat::Text => {
            let mut parts = Vec::new();
            if let Some(ref rep) = tw.replace {
                let with = tw.with.as_deref().unwrap_or("");
                parts.push(format!("replace '{rep}' -> '{with}'"));
            }
            if let Some(ref line) = tw.append_line {
                parts.push(format!("append '{line}'"));
            }
            if parts.is_empty() {
                return Err(HandlerError::InvalidConfig(format!(
                    "text tweak for '{}' must specify 'replace' or 'append_line'",
                    tw.file
                )));
            }
            Ok(format!("TEXT {}", parts.join("; ")))
        }
    }
}

fn json_val_to_ini_string(val: Option<&serde_json::Value>) -> Result<String, HandlerError> {
    let Some(v) = val else {
        return Err(HandlerError::InvalidConfig(
            "INI tweak missing 'value'".to_string(),
        ));
    };
    Ok(match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        other => other.to_string(),
    })
}

/// Applies a validated `LoadedHandler` to `game_dir`, backing up overwritten/modified files
/// under `.osf_backup/.osf_handler_files/` and recording everything in
/// `.osf_backup/.osf_handler_manifest.json` so `remove_patch` cleanly restores/removes all changes.
pub fn apply_handler(
    loaded: &LoadedHandler,
    game_dir: &Path,
) -> Result<HandlerApplyOutcome, HandlerError> {
    apply_handler_with_vars(loaded, game_dir, &HandlerTemplateVars::default())
}

/// Applies a validated `LoadedHandler` to `game_dir` with optional dynamic VLAN IP token
/// substitution, backing up overwritten/modified files under `.osf_backup/.osf_handler_files/`
/// and recording everything in `.osf_backup/.osf_handler_manifest.json` for clean rollback.
pub fn apply_handler_with_vars(
    loaded: &LoadedHandler,
    game_dir: &Path,
    vars: &HandlerTemplateVars,
) -> Result<HandlerApplyOutcome, HandlerError> {
    let plan = preview_handler_plan(loaded, game_dir)?;
    apply_handler_with_plan(loaded, game_dir, vars, &plan)
}

/// Applies a validated `LoadedHandler` verified against a previously reviewed `HandlerPlan`
/// so payload files cannot be silently swapped between preview and apply.
pub fn apply_handler_with_plan(
    loaded: &LoadedHandler,
    game_dir: &Path,
    vars: &HandlerTemplateVars,
    plan: &HandlerPlan,
) -> Result<HandlerApplyOutcome, HandlerError> {
    if !game_dir.is_dir() {
        return Err(HandlerError::MissingGameDir(game_dir.to_path_buf()));
    }
    if plan.sha256 != loaded.sha256 {
        return Err(HandlerError::InvalidConfig(
            "handler SHA-256 changed between preview and apply".to_string(),
        ));
    }
    if plan.file_copies.len() != loaded.handler.copy_files.len()
        || plan.dir_copies.len() != loaded.handler.copy_dirs.len()
    {
        return Err(HandlerError::InvalidConfig(
            "handler copy plan no longer matches handler definition".to_string(),
        ));
    }

    let backup_dir = ensure_path_within_root(game_dir, Path::new(BACKUP_DIR_NAME))?;
    let handler_backup_dir =
        ensure_path_within_root(game_dir, &Path::new(BACKUP_DIR_NAME).join(HANDLER_BACKUP_SUBDIR))?;
    let _handler_template_dir = ensure_path_within_root(
        game_dir,
        &Path::new(BACKUP_DIR_NAME).join(HANDLER_TEMPLATE_SUBDIR),
    )?;
    let manifest_path =
        ensure_path_within_root(game_dir, &Path::new(BACKUP_DIR_NAME).join(HANDLER_MANIFEST_FILE))?;
    fs::create_dir_all(&backup_dir)?;

    // Preserve prior manifest entries when re-patching so original pre-patch state is never lost.
    let mut manifest = if manifest_path.is_file() {
        serde_json::from_slice::<HandlerManifest>(&fs::read(&manifest_path)?).unwrap_or_default()
    } else {
        HandlerManifest::default()
    };
    manifest.handler_path = loaded.path.clone();
    manifest.handler_sha256 = loaded.sha256.clone();

    let mut created_files: BTreeSet<PathBuf> = manifest.created_files.iter().cloned().collect();
    let mut modified_files: BTreeSet<PathBuf> = manifest.modified_files.iter().cloned().collect();
    let mut created_dirs: BTreeSet<PathBuf> = manifest.created_dirs.iter().cloned().collect();

    let mut copied_files = Vec::new();
    let mut copied_dir_files = Vec::new();
    let mut tweaked_files = Vec::new();
    let mut dynamic_config_tweaks = Vec::new();

    // 1. Copy user-supplied local files (read once, verify SHA-256 against plan, then write)
    for (cp, planned_cp) in loaded.handler.copy_files.iter().zip(plan.file_copies.iter()) {
        let (_, src_full) = resolve_safe_source(&loaded.handler_dir, &cp.source)?;
        let (dst_rel, dst_full) = resolve_safe_dest(game_dir, &cp.dest)?;

        if dst_full.exists() && !cp.overwrite {
            continue;
        }
        let bytes = fs::read(&src_full)?;
        let actual_sha = sha256_bytes_hex(&bytes);
        if actual_sha != planned_cp.source_sha256 {
            return Err(HandlerError::InvalidConfig(format!(
                "handler payload '{}' changed between preview and apply (expected {}, got {actual_sha})",
                cp.source, planned_cp.source_sha256
            )));
        }
        record_and_backup_target(
            game_dir,
            &handler_backup_dir,
            &dst_rel,
            &dst_full,
            &mut created_files,
            &mut modified_files,
            &mut created_dirs,
        )?;
        fs::write(&dst_full, &bytes)?;
        copied_files.push(dst_full);
    }

    // 2. Recursively copy user-supplied local directories (before config_tweaks)
    for (dc, planned_dc) in loaded.handler.copy_dirs.iter().zip(plan.dir_copies.iter()) {
        let (_, src_full) = resolve_safe_source_dir(&loaded.handler_dir, &dc.source)?;
        let (dst_base_rel, _) = resolve_safe_dest_dir(game_dir, &dc.dest)?;
        let (files, dirs) = collect_safe_dir_entries(&src_full, &dst_base_rel, game_dir)?;
        if files.len() != planned_dc.source_file_hashes.len() {
            return Err(HandlerError::InvalidConfig(format!(
                "handler directory '{}' file count changed between preview and apply (expected {}, got {})",
                dc.source,
                planned_dc.source_file_hashes.len(),
                files.len()
            )));
        }

        for dir_rel in dirs {
            if !dir_rel.as_os_str().is_empty() {
                let mut accum = PathBuf::new();
                for comp in dir_rel.components() {
                    accum.push(comp);
                    let dir_full = game_dir.join(&accum);
                    if !dir_full.exists() {
                        fs::create_dir_all(&dir_full)?;
                        created_dirs.insert(accum.clone());
                    }
                }
            }
        }

        for (src_file, dst_rel, dst_full) in files {
            let Some(expected_sha) = planned_dc.source_file_hashes.get(&dst_rel) else {
                return Err(HandlerError::InvalidConfig(format!(
                    "handler directory '{}' contains unexpected file '{}' added after preview",
                    dc.source,
                    dst_rel.display()
                )));
            };
            if dst_full.exists() && !dc.overwrite {
                continue;
            }
            let bytes = fs::read(&src_file)?;
            let actual_sha = sha256_bytes_hex(&bytes);
            if &actual_sha != expected_sha {
                return Err(HandlerError::InvalidConfig(format!(
                    "handler directory file '{}' changed between preview and apply (expected {expected_sha}, got {actual_sha})",
                    dst_rel.display()
                )));
            }
            record_and_backup_target(
                game_dir,
                &handler_backup_dir,
                &dst_rel,
                &dst_full,
                &mut created_files,
                &mut modified_files,
                &mut created_dirs,
            )?;
            fs::write(&dst_full, &bytes)?;
            copied_dir_files.push(dst_full);
        }
    }

    // 3. Apply declarative config tweaks (INI / JSON / Text), preserving templates for dynamic tokens
    for tw in &loaded.handler.config_tweaks {
        let (file_rel, file_full) = resolve_safe_dest(game_dir, &tw.file)?;
        record_and_backup_target(
            game_dir,
            &handler_backup_dir,
            &file_rel,
            &file_full,
            &mut created_files,
            &mut modified_files,
            &mut created_dirs,
        )?;
        if tweak_uses_dynamic_tokens(tw) {
            let tpl_path = ensure_path_within_root(
                game_dir,
                &Path::new(BACKUP_DIR_NAME)
                    .join(HANDLER_TEMPLATE_SUBDIR)
                    .join(&file_rel),
            )?;
            if !tpl_path.exists() {
                if let Some(parent) = tpl_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if file_full.is_file() {
                    fs::copy(&file_full, &tpl_path)?;
                } else {
                    fs::write(&tpl_path, b"")?;
                }
            }
            dynamic_config_tweaks.push(tw.clone());
        }
        apply_single_config_tweak(tw, &file_full, vars)?;
        tweaked_files.push(file_full);
    }

    let mut normalized_companions = Vec::with_capacity(loaded.handler.companion_processes.len());
    for cp in &loaded.handler.companion_processes {
        let mut cloned = cp.clone();
        cloned.startup_delay_ms = cloned.startup_delay_ms.min(MAX_COMPANION_STARTUP_DELAY_MS);
        normalized_companions.push(cloned);
    }

    manifest.created_files = created_files.into_iter().collect();
    manifest.modified_files = modified_files.into_iter().collect();
    manifest.created_dirs = created_dirs.into_iter().collect();
    manifest.companion_processes = normalized_companions.clone();
    manifest.dynamic_config_tweaks = dynamic_config_tweaks;
    manifest.wine_dll_overrides = plan.wine_dll_overrides.clone();
    manifest.launch_exe = plan.launch_exe_rel.clone();
    manifest.launch_args = plan.launch_args.clone();
    manifest.requires_vlan = loaded.handler.networking.as_ref().and_then(|n| n.requires_vlan);

    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| HandlerError::InvalidConfig(e.to_string()))?;
    fs::write(&manifest_path, json)?;

    Ok(HandlerApplyOutcome {
        manifest_path,
        copied_files,
        copied_dir_files,
        tweaked_files,
        companion_processes: normalized_companions,
        wine_dll_overrides: plan.wine_dll_overrides.clone(),
        launch_exe: plan.launch_exe_rel.as_ref().map(|rel| game_dir.join(rel)),
        launch_args: plan.launch_args.clone(),
    })
}

/// Re-renders any dynamic handler config tweaks containing `{{LOCAL_VLAN_IP}}` or
/// `{{HOST_VLAN_IP}}` from their saved pre-tweak baseline templates using live `vars`.
pub fn refresh_dynamic_handler_tweaks(
    game_dir: &Path,
    vars: &HandlerTemplateVars,
) -> Result<Vec<PathBuf>, HandlerError> {
    if vars.is_empty() {
        return Ok(Vec::new());
    }
    let Some(manifest) = read_applied_handler_manifest(game_dir) else {
        return Ok(Vec::new());
    };
    if manifest.dynamic_config_tweaks.is_empty() {
        return Ok(Vec::new());
    }

    let handler_template_dir = ensure_path_within_root(
        game_dir,
        &Path::new(BACKUP_DIR_NAME).join(HANDLER_TEMPLATE_SUBDIR),
    )?;

    let mut reset_done = BTreeSet::new();
    let mut updated_files = Vec::new();
    let mut seen_out = BTreeSet::new();

    for tw in &manifest.dynamic_config_tweaks {
        let (file_rel, file_full) = resolve_safe_dest(game_dir, &tw.file)?;
        if reset_done.insert(file_rel.clone()) {
            let tpl_path = ensure_path_within_root(&handler_template_dir, &file_rel)?;
            if tpl_path.is_file() {
                if let Some(parent) = file_full.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&tpl_path, &file_full)?;
            }
        }
        apply_single_config_tweak(tw, &file_full, vars)?;
        if seen_out.insert(file_full.clone()) {
            updated_files.push(file_full);
        }
    }
    Ok(updated_files)
}

fn record_and_backup_target(
    game_dir: &Path,
    handler_backup_dir: &Path,
    rel: &Path,
    full: &Path,
    created_files: &mut BTreeSet<PathBuf>,
    modified_files: &mut BTreeSet<PathBuf>,
    created_dirs: &mut BTreeSet<PathBuf>,
) -> Result<(), HandlerError> {
    if full.exists() {
        // Only treat as modified (and back up once) if this file was not created by the handler itself.
        if !created_files.contains(rel) && !modified_files.contains(rel) {
            fs::create_dir_all(handler_backup_dir)?;
            let bkp = ensure_path_within_root(handler_backup_dir, rel)?;
            if let Some(parent) = bkp.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(full, &bkp)?;
            modified_files.insert(rel.to_path_buf());
        }
    } else {
        if let Some(parent_rel) = rel.parent() {
            let mut accum = PathBuf::new();
            for comp in parent_rel.components() {
                accum.push(comp);
                let dir_full = game_dir.join(&accum);
                if !dir_full.exists() {
                    fs::create_dir_all(&dir_full)?;
                    created_dirs.insert(accum.clone());
                }
            }
        }
        created_files.insert(rel.to_path_buf());
    }
    Ok(())
}

fn apply_single_config_tweak(
    tw: &HandlerConfigTweak,
    target_file: &Path,
    vars: &HandlerTemplateVars,
) -> Result<(), HandlerError> {
    match tw.format {
        ConfigTweakFormat::Ini => {
            let key = tw
                .key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HandlerError::InvalidConfig(format!("INI tweak for '{}' missing 'key'", tw.file))
                })?;
            let val = substitute_tokens(&json_val_to_ini_string(tw.value.as_ref())?, vars);
            let existing = if target_file.is_file() {
                fs::read_to_string(target_file)?
            } else {
                String::new()
            };
            let updated = upsert_ini_key(&existing, tw.section.as_deref(), key, &val);
            fs::write(target_file, updated)?;
        }
        ConfigTweakFormat::Json => {
            let ptr = tw
                .json_pointer
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    HandlerError::InvalidConfig(format!(
                        "JSON tweak for '{}' missing 'json_pointer'",
                        tw.file
                    ))
                })?;
            let raw_val = tw.value.as_ref().ok_or_else(|| {
                HandlerError::InvalidConfig(format!("JSON tweak for '{}' missing 'value'", tw.file))
            })?;
            let val = substitute_json_value(raw_val, vars);
            let mut root = if target_file.is_file() {
                let raw = fs::read_to_string(target_file)?;
                if raw.trim().is_empty() {
                    serde_json::json!({})
                } else {
                    serde_json::from_str(&raw).map_err(|e| HandlerError::InvalidJson {
                        path: target_file.to_path_buf(),
                        message: e.to_string(),
                    })?
                }
            } else {
                serde_json::json!({})
            };
            set_json_path(&mut root, ptr, val)?;
            let out = serde_json::to_string_pretty(&root)
                .map_err(|e| HandlerError::InvalidConfig(e.to_string()))?;
            fs::write(target_file, format!("{out}\n"))?;
        }
        ConfigTweakFormat::Text => {
            let mut content = if target_file.is_file() {
                fs::read_to_string(target_file)?
            } else {
                String::new()
            };
            if let Some(ref rep) = tw.replace {
                let with = substitute_tokens(tw.with.as_deref().unwrap_or(""), vars);
                content = content.replace(rep, &with);
            }
            if let Some(ref line_raw) = tw.append_line {
                let line = substitute_tokens(line_raw, vars);
                if !content.lines().any(|l| l == line) {
                    if !content.is_empty() && !content.ends_with('\n') {
                        content.push('\n');
                    }
                    content.push_str(&line);
                    content.push('\n');
                }
            }
            fs::write(target_file, content)?;
        }
    }
    Ok(())
}

fn sanitize_ini_inline(s: &str) -> String {
    s.chars()
        .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
        .collect()
}

fn upsert_ini_key(raw: &str, section: Option<&str>, key: &str, value: &str) -> String {
    let clean_sec_opt = section
        .map(sanitize_ini_inline)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let clean_key = sanitize_ini_inline(key);
    let key = clean_key.trim();
    let clean_val = sanitize_ini_inline(value);
    let value = clean_val.as_str();
    let target_sec = clean_sec_opt.as_deref().map(str::to_ascii_lowercase);
    let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let mut current_sec: Option<String> = None;
    let mut found_sec_end: Option<usize> = None;

    for (idx, line) in lines.iter_mut().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if current_sec == target_sec && target_sec.is_some() {
                found_sec_end = Some(idx);
            }
            current_sec = Some(trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase());
            continue;
        }
        if current_sec == target_sec {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    *line = format!("{key}={value}");
                    let mut out = lines.join("\n");
                    out.push('\n');
                    return out;
                }
            }
        }
    }

    if let Some(sec_name) = clean_sec_opt.as_deref() {
        if current_sec == target_sec {
            lines.push(format!("{key}={value}"));
        } else if let Some(insert_at) = found_sec_end {
            lines.insert(insert_at, format!("{key}={value}"));
        } else {
            if !lines.is_empty() && !lines.last().unwrap().is_empty() {
                lines.push(String::new());
            }
            lines.push(format!("[{sec_name}]"));
            lines.push(format!("{key}={value}"));
        }
    } else {
        lines.insert(0, format!("{key}={value}"));
    }

    let mut out = lines.join("\n");
    out.push('\n');
    out
}

fn set_json_path(
    root: &mut serde_json::Value,
    pointer: &str,
    value: serde_json::Value,
) -> Result<(), HandlerError> {
    let segments: Vec<String> = if let Some(rest) = pointer.strip_prefix('/') {
        rest.split('/')
            .map(|s| s.replace("~1", "/").replace("~0", "~"))
            .collect()
    } else {
        pointer.split('.').map(ToString::to_string).collect()
    };
    if segments.is_empty() || segments.iter().any(|s| s.is_empty()) {
        return Err(HandlerError::InvalidConfig(format!(
            "invalid JSON pointer/path '{pointer}'"
        )));
    }

    let mut cur = root;
    for seg in &segments[..segments.len() - 1] {
        if !cur.is_object() {
            *cur = serde_json::json!({});
        }
        let obj = cur.as_object_mut().expect("object");
        cur = obj
            .entry(seg.clone())
            .or_insert_with(|| serde_json::json!({}));
    }
    if !cur.is_object() {
        *cur = serde_json::json!({});
    }
    let last = segments.last().unwrap().clone();
    cur.as_object_mut().expect("object").insert(last, value);
    Ok(())
}

/// Reads the applied handler manifest inside `game_dir/.osf_backup/`, if any.
pub fn read_applied_handler_manifest(game_dir: &Path) -> Option<HandlerManifest> {
    let path = ensure_path_within_root(
        game_dir,
        &Path::new(BACKUP_DIR_NAME).join(HANDLER_MANIFEST_FILE),
    )
    .ok()?;
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Restores modified files from `.osf_backup/.osf_handler_files/`, removes newly created
/// handler files and empty directories, and deletes the handler manifest.
pub fn rollback_handler_manifest(game_dir: &Path) -> Result<Vec<PathBuf>, HandlerError> {
    let _backup_dir = ensure_path_within_root(game_dir, Path::new(BACKUP_DIR_NAME))?;
    let manifest_path =
        ensure_path_within_root(game_dir, &Path::new(BACKUP_DIR_NAME).join(HANDLER_MANIFEST_FILE))?;
    if !manifest_path.is_file() {
        return Ok(Vec::new());
    }

    let manifest: HandlerManifest =
        serde_json::from_slice(&fs::read(&manifest_path)?).map_err(|e| {
            HandlerError::InvalidJson {
                path: manifest_path.clone(),
                message: e.to_string(),
            }
        })?;

    let handler_backup_dir =
        ensure_path_within_root(game_dir, &Path::new(BACKUP_DIR_NAME).join(HANDLER_BACKUP_SUBDIR))?;
    let mut restored_or_removed = Vec::new();

    for rel in &manifest.created_files {
        let rel_str = rel.to_string_lossy();
        let (_, target) = resolve_safe_dest(game_dir, &rel_str)?;
        if target.is_file() {
            fs::remove_file(&target)?;
            restored_or_removed.push(target);
        }
    }

    for rel in &manifest.modified_files {
        let rel_str = rel.to_string_lossy();
        let (clean_rel, target) = resolve_safe_dest(game_dir, &rel_str)?;
        if handler_backup_dir.is_dir() {
            let backup_src = ensure_path_within_root(&handler_backup_dir, &clean_rel)?;
            if backup_src.is_file() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::copy(&backup_src, &target)?;
                restored_or_removed.push(target);
            }
        }
    }

    // Remove created directories deepest-first (only if empty so user files are never deleted)
    let mut dirs = manifest.created_dirs.clone();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for rel in dirs {
        let rel_str = rel.to_string_lossy();
        if let Ok((_, full_dir)) = resolve_safe_dest(game_dir, &rel_str) {
            let _ = fs::remove_dir(&full_dir);
        }
    }

    let _ = fs::remove_file(&manifest_path);
    if handler_backup_dir.is_dir() {
        let _ = fs::remove_dir_all(&handler_backup_dir);
    }
    let handler_template_dir = ensure_path_within_root(
        game_dir,
        &Path::new(BACKUP_DIR_NAME).join(HANDLER_TEMPLATE_SUBDIR),
    )?;
    if handler_template_dir.is_dir() {
        let _ = fs::remove_dir_all(&handler_template_dir);
    }

    Ok(restored_or_removed)
}

#[derive(Debug, Clone)]
pub struct ResolvedCompanionCommand {
    pub exe: PathBuf,
    pub args: Vec<String>,
    pub working_dir: PathBuf,
    pub kill_on_game_exit: bool,
    pub hide_window: bool,
    pub startup_delay_ms: u64,
}

pub struct RunningCompanion {
    pub exe: PathBuf,
    pub kill_on_game_exit: bool,
    pub child: std::process::Child,
}

pub fn resolve_companion_commands(
    game_dir: &Path,
    companions: &[HandlerCompanionProcess],
    is_host: bool,
    vars: &HandlerTemplateVars,
) -> Result<Vec<ResolvedCompanionCommand>, HandlerError> {
    if !game_dir.is_dir() {
        return Err(HandlerError::MissingGameDir(game_dir.to_path_buf()));
    }
    let mut cmds = Vec::new();
    for cp in companions {
        if cp.host_only && !is_host {
            continue;
        }
        let (_, exe_full) = resolve_safe_dest(game_dir, &cp.exe)?;
        if !exe_full.is_file() {
            return Err(HandlerError::MissingSourceFile(exe_full));
        }
        let working_dir = match cp
            .working_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(wd) => resolve_safe_dest_dir(game_dir, wd)?.1,
            None => exe_full.parent().unwrap_or(game_dir).to_path_buf(),
        };
        let args = cp
            .args
            .iter()
            .map(|a| substitute_tokens(a, vars))
            .collect();
        cmds.push(ResolvedCompanionCommand {
            exe: exe_full,
            args,
            working_dir,
            kill_on_game_exit: cp.kill_on_game_exit,
            hide_window: cp.hide_window,
            startup_delay_ms: cp.startup_delay_ms.min(MAX_COMPANION_STARTUP_DELAY_MS),
        });
    }
    Ok(cmds)
}

pub fn spawn_companion_processes(
    commands: &[ResolvedCompanionCommand],
) -> Result<Vec<RunningCompanion>, HandlerError> {
    let mut running = Vec::with_capacity(commands.len());
    for cmd_cfg in commands {
        let mut cmd = std::process::Command::new(&cmd_cfg.exe);
        cmd.args(&cmd_cfg.args)
            .current_dir(&cmd_cfg.working_dir)
            .stdin(std::process::Stdio::null());
        #[cfg(target_os = "windows")]
        if cmd_cfg.hide_window {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.spawn() {
            Ok(child) => {
                running.push(RunningCompanion {
                    exe: cmd_cfg.exe.clone(),
                    kill_on_game_exit: cmd_cfg.kill_on_game_exit,
                    child,
                });
                if cmd_cfg.startup_delay_ms > 0 {
                    std::thread::sleep(std::time::Duration::from_millis(cmd_cfg.startup_delay_ms));
                }
            }
            Err(err) => {
                let _ = terminate_companions(&mut running);
                return Err(HandlerError::Io(err));
            }
        }
    }
    Ok(running)
}

pub fn terminate_companions(running: &mut Vec<RunningCompanion>) -> usize {
    let mut terminated = 0usize;
    for mut comp in running.drain(..) {
        if comp.kill_on_game_exit {
            if let Ok(None) = comp.child.try_wait() {
                let _ = comp.child.kill();
            }
            let _ = comp.child.wait();
            terminated += 1;
        }
    }
    terminated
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
        let dir = std::env::temp_dir().join(format!("osf_handler_test_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rejects_path_traversal_absolute_drive_and_protected_targets() {
        for bad in [
            "",
            "../evil.dll",
            "sub/../../escape.txt",
            "sub\\..\\..\\escape.txt",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:\\Windows\\win.ini",
            "D:relative.dll",
            "bad\0name.txt",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let game_dir = make_temp_dir("protected");
        assert!(resolve_safe_dest(&game_dir, ".osf_backup/hijack.json").is_err());
        assert!(resolve_safe_dest(&game_dir, "steam_api64.dll").is_err());
        assert!(resolve_safe_dest(&game_dir, "bin/libsteam_api.so").is_err());
        assert!(resolve_safe_dest(&game_dir, "openspacefix.ini").is_err());
        assert!(resolve_safe_dest(&game_dir, "BepInEx/plugins/lan_fix.dll").is_ok());

        let _ = fs::remove_dir_all(&game_dir);
    }

    #[test]
    fn apply_handler_copies_files_tweaks_configs_and_rolls_back_cleanly() {
        let root = make_temp_dir("roundtrip");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(handlers_dir.join("files")).unwrap();
        fs::create_dir_all(game_dir.join("config")).unwrap();

        // Pre-existing game files that the handler will tweak / overwrite
        let orig_ini = "[Network]\nUseLan=false\nPort=7777\n";
        let orig_json = "{\n  \"multiplayer\": {\n    \"relay\": false\n  }\n}\n";
        let orig_txt = "SERVER=official.example.com\n";
        let orig_mod = b"ORIGINAL_GAME_FILE";
        fs::write(game_dir.join("config/game.ini"), orig_ini).unwrap();
        fs::write(game_dir.join("config/settings.json"), orig_json).unwrap();
        fs::write(game_dir.join("config/hosts.txt"), orig_txt).unwrap();
        fs::write(game_dir.join("existing.dat"), orig_mod).unwrap();

        // User-supplied local mod files inside handlers/files/
        fs::write(handlers_dir.join("files/lan_plugin.dll"), b"USER_PLUGIN_BYTES").unwrap();
        fs::write(handlers_dir.join("files/existing.dat"), b"PATCHED_GAME_FILE").unwrap();

        let handler_json = r#"{
            "schema_version": 1,
            "app_id": 1966720,
            "name": "Local Co-op Mod Recipe",
            "description": "Copies user-provided LAN plugin and enables LAN mode.",
            "networking": {
                "mode": "steam_sdr",
                "tunnel_appid": 480,
                "experimental": true
            },
            "copy_files": [
                { "source": "files/lan_plugin.dll", "dest": "plugins/lan_plugin.dll" },
                { "source": "files/existing.dat", "dest": "existing.dat", "overwrite": true }
            ],
            "config_tweaks": [
                { "file": "config/game.ini", "format": "ini", "section": "Network", "key": "UseLan", "value": "true" },
                { "file": "config/settings.json", "format": "json", "json_pointer": "/multiplayer/relay", "value": true },
                { "file": "config/hosts.txt", "format": "text", "replace": "official.example.com", "with": "127.0.0.1", "append_line": "LAN_MODE=1" }
            ],
            "launch": {
                "exe": "game.exe",
                "args": ["-lan", "-nosteam"]
            }
        }"#;
        let handler_path = handlers_dir.join("1966720.json");
        fs::write(&handler_path, handler_json).unwrap();

        let loaded = load_handler(&handler_path).expect("loads handler");
        assert_eq!(loaded.sha256.len(), 64);

        let plan = preview_handler_plan(&loaded, &game_dir).expect("previews plan");
        assert_eq!(plan.file_copies.len(), 2);
        assert!(!plan.file_copies[0].will_overwrite);
        assert!(plan.file_copies[1].will_overwrite);
        assert_eq!(plan.config_tweaks.len(), 3);
        assert!(!plan.format_audit_lines().is_empty());

        let mut cfg = OsfConfig::default();
        let mut exp = false;
        apply_handler_networking_defaults(&loaded.handler, &mut cfg, &mut exp).unwrap();
        assert_eq!(cfg.mode, NetworkingMode::SteamSdr);
        assert_eq!(cfg.tunnel_app_id, 480);
        assert!(exp);
        assert_eq!(cfg.auto_invite_delay_ms, 0);
        assert_eq!(cfg.auto_invite_retry_cooldown_ms, 0);
        assert_eq!(cfg.auto_invite_max_retries, 0);

        let mut handler_with_timing = loaded.handler.clone();
        handler_with_timing.networking = Some(HandlerNetworking {
            auto_invite_delay_ms: Some(99_000),
            auto_invite_retry_cooldown_ms: Some(5_000),
            auto_invite_max_retries: Some(99),
            ..Default::default()
        });
        apply_handler_networking_defaults(&handler_with_timing, &mut cfg, &mut exp).unwrap();
        assert_eq!(cfg.auto_invite_delay_ms, MAX_AUTO_INVITE_DELAY_MS);
        assert_eq!(cfg.auto_invite_retry_cooldown_ms, 5_000);
        assert_eq!(cfg.auto_invite_max_retries, MAX_AUTO_INVITE_MAX_RETRIES);
        let loaded_timing = LoadedHandler {
            handler: handler_with_timing,
            ..loaded.clone()
        };
        let timing_plan = preview_handler_plan(&loaded_timing, &game_dir).unwrap();
        assert!(timing_plan
            .networking_summary
            .iter()
            .any(|s| s == "auto_invite_delay_ms=60000"));
        assert!(timing_plan
            .networking_summary
            .iter()
            .any(|s| s == "auto_invite_retry_cooldown_ms=5000"));
        assert!(timing_plan
            .networking_summary
            .iter()
            .any(|s| s == "auto_invite_max_retries=10"));

        let outcome = apply_handler(&loaded, &game_dir).expect("applies handler");
        assert_eq!(outcome.copied_files.len(), 2);
        assert_eq!(outcome.tweaked_files.len(), 3);
        assert_eq!(outcome.launch_args, vec!["-lan", "-nosteam"]);

        assert_eq!(
            fs::read(game_dir.join("plugins/lan_plugin.dll")).unwrap(),
            b"USER_PLUGIN_BYTES"
        );
        assert_eq!(
            fs::read(game_dir.join("existing.dat")).unwrap(),
            b"PATCHED_GAME_FILE"
        );
        assert!(fs::read_to_string(game_dir.join("config/game.ini"))
            .unwrap()
            .contains("UseLan=true"));
        assert!(fs::read_to_string(game_dir.join("config/settings.json"))
            .unwrap()
            .contains("\"relay\": true"));
        let txt_after = fs::read_to_string(game_dir.join("config/hosts.txt")).unwrap();
        assert!(txt_after.contains("127.0.0.1"));
        assert!(txt_after.contains("LAN_MODE=1"));

        // Rollback restores modified files and deletes created files + empty created dirs
        let rolled = rollback_handler_manifest(&game_dir).expect("rollback succeeds");
        assert!(!rolled.is_empty());
        assert!(!game_dir.join("plugins/lan_plugin.dll").exists());
        assert!(!game_dir.join("plugins").exists());
        assert_eq!(fs::read(game_dir.join("existing.dat")).unwrap(), orig_mod);
        assert_eq!(
            fs::read_to_string(game_dir.join("config/game.ini")).unwrap(),
            orig_ini
        );
        assert_eq!(
            fs::read_to_string(game_dir.join("config/settings.json")).unwrap(),
            orig_json
        );
        assert_eq!(
            fs::read_to_string(game_dir.join("config/hosts.txt")).unwrap(),
            orig_txt
        );
        assert!(read_applied_handler_manifest(&game_dir).is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn repatching_handler_preserves_original_backup_and_overwrite_false_skips() {
        let root = make_temp_dir("repatch_preserve");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(handlers_dir.join("files")).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        fs::write(game_dir.join("keep.cfg"), "ORIGINAL_KEEP").unwrap();
        fs::write(game_dir.join("tweaked.ini"), "[Net]\nLan=0\n").unwrap();
        fs::write(handlers_dir.join("files/keep.cfg"), "SHOULD_NOT_OVERWRITE").unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "copy_files": [{ "source": "files/keep.cfg", "dest": "keep.cfg", "overwrite": false }],
                "config_tweaks": [{ "file": "tweaked.ini", "format": "ini", "section": "Net", "key": "Lan", "value": "1" }]
            }"#,
        )
        .unwrap();
        let loaded1 = load_handler(&handler_path).unwrap();
        let plan1 = preview_handler_plan(&loaded1, &game_dir).unwrap();
        assert!(plan1.file_copies[0].skipped_exists);
        apply_handler(&loaded1, &game_dir).unwrap();
        assert_eq!(fs::read_to_string(game_dir.join("keep.cfg")).unwrap(), "ORIGINAL_KEEP");
        assert!(fs::read_to_string(game_dir.join("tweaked.ini"))
            .unwrap()
            .contains("Lan=1"));

        // Re-patch with Lan=2 without unpatching first
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "copy_files": [{ "source": "files/keep.cfg", "dest": "keep.cfg", "overwrite": false }],
                "config_tweaks": [{ "file": "tweaked.ini", "format": "ini", "section": "Net", "key": "Lan", "value": "2" }]
            }"#,
        )
        .unwrap();
        let loaded2 = load_handler(&handler_path).unwrap();
        apply_handler(&loaded2, &game_dir).unwrap();
        assert!(fs::read_to_string(game_dir.join("tweaked.ini"))
            .unwrap()
            .contains("Lan=2"));

        // Rollback must restore ORIGINAL Lan=0 (not intermediate Lan=1) and leave keep.cfg untouched
        rollback_handler_manifest(&game_dir).unwrap();
        assert_eq!(
            fs::read_to_string(game_dir.join("tweaked.ini")).unwrap(),
            "[Net]\nLan=0\n"
        );
        assert_eq!(
            fs::read_to_string(game_dir.join("keep.cfg")).unwrap(),
            "ORIGINAL_KEEP"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_preserves_user_files_in_handler_created_dirs_and_creates_new_configs() {
        let root = make_temp_dir("created_dirs_user_save");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "config_tweaks": [
                    { "file": "newdir/auto.ini", "format": "ini", "key": "TopKey", "value": "1" },
                    { "file": "newdir/auto.ini", "format": "ini", "section": "Net", "key": "Port", "value": 7777 },
                    { "file": "newdir/cfg.json", "format": "json", "json_pointer": "net.lan.enabled", "value": true },
                    { "file": "newdir/cfg.json", "format": "json", "json_pointer": "/a~1b/c~0d", "value": "escaped" },
                    { "file": "newdir/flags.txt", "format": "text", "append_line": "-lan" },
                    { "file": "newdir/flags.txt", "format": "text", "append_line": "-lan" }
                ]
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&handler_path).unwrap();
        apply_handler(&loaded, &game_dir).unwrap();

        let auto_ini = fs::read_to_string(game_dir.join("newdir/auto.ini")).unwrap();
        assert!(auto_ini.contains("TopKey=1"));
        assert!(auto_ini.contains("[Net]\nPort=7777"));

        let cfg_json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(game_dir.join("newdir/cfg.json")).unwrap())
                .unwrap();
        assert_eq!(cfg_json["net"]["lan"]["enabled"], true);
        assert_eq!(cfg_json["a/b"]["c~d"], "escaped");

        let flags_txt = fs::read_to_string(game_dir.join("newdir/flags.txt")).unwrap();
        assert_eq!(flags_txt.matches("-lan").count(), 1);

        // User creates a save file inside the handler-created directory
        fs::write(game_dir.join("newdir/user_save.dat"), b"SAVE_DATA").unwrap();

        rollback_handler_manifest(&game_dir).unwrap();
        assert!(!game_dir.join("newdir/auto.ini").exists());
        assert!(!game_dir.join("newdir/cfg.json").exists());
        assert!(!game_dir.join("newdir/flags.txt").exists());
        assert!(game_dir.join("newdir").is_dir());
        assert_eq!(fs::read(game_dir.join("newdir/user_save.dat")).unwrap(), b"SAVE_DATA");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_handler_configs_and_missing_sources_fail_without_mutating_disk() {
        let root = make_temp_dir("invalid_configs");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        assert_eq!(discover_handler_in_dir(&handlers_dir, 0), None);
        assert_eq!(discover_handler_in_dir(&handlers_dir, 480), None);

        let bad_cases = [
            r#"{"networking":{"mode":"telepathy"}}"#,
            r#"{"config_tweaks":[{"file":"a.ini","format":"ini","value":"1"}]}"#,
            r#"{"config_tweaks":[{"file":"a.ini","format":"ini","key":"k"}]}"#,
            r#"{"config_tweaks":[{"file":"a.json","format":"json","value":1}]}"#,
            r#"{"config_tweaks":[{"file":"a.json","format":"json","json_pointer":"/x"}]}"#,
            r#"{"config_tweaks":[{"file":"a.txt","format":"text"}]}"#,
            r#"{"copy_files":[{"source":"missing.bin","dest":"missing.bin"}]}"#,
        ];

        for (idx, raw) in bad_cases.iter().enumerate() {
            let p = handlers_dir.join(format!("bad_{idx}.json"));
            fs::write(&p, raw).unwrap();
            let loaded = load_handler(&p).unwrap();
            assert!(
                preview_handler_plan(&loaded, &game_dir).is_err(),
                "expected preview failure for case {idx}: {raw}"
            );
            assert!(
                apply_handler(&loaded, &game_dir).is_err(),
                "expected apply failure for case {idx}: {raw}"
            );
            assert!(!game_dir.join(BACKUP_DIR_NAME).exists());
        }

        let found_path = handlers_dir.join("480.json");
        fs::write(&found_path, "{}").unwrap();
        assert_eq!(discover_handler_in_dir(&handlers_dir, 480), Some(found_path));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_dirs_copies_nested_tree_and_root_merge_and_rolls_back_cleanly() {
        let root = make_temp_dir("copy_dirs");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(handlers_dir.join("bepinex_pack/BepInEx/plugins")).unwrap();
        fs::create_dir_all(handlers_dir.join("bepinex_pack/BepInEx/config")).unwrap();
        fs::create_dir_all(handlers_dir.join("overlay_root/sub")).unwrap();
        fs::create_dir_all(game_dir.join("BepInEx/config")).unwrap();

        fs::write(
            handlers_dir.join("bepinex_pack/winhttp.dll"),
            b"BEPINEX_PROXY",
        )
        .unwrap();
        fs::write(
            handlers_dir.join("bepinex_pack/BepInEx/plugins/PhotonLan.dll"),
            b"PHOTON_PLUGIN",
        )
        .unwrap();
        fs::write(
            handlers_dir.join("bepinex_pack/BepInEx/config/keep.cfg"),
            b"SHOULD_SKIP",
        )
        .unwrap();
        fs::write(
            handlers_dir.join("overlay_root/sub/extra.txt"),
            b"EXTRA_DATA",
        )
        .unwrap();

        // Pre-existing config with overwrite=false must stay untouched
        fs::write(game_dir.join("BepInEx/config/keep.cfg"), b"ORIGINAL_KEEP").unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "name": "BepInEx Pack Handler",
                "copy_dirs": [
                    { "source": "bepinex_pack", "dest": ".", "overwrite": false },
                    { "source": "overlay_root", "dest": "mods", "overwrite": true }
                ],
                "config_tweaks": [
                    { "file": "BepInEx/config/photon.ini", "format": "ini", "section": "Server", "key": "Enabled", "value": true }
                ]
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&handler_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert_eq!(plan.dir_copies.len(), 2);
        assert_eq!(plan.dir_copies[0].file_count, 3);
        assert_eq!(plan.dir_copies[0].skipped_count, 1);
        assert!(plan
            .format_audit_lines()
            .iter()
            .any(|l| l.contains("[DIR]")));

        let out = apply_handler(&loaded, &game_dir).unwrap();
        assert_eq!(out.copied_dir_files.len(), 3);
        assert_eq!(
            fs::read(game_dir.join("winhttp.dll")).unwrap(),
            b"BEPINEX_PROXY"
        );
        assert_eq!(
            fs::read(game_dir.join("BepInEx/plugins/PhotonLan.dll")).unwrap(),
            b"PHOTON_PLUGIN"
        );
        assert_eq!(
            fs::read(game_dir.join("BepInEx/config/keep.cfg")).unwrap(),
            b"ORIGINAL_KEEP"
        );
        assert_eq!(
            fs::read(game_dir.join("mods/sub/extra.txt")).unwrap(),
            b"EXTRA_DATA"
        );

        // User adds a save/log file inside a copied folder
        fs::write(game_dir.join("mods/user_notes.txt"), b"KEEP_ME").unwrap();

        // Protected files inside copy_dirs source must be rejected cleanly
        let bad_dir = handlers_dir.join("bad_pack");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("steam_api64.dll"), b"HIJACK").unwrap();
        let bad_json = handlers_dir.join("bad.json");
        fs::write(
            &bad_json,
            r#"{"copy_dirs":[{"source":"bad_pack","dest":"."}]}"#,
        )
        .unwrap();
        assert!(preview_handler_plan(&load_handler(&bad_json).unwrap(), &game_dir).is_err());

        // Rollback removes handler files/empty dirs and leaves pre-existing + user files intact
        rollback_handler_manifest(&game_dir).unwrap();
        assert!(!game_dir.join("winhttp.dll").exists());
        assert!(!game_dir.join("BepInEx/plugins/PhotonLan.dll").exists());
        assert!(!game_dir.join("BepInEx/config/photon.ini").exists());
        assert!(!game_dir.join("mods/sub/extra.txt").exists());
        assert_eq!(
            fs::read(game_dir.join("BepInEx/config/keep.cfg")).unwrap(),
            b"ORIGINAL_KEEP"
        );
        assert_eq!(
            fs::read(game_dir.join("mods/user_notes.txt")).unwrap(),
            b"KEEP_ME"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn copy_dirs_rejects_symlinks_inside_source_tree() {
        let root = make_temp_dir("copy_dirs_symlink");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        let pack_dir = handlers_dir.join("pack");
        fs::create_dir_all(&pack_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();
        let outside = root.join("secret.txt");
        fs::write(&outside, b"SECRET").unwrap();

        let link_path = pack_dir.join("escape.txt");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&outside, &link_path);
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&outside, &link_path);

        if let Err(err) = linked {
            // Non-admin Windows without Developer Mode cannot create symlinks; skip safely.
            if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314)
            {
                let _ = fs::remove_dir_all(&root);
                return;
            }
            panic!("unexpected symlink error: {err}");
        }

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{"copy_dirs":[{"source":"pack","dest":"mods"}]}"#,
        )
        .unwrap();
        let loaded = load_handler(&handler_path).unwrap();
        assert!(matches!(
            preview_handler_plan(&loaded, &game_dir),
            Err(HandlerError::SymlinkNotAllowed(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dynamic_vlan_tokens_substitute_in_ini_json_text_and_refresh_on_new_ips_then_rollback() {
        let root = make_temp_dir("vlan_tokens");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        let orig_yml = "MasterIP: 127.0.0.1\nLocalBind: 0.0.0.0\n";
        let orig_ini = "[Net]\nBind=0.0.0.0\n";
        let orig_json = "{\"server\":{\"host\":\"127.0.0.1\",\"endpoints\":[\"127.0.0.1:5055\"]}}";
        fs::write(game_dir.join("config.yml"), orig_yml).unwrap();
        fs::write(game_dir.join("net.ini"), orig_ini).unwrap();
        fs::write(game_dir.join("net.json"), orig_json).unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "name": "Photon VLAN Handler",
                "config_tweaks": [
                    { "file": "config.yml", "format": "text", "replace": "127.0.0.1", "with": "{{HOST_VLAN_IP}}" },
                    { "file": "config.yml", "format": "text", "replace": "0.0.0.0", "with": "{{LOCAL_VLAN_IP}}" },
                    { "file": "net.ini", "format": "ini", "section": "Net", "key": "Bind", "value": "{{LOCAL_VLAN_IP}}" },
                    { "file": "net.json", "format": "json", "json_pointer": "/server/host", "value": "{{HOST_VLAN_IP}}" },
                    { "file": "net.json", "format": "json", "json_pointer": "/server/endpoints", "value": ["{{HOST_VLAN_IP}}:5055", "{{LOCAL_VLAN_IP}}:5056"] }
                ]
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&handler_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert!(plan.uses_dynamic_vlan_tokens);

        let vars1 = HandlerTemplateVars {
            local_vlan_ip: Some("10.66.0.10".to_string()),
            host_vlan_ip: Some("10.66.0.2".to_string()),
            player_name: None,
        };
        apply_handler_with_vars(&loaded, &game_dir, &vars1).unwrap();
        let yml1 = fs::read_to_string(game_dir.join("config.yml")).unwrap();
        assert!(yml1.contains("MasterIP: 10.66.0.2"));
        assert!(yml1.contains("LocalBind: 10.66.0.10"));
        assert!(fs::read_to_string(game_dir.join("net.ini"))
            .unwrap()
            .contains("Bind=10.66.0.10"));
        let json1: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(game_dir.join("net.json")).unwrap()).unwrap();
        assert_eq!(json1["server"]["host"], "10.66.0.2");
        assert_eq!(json1["server"]["endpoints"][0], "10.66.0.2:5055");
        assert_eq!(json1["server"]["endpoints"][1], "10.66.0.10:5056");

        // Switch VLAN room -> refresh updates all files cleanly from baseline templates
        let vars2 = HandlerTemplateVars {
            local_vlan_ip: Some("10.69.42.15".to_string()),
            host_vlan_ip: Some("10.69.42.3".to_string()),
            player_name: None,
        };
        let refreshed = refresh_dynamic_handler_tweaks(&game_dir, &vars2).unwrap();
        assert_eq!(refreshed.len(), 3);
        let yml2 = fs::read_to_string(game_dir.join("config.yml")).unwrap();
        assert!(yml2.contains("MasterIP: 10.69.42.3"));
        assert!(yml2.contains("LocalBind: 10.69.42.15"));
        let json2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(game_dir.join("net.json")).unwrap()).unwrap();
        assert_eq!(json2["server"]["host"], "10.69.42.3");
        assert_eq!(json2["server"]["endpoints"][1], "10.69.42.15:5056");

        // Rollback restores original pre-patch files and cleans templates
        rollback_handler_manifest(&game_dir).unwrap();
        assert_eq!(fs::read_to_string(game_dir.join("config.yml")).unwrap(), orig_yml);
        assert_eq!(fs::read_to_string(game_dir.join("net.ini")).unwrap(), orig_ini);
        assert_eq!(fs::read_to_string(game_dir.join("net.json")).unwrap(), orig_json);
        assert!(!game_dir
            .join(BACKUP_DIR_NAME)
            .join(HANDLER_TEMPLATE_SUBDIR)
            .exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn companion_processes_validate_paths_filter_host_only_and_manage_lifecycle() {
        let root = make_temp_dir("companions");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(game_dir.join("tools")).unwrap();

        // Reject path traversal & protected filenames in preview
        let bad = handlers_dir.join("bad_comp.json");
        fs::write(
            &bad,
            r#"{"companion_processes":[{"exe":"../evil.exe"}]}"#,
        )
        .unwrap();
        assert!(preview_handler_plan(&load_handler(&bad).unwrap(), &game_dir).is_err());

        fs::write(
            &bad,
            r#"{"companion_processes":[{"exe":"steam_api64.dll"}]}"#,
        )
        .unwrap();
        assert!(preview_handler_plan(&load_handler(&bad).unwrap(), &game_dir).is_err());

        // Copy current test executable as a dummy companion binary inside game_dir/tools/
        let self_exe = std::env::current_exe().unwrap();
        let ext = if cfg!(target_os = "windows") { "exe" } else { "bin" };
        let comp_host_rel = format!("tools/comp_host.{ext}");
        let comp_all_rel = format!("tools/comp_all.{ext}");
        fs::copy(&self_exe, game_dir.join(&comp_host_rel)).unwrap();
        fs::copy(&self_exe, game_dir.join(&comp_all_rel)).unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            format!(
                r#"{{
                    "app_id": 480,
                    "companion_processes": [
                        {{ "exe": "{comp_host_rel}", "args": ["--help", "{{{{LOCAL_VLAN_IP}}}}"], "working_dir": "tools", "host_only": true, "kill_on_game_exit": true }},
                        {{ "exe": "{comp_all_rel}", "args": ["--list"], "host_only": false, "kill_on_game_exit": true }}
                    ]
                }}"#
            ),
        )
        .unwrap();
        let loaded = load_handler(&handler_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert_eq!(plan.companion_processes.len(), 2);
        assert!(plan
            .format_audit_lines()
            .iter()
            .any(|l| l.contains("[PROC]")));

        let outcome = apply_handler(&loaded, &game_dir).unwrap();
        assert_eq!(outcome.companion_processes.len(), 2);

        let vars = HandlerTemplateVars {
            local_vlan_ip: Some("10.66.0.9".to_string()),
            host_vlan_ip: Some("10.66.0.2".to_string()),
            player_name: None,
        };
        let guest_cmds = resolve_companion_commands(
            &game_dir,
            &outcome.companion_processes,
            false,
            &vars,
        )
        .unwrap();
        assert_eq!(guest_cmds.len(), 1);
        assert_eq!(guest_cmds[0].args, vec!["--list"]);

        let host_cmds = resolve_companion_commands(
            &game_dir,
            &outcome.companion_processes,
            true,
            &vars,
        )
        .unwrap();
        assert_eq!(host_cmds.len(), 2);
        assert_eq!(host_cmds[0].args, vec!["--help", "10.66.0.9"]);
        assert_eq!(host_cmds[0].working_dir, game_dir.join("tools"));

        let mut running = spawn_companion_processes(&host_cmds).unwrap();
        assert_eq!(running.len(), 2);
        let killed = terminate_companions(&mut running);
        assert_eq!(killed, 2);
        assert!(running.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn launch_args_token_substitution_and_dynamic_token_detection() {
        let root = make_temp_dir("launch_args_tokens");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "launch": {
                    "args": ["-connect", "{{HOST_VLAN_IP}}:7777", "-bind={{LOCAL_VLAN_IP}}"]
                }
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&handler_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert!(plan.uses_dynamic_vlan_tokens);
        assert!(args_use_dynamic_tokens(&plan.launch_args));
        assert!(!args_use_dynamic_tokens(&["-windowed".to_string()]));

        let vars = HandlerTemplateVars {
            local_vlan_ip: Some("10.66.0.12".to_string()),
            host_vlan_ip: Some("10.66.0.2".to_string()),
            player_name: None,
        };
        assert_eq!(
            resolve_launch_args(&plan.launch_args, &vars),
            vec!["-connect", "10.66.0.2:7777", "-bind=10.66.0.12"]
        );
        // Missing host IP leaves {{HOST_VLAN_IP}} untouched while substituting local IP
        let partial_vars = HandlerTemplateVars {
            local_vlan_ip: Some("10.66.0.12".to_string()),
            host_vlan_ip: None,
            player_name: None,
        };
        assert_eq!(
            resolve_launch_args(&plan.launch_args, &partial_vars),
            vec!["-connect", "{{HOST_VLAN_IP}}:7777", "-bind=10.66.0.12"]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wine_dll_overrides_validates_auto_detects_proxies_and_formats_env() {
        let root = make_temp_dir("wine_overrides");
        let handlers_dir = root.join("handlers");
        let game_dir = root.join("game");
        fs::create_dir_all(handlers_dir.join("files")).unwrap();
        fs::create_dir_all(handlers_dir.join("pack/plugins")).unwrap();
        fs::create_dir_all(&game_dir).unwrap();

        fs::write(handlers_dir.join("files/dinput8.dll"), b"DINPUT8").unwrap();
        fs::write(handlers_dir.join("files/version.dll"), b"VERSION").unwrap();
        fs::write(handlers_dir.join("pack/winhttp.dll"), b"WINHTTP").unwrap();
        fs::write(handlers_dir.join("pack/plugins/custom.dll"), b"MOD").unwrap();

        // Explicit override for version.dll should take precedence over auto-detected n,b
        let handler_path = handlers_dir.join("480.json");
        fs::write(
            &handler_path,
            r#"{
                "app_id": 480,
                "wine_dll_overrides": ["winmm.dll", "VERSION=native,builtin", "dbghelp="],
                "copy_files": [
                    { "source": "files/dinput8.dll", "dest": "dinput8.dll" },
                    { "source": "files/version.dll", "dest": "version.dll" }
                ],
                "copy_dirs": [
                    { "source": "pack", "dest": "." }
                ]
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&handler_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert_eq!(
            plan.wine_dll_overrides,
            vec![
                "winmm=n,b",
                "version=native,builtin",
                "dbghelp=",
                "dinput8=n,b",
                "winhttp=n,b",
            ]
        );
        assert!(plan
            .format_audit_lines()
            .iter()
            .any(|l| l.contains("[WINE]") && l.contains("winhttp=n,b")));

        let out = apply_handler(&loaded, &game_dir).unwrap();
        assert_eq!(out.wine_dll_overrides, plan.wine_dll_overrides);

        let effective = effective_wine_dll_overrides_for_game(&game_dir);
        let env_str = format_winedlloverrides_env(&effective);
        assert_eq!(
            env_str,
            "steam_api,steam_api64,winmm,dinput8,winhttp=n,b;version=native,builtin;dbghelp="
        );

        // Unpatched / no-override game produces exact backwards-compatible default string
        let empty_game = root.join("empty_game");
        fs::create_dir_all(&empty_game).unwrap();
        assert_eq!(
            format_winedlloverrides_env(&effective_wine_dll_overrides_for_game(&empty_game)),
            "steam_api,steam_api64=n,b"
        );

        // Unsafe / invalid entries must be rejected
        for bad in ["", "winmm;evil=n", "bad name=n", "winhttp=invalid", "foo/bar"] {
            assert!(
                normalize_wine_dll_override(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn active_vlan_state_writes_reads_clears_including_flatpak_paths() {
        let root = make_temp_dir("active_vlan_state");
        let home = root.join("home");
        let xdg = root.join("xdg_cfg");
        let flatpak_heroic = home.join(".var/app/com.heroicgameslauncher.hgl/config/heroic");
        let native_lutris = home.join(".local/share/lutris");
        fs::create_dir_all(&flatpak_heroic).unwrap();
        fs::create_dir_all(&native_lutris).unwrap();

        let paths = active_vlan_state_paths_for_home(&home, Some(&xdg));
        assert!(paths.contains(&xdg.join("OpenSpaceFix/active_vlan.json")));
        assert!(paths.contains(&home.join(".config/OpenSpaceFix/active_vlan.json")));
        assert!(paths.contains(&flatpak_heroic.join("openspacefix/active_vlan.json")));
        assert!(paths.contains(&native_lutris.join("openspacefix/active_vlan.json")));
        assert!(!paths.contains(&home.join(".config/heroic/openspacefix/active_vlan.json")));

        let state = ActiveVlanState::new(
            "10.66.0.15".to_string(),
            Some("10.66.0.2".to_string()),
            false,
            Some("ROOM42".to_string()),
        );
        let written = write_active_vlan_state_to_paths(&state, &paths);
        assert_eq!(written, paths.len());

        let loaded = read_active_vlan_state_from_paths(&paths).expect("reads state");
        assert_eq!(loaded.local_vlan_ip, "10.66.0.15");
        assert_eq!(loaded.host_vlan_ip.as_deref(), Some("10.66.0.2"));
        assert!(!loaded.is_host);
        assert_eq!(loaded.room_code.as_deref(), Some("ROOM42"));

        let vars = loaded.to_template_vars();
        assert_eq!(vars.local_vlan_ip.as_deref(), Some("10.66.0.15"));
        assert_eq!(vars.host_vlan_ip.as_deref(), Some("10.66.0.2"));

        // Verify Flatpak path got its copy
        let flatpak_copy = flatpak_heroic.join("openspacefix/active_vlan.json");
        assert!(flatpak_copy.is_file());

        let cleared = clear_active_vlan_state_at_paths(&paths);
        assert_eq!(cleared, paths.len());
        assert!(read_active_vlan_state_from_paths(&paths).is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn plan_handler_rejects_nul_byte_in_launch_and_companion_args() {
        let root = std::env::temp_dir().join(format!(
            "osf_handler_nul_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = root.join("game");
        let h_dir = root.join("handler");
        fs::create_dir_all(&game_dir).unwrap();
        fs::create_dir_all(&h_dir).unwrap();
        fs::write(game_dir.join("server.exe"), b"stub").unwrap();

        let bad_launch = h_dir.join("bad_launch.json");
        fs::write(
            &bad_launch,
            r#"{"app_id": 480, "launch": {"args": ["ok\u0000COMPANION\u0000/bin/sh"]}}"#,
        )
        .unwrap();
        let loaded = load_handler(&bad_launch).unwrap();
        assert!(preview_handler_plan(&loaded, &game_dir).is_err());

        let bad_comp = h_dir.join("bad_comp.json");
        fs::write(
            &bad_comp,
            r#"{"app_id": 480, "companion_processes": [{"exe": "server.exe", "args": ["a\u0000b"]}]}"#,
        )
        .unwrap();
        let loaded2 = load_handler(&bad_comp).unwrap();
        assert!(preview_handler_plan(&loaded2, &game_dir).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sanitize_handler_key_handles_spaces_punctuation_traversal_and_reserved_names() {
        assert_eq!(sanitize_handler_key("Sugar"), Some("Sugar".to_string()));
        assert_eq!(
            sanitize_handler_key("  My Cool Game! (2026) "),
            Some("My_Cool_Game_2026".to_string())
        );
        assert_eq!(
            sanitize_handler_key("game-alpha_2"),
            Some("game-alpha_2".to_string())
        );
        assert_eq!(sanitize_handler_key(""), None);
        assert_eq!(sanitize_handler_key("   "), None);
        assert_eq!(sanitize_handler_key("."), None);
        assert_eq!(sanitize_handler_key(".."), None);
        assert_eq!(sanitize_handler_key("../escape"), None);
        assert_eq!(sanitize_handler_key("a/b"), None);
        assert_eq!(sanitize_handler_key("a\\b"), None);
        assert_eq!(sanitize_handler_key("CON"), None);
        assert_eq!(sanitize_handler_key("nul"), None);
        assert_eq!(sanitize_handler_key("aux"), None);
        assert_eq!(sanitize_handler_key("com1"), None);
        assert_eq!(sanitize_handler_key("LPT9"), None);
    }

    #[test]
    fn discover_handler_for_game_in_dir_respects_priority_order() {
        let root = std::env::temp_dir().join(format!(
            "osf_handler_multikey_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let handlers_dir = root.join("handlers");
        let install_dir = root.join("My Cool Game!");
        fs::create_dir_all(&handlers_dir).unwrap();
        fs::create_dir_all(&install_dir).unwrap();

        let p_folder = handlers_dir.join("my_cool_game.json");
        let p_dir_folder = handlers_dir.join("dir_my_cool_game.json");
        let p_ext = handlers_dir.join("SugarApp.json");
        let p_epic_ext = handlers_dir.join("epic_SugarApp.json");
        let p_appid = handlers_dir.join("1522820.json");

        assert_eq!(
            discover_handler_for_game_in_dir(&handlers_dir, 0, Some("SugarApp"), &install_dir),
            None
        );

        fs::write(&p_folder, b"{}").unwrap();
        assert_eq!(
            discover_handler_for_game_in_dir(&handlers_dir, 0, Some("SugarApp"), &install_dir),
            Some(p_folder)
        );

        fs::write(&p_dir_folder, b"{}").unwrap();
        assert_eq!(
            discover_handler_for_game_in_dir(&handlers_dir, 0, Some("SugarApp"), &install_dir),
            Some(p_dir_folder)
        );

        fs::write(&p_ext, b"{}").unwrap();
        assert_eq!(
            discover_handler_for_game_in_dir(&handlers_dir, 0, Some("SugarApp"), &install_dir),
            Some(p_ext)
        );

        fs::write(&p_epic_ext, b"{}").unwrap();
        assert_eq!(
            discover_handler_for_game_in_dir(&handlers_dir, 0, Some("SugarApp"), &install_dir),
            Some(p_epic_ext)
        );

        fs::write(&p_appid, b"{}").unwrap();
        assert_eq!(
            discover_handler_for_game_in_dir(
                &handlers_dir,
                1522820,
                Some("SugarApp"),
                &install_dir
            ),
            Some(p_appid)
        );

        assert_eq!(
            suggested_handler_filename(1522820, Some("SugarApp"), &install_dir),
            "1522820.json"
        );
        assert_eq!(
            suggested_handler_filename(0, Some("SugarApp"), &install_dir),
            "epic_SugarApp.json"
        );
        assert_eq!(
            suggested_handler_filename(0, None, &install_dir),
            "dir_my_cool_game.json"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_handler_parses_optional_external_id_and_folder_name() {
        let root = std::env::temp_dir().join(format!(
            "osf_handler_ext_meta_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let hpath = root.join("epic_Sugar.json");
        fs::write(
            &hpath,
            r#"{
                "schema_version": 1,
                "external_id": "Sugar",
                "folder_name": "RocketLeague",
                "name": "Rocket League EOS"
            }"#,
        )
        .unwrap();

        let loaded = load_handler(&hpath).unwrap();
        assert_eq!(loaded.handler.app_id, None);
        assert_eq!(loaded.handler.external_id.as_deref(), Some("Sugar"));
        assert_eq!(loaded.handler.folder_name.as_deref(), Some("RocketLeague"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn requires_vlan_infers_and_respects_explicit_override() {
        let root = std::env::temp_dir().join(format!(
            "osf_req_vlan_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let game_dir = root.join("game");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(game_dir.join("server.exe"), b"MZ").unwrap();

        // 1. Plain handler -> requires_vlan == false
        let plain_path = root.join("plain.json");
        fs::write(
            &plain_path,
            r#"{ "schema_version": 1, "name": "Plain" }"#,
        )
        .unwrap();
        let plain_plan = preview_handler_plan(&load_handler(&plain_path).unwrap(), &game_dir).unwrap();
        assert!(!plain_plan.requires_vlan);

        // 2. launch.args with {{HOST_VLAN_IP}} -> inferred true
        let tok_path = root.join("tok.json");
        fs::write(
            &tok_path,
            r#"{
                "schema_version": 1,
                "name": "Tokens",
                "launch": { "args": ["-connect", "{{HOST_VLAN_IP}}"] }
            }"#,
        )
        .unwrap();
        let tok_plan = preview_handler_plan(&load_handler(&tok_path).unwrap(), &game_dir).unwrap();
        assert!(tok_plan.requires_vlan);
        assert!(tok_plan
            .networking_summary
            .iter()
            .any(|s| s == "requires_vlan=true"));

        // 3. host_only companion -> inferred true
        let comp_path = root.join("comp.json");
        fs::write(
            &comp_path,
            r#"{
                "schema_version": 1,
                "name": "HostComp",
                "companion_processes": [{ "exe": "server.exe", "host_only": true }]
            }"#,
        )
        .unwrap();
        let comp_plan = preview_handler_plan(&load_handler(&comp_path).unwrap(), &game_dir).unwrap();
        assert!(comp_plan.requires_vlan);

        // 4. Explicit false overrides inference
        let off_path = root.join("off.json");
        fs::write(
            &off_path,
            r#"{
                "schema_version": 1,
                "name": "ExplicitOff",
                "networking": { "requires_vlan": false },
                "launch": { "args": ["-ip", "{{LOCAL_VLAN_IP}}"] }
            }"#,
        )
        .unwrap();
        let off_plan = preview_handler_plan(&load_handler(&off_path).unwrap(), &game_dir).unwrap();
        assert!(!off_plan.requires_vlan);

        // 5. Explicit true without tokens/companions
        let on_path = root.join("on.json");
        fs::write(
            &on_path,
            r#"{
                "schema_version": 1,
                "name": "ExplicitOn",
                "networking": { "requires_vlan": true }
            }"#,
        )
        .unwrap();
        let on_plan = preview_handler_plan(&load_handler(&on_path).unwrap(), &game_dir).unwrap();
        assert!(on_plan.requires_vlan);

        // 6. Older HandlerManifest JSON lacking requires_vlan still auto-infers
        let old_manifest: HandlerManifest = serde_json::from_str(
            r#"{
                "handler_path": "h.json",
                "handler_sha256": "abc",
                "launch_args": ["-host={{HOST_VLAN_IP}}"]
            }"#,
        )
        .unwrap();
        assert_eq!(old_manifest.requires_vlan, None);
        assert!(manifest_requires_vlan(&old_manifest));

        let explicit_false_manifest = HandlerManifest {
            requires_vlan: Some(false),
            launch_args: vec!["-host={{HOST_VLAN_IP}}".to_string()],
            ..Default::default()
        };
        assert!(!manifest_requires_vlan(&explicit_false_manifest));

        // 7. {{PLAYER_NAME}} alone must NOT trigger requires_vlan
        let player_path = root.join("player_only.json");
        fs::write(
            &player_path,
            r#"{
                "schema_version": 1,
                "name": "PlayerOnly",
                "config_tweaks": [{
                    "file": "user.json",
                    "format": "json",
                    "json_pointer": "/User/UserName",
                    "value": "{{PLAYER_NAME}}"
                }],
                "launch": { "args": ["-name", "{{PLAYER_NAME}}"] }
            }"#,
        )
        .unwrap();
        let player_loaded = load_handler(&player_path).unwrap();
        let player_plan = preview_handler_plan(&player_loaded, &game_dir).unwrap();
        assert!(player_plan.uses_player_name_token);
        assert!(!player_plan.uses_dynamic_vlan_tokens);
        assert!(!player_plan.requires_vlan);

        let p_vars1 = HandlerTemplateVars {
            player_name: Some("Alice".to_string()),
            ..Default::default()
        };
        apply_handler_with_vars(&player_loaded, &game_dir, &p_vars1).unwrap();
        let u1: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(game_dir.join("user.json")).unwrap()).unwrap();
        assert_eq!(u1["User"]["UserName"], "Alice");

        let manifest = read_applied_handler_manifest(&game_dir).unwrap();
        assert!(!manifest_requires_vlan(&manifest));

        let p_vars2 = HandlerTemplateVars {
            player_name: Some("Bob".to_string()),
            ..Default::default()
        };
        refresh_dynamic_handler_tweaks(&game_dir, &p_vars2).unwrap();
        let u2: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(game_dir.join("user.json")).unwrap()).unwrap();
        assert_eq!(u2["User"]["UserName"], "Bob");
        assert_eq!(
            resolve_launch_args(&manifest.launch_args, &p_vars2),
            vec!["-name", "Bob"]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_handler_with_plan_rejects_payload_swapped_after_preview() {
        let root = make_temp_dir("toctou_payload");
        let h_dir = root.join("handler");
        let game_dir = root.join("game");
        fs::create_dir_all(h_dir.join("files")).unwrap();
        fs::create_dir_all(&game_dir).unwrap();
        let payload = h_dir.join("files").join("mod.dll");
        fs::write(&payload, b"good payload").unwrap();
        let h_path = h_dir.join("480.json");
        fs::write(
            &h_path,
            r#"{"copy_files":[{"source":"files/mod.dll","dest":"mods/mod.dll"}]}"#,
        )
        .unwrap();

        let loaded = load_handler(&h_path).unwrap();
        let plan = preview_handler_plan(&loaded, &game_dir).unwrap();
        assert_eq!(plan.file_copies[0].source_sha256.len(), 64);

        // Swap payload after preview
        fs::write(&payload, b"evil payload").unwrap();
        let err = apply_handler_with_plan(&loaded, &game_dir, &HandlerTemplateVars::default(), &plan)
            .unwrap_err();
        assert!(err.to_string().contains("changed between preview and apply"));
        assert!(!game_dir.join("mods").join("mod.dll").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ensure_not_protected_rejects_ads_trailing_dots_and_8_3_aliases() {
        for bad in [
            "steam_api64.dll:stream",
            "mods/file:ads",
            "steam_api64.dll.",
            "steam_api64.dll. ",
            "openspacefix.ini ",
            ".osf_backup./foo.txt",
            "STEAM_~1.DLL",
            "OPENSP~1.INI",
            "LIBSTE~1.SO",
            "OSF_BA~1/manifest.json",
        ] {
            let rel = PathBuf::from(bad);
            assert!(
                ensure_not_protected_game_target(bad, &rel).is_err(),
                "expected protected-target rejection for {bad:?}"
            );
        }
        assert!(ensure_not_protected_game_target("mods/my_mod~1.dll", Path::new("mods/my_mod~1.dll")).is_ok());
        assert!(ensure_not_protected_game_target("config/settings.ini", Path::new("config/settings.ini")).is_ok());
    }

    #[test]
    fn upsert_ini_key_strips_newlines_and_nul_from_player_name_tokens() {
        let updated = upsert_ini_key(
            "[User]\nName=Old\n",
            Some("User"),
            "Name",
            "Alice\r\n[Hijack]\nAdmin=1\0",
        );
        assert_eq!(updated, "[User]\nName=Alice[Hijack]Admin=1\n");
        assert!(!updated.contains("\n[Hijack]"));
        assert!(!updated.contains('\r'));
        assert!(!updated.contains('\0'));

        let sec_inj = upsert_ini_key("", Some("Sec\r\nEvil=1"), "Key\nBad", "Val\0");
        assert_eq!(sec_inj, "[SecEvil=1]\nKeyBad=Val\n");
    }

    #[test]
    fn handler_apply_and_rollback_reject_symlink_or_junction_backup_dir() {
        let root = make_temp_dir("backup_junction");
        let outside = root.join("outside_victim");
        let h_dir = root.join("handler");
        let game_dir = root.join("game");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&h_dir).unwrap();
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(outside.join("keep.txt"), b"victim").unwrap();
        let h_path = h_dir.join("480.json");
        fs::write(
            &h_path,
            r#"{"config_tweaks":[{"file":"settings.ini","format":"ini","section":"S","key":"K","value":"V"}]}"#,
        )
        .unwrap();
        let loaded = load_handler(&h_path).unwrap();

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
            assert!(apply_handler(&loaded, &game_dir).is_err());
            assert!(rollback_handler_manifest(&game_dir).is_err());
            assert!(outside.join("keep.txt").is_file());
            assert!(!outside.join(HANDLER_MANIFEST_FILE).exists());
        }
        let _ = fs::remove_dir_all(&root);
    }
}
