use super::sanitize_dir_path;
use anyhow::{bail, Context, Result};
use osf_core::config::{NetworkingMode, OsfConfig};
use osf_core::game_library::{discover_all_games, LibraryDiscoveryOptions};
use osf_core::handler::{
    apply_handler_with_plan, discover_handler_for_game, load_handler, preview_handler_plan,
    read_active_vlan_state, read_applied_handler_manifest, refresh_dynamic_handler_tweaks,
    resolve_companion_commands, resolve_launch_args, resolve_safe_dest, spawn_companion_processes,
    terminate_companions, HandlerTemplateVars, RunningCompanion,
};
use osf_core::linux_export::{export_to_heroic, export_to_lutris};
use osf_core::patcher::{
    apply_handler_only_patch, apply_patch, detect_launch_exe, find_eos_sdk_libraries,
    find_steam_api_libraries, remove_patch_smart, scan_pre_patch_warnings, set_game_avatar,
    PatchState, SkippedRestoreReason,
};
use osf_core::steam_library::{discover_installed_steam_games, fetch_steam_multiplayer_info};
use osf_core::verify_bridge::{generate_manifest, verify_directory, FileVerdict, GameManifestDb};
use osf_core::wrapper_updater::{all_wrapper_assets, discover_wrapper, sync_wrappers};
use std::collections::HashMap;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[allow(clippy::too_many_arguments)]
pub fn handle_patch(
    game_dir: PathBuf,
    appid: u32,
    name: String,
    mode: String,
    tunnel_appid: u32,
    room: Option<String>,
    player_name: Option<String>,
    steam_id: Option<u64>,
    signal: Option<String>,
    relay: Option<String>,
    auto_accept_invites: bool,
    auto_send_invites: bool,
    auto_invite_delay_ms: u32,
    auto_invite_retry_cooldown_ms: u32,
    auto_invite_max_retries: u32,
    mut experimental: bool,
    wrapper: Option<PathBuf>,
    handler: Option<PathBuf>,
    allow_unverified_handler: bool,
    local_vlan_ip: Option<Ipv4Addr>,
    host_vlan_ip: Option<Ipv4Addr>,
    external_id: Option<String>,
) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let parsed_mode =
        NetworkingMode::parse(&mode).with_context(|| format!("Invalid networking mode '{mode}'"))?;
    let mut cfg = OsfConfig::default();
    cfg.real_app_id = appid;
    cfg.game_name = name;
    cfg.mode = parsed_mode;
    cfg.tunnel_app_id = tunnel_appid;
    cfg.auto_accept_invites = auto_accept_invites;
    cfg.auto_send_invites = auto_send_invites;
    cfg.auto_invite_delay_ms =
        auto_invite_delay_ms.min(osf_core::config::MAX_AUTO_INVITE_DELAY_MS);
    cfg.auto_invite_retry_cooldown_ms =
        auto_invite_retry_cooldown_ms.min(osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
    cfg.auto_invite_max_retries =
        auto_invite_max_retries.min(osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES);
    if let Some(r) = room {
        cfg.room_code = r.trim().to_ascii_uppercase();
    }
    if let Some(pn) = player_name {
        cfg.player_name = pn;
    }
    if let Some(sid) = steam_id {
        cfg.steam_id = sid;
    }
    if let Some(sig) = signal {
        cfg.signaling_server = sig;
    }
    if let Some(rel) = relay {
        cfg.relay_server = rel;
    }

    let resolved_handler_path =
        handler.or_else(|| discover_handler_for_game(appid, external_id.as_deref(), &game_dir));
    let loaded_handler = if let Some(ref hpath) = resolved_handler_path {
        let loaded = load_handler(hpath)?;
        let plan = preview_handler_plan(&loaded, &game_dir)?;

        eprintln!("==================================================================");
        eprintln!("SECURITY WARNING [UNVERIFIED LOCAL HANDLER]");
        eprintln!("OpenSpaceFix does NOT verify or distribute local handlers/mods.");
        eprintln!("Only proceed if you personally wrote or audited these files:");
        for line in plan.format_audit_lines() {
            eprintln!("  {line}");
        }
        eprintln!("==================================================================");

        if !allow_unverified_handler {
            if !io::stdin().is_terminal() {
                bail!(
                    "refusing to apply unverified local handler '{}' without confirmation (re-run interactively or pass --allow-unverified-handler after auditing)",
                    hpath.display()
                );
            }
            eprint!("Type 'yes' to apply this unverified local handler: ");
            let _ = io::stderr().flush();
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            if !answer.trim().eq_ignore_ascii_case("yes") {
                bail!("aborted: unverified local handler was not confirmed");
            }
        }

        // Apply handler networking defaults only where CLI options were left at defaults
        if let Some(ref net) = loaded.handler.networking {
            if mode.eq_ignore_ascii_case("auto") {
                if let Some(ref hm) = net.mode {
                    if let Some(m) = NetworkingMode::parse(hm) {
                        cfg.mode = m;
                    }
                }
            }
            if tunnel_appid == 480 {
                if let Some(ht) = net.tunnel_appid {
                    cfg.tunnel_app_id = ht;
                }
            }
            if !experimental {
                if let Some(hexp) = net.experimental {
                    experimental = hexp;
                }
            }
        }
        Some((loaded, plan))
    } else {
        None
    };

    let has_steam_api = !find_steam_api_libraries(&game_dir).is_empty();
    let has_eos_sdk = !find_eos_sdk_libraries(&game_dir).is_empty();
    let eos_only = !has_steam_api && has_eos_sdk;

    let resolved_wrapper = if eos_only {
        wrapper
    } else if has_steam_api {
        wrapper.or_else(|| discover_wrapper(&game_dir, experimental))
    } else {
        None
    };
    if !has_steam_api && loaded_handler.is_none() && (!eos_only || resolved_wrapper.is_none()) {
        bail!(
            "refusing no-op patch in {}: no Steamworks library found, and no local handler{} provided",
            game_dir.display(),
            if eos_only {
                " or matching EOSSDK wrapper"
            } else {
                ""
            }
        );
    }
    if has_steam_api && experimental && resolved_wrapper.is_none() {
        bail!("api_experimental wrapper not found; build it first with: python tools/build_gbe.py --experimental");
    }
    for w in scan_pre_patch_warnings(&game_dir) {
        eprintln!(
            "WARNING [{}]: {} ({})",
            w.label,
            w.detail,
            w.matched_path.display()
        );
    }
    if cfg.mode != NetworkingMode::Offline && cfg.real_app_id != 0 {
        if let Some(info) = fetch_steam_multiplayer_info(cfg.real_app_id) {
            if info.is_singleplayer_only {
                eprintln!(
                    "WARNING [SOLO]: Single-player game detected on Steam; use --mode offline to patch without networking."
                );
            }
        }
    }
    if cfg.mode != NetworkingMode::Offline
        && cfg.mode != NetworkingMode::Lan
        && osf_core::rendezvous::is_mqtt_signaling(&cfg.signaling_server)
    {
        let has_key = cfg
            .room_key
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || cfg
                .room_passphrase
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !cfg.room_code.is_empty()
            && osf_core::rendezvous::is_weak_keyless_room_code(&cfg.room_code, has_key)
        {
            eprintln!(
                "WARNING [SECURITY]: Short keyless room code ({} chars) on MQTT allows offline topic enumeration; use a 16+ char room code or set RoomPassphrase for private rooms.",
                cfg.room_code.len()
            );
        }
    }
    if !has_steam_api && resolved_wrapper.is_none() {
        let Some((loaded, plan)) = loaded_handler else {
            bail!(
                "refusing no-op patch in {}: no Steamworks library or local handler found",
                game_dir.display()
            );
        };
        let (mut vlan_vars, _) = resolve_cli_vlan_context(local_vlan_ip, host_vlan_ip, false);
        let pname = cfg.player_name.trim();
        if !pname.is_empty() {
            vlan_vars.player_name = Some(pname.to_string());
        }
        let (config_path, h_out) =
            apply_handler_only_patch(&game_dir, &cfg, &loaded, &vlan_vars, &plan)?;
        println!("Config:  {}", config_path.display());
        println!(
            "Mode:    {} (local handler applied; no steam_api library present)",
            if eos_only {
                "EOSSDK-only"
            } else {
                "Handler-only"
            }
        );
        if !cfg.room_code.is_empty() {
            println!("Room:    {}", cfg.room_code);
        }
        println!(
            "Handler: {} (SHA-256: {})",
            loaded.path.display(),
            loaded.sha256
        );
        println!(
            "         copied {} file(s), {} dir file(s), tweaked {} config(s), {} companion(s), manifest -> {}",
            h_out.copied_files.len(),
            h_out.copied_dir_files.len(),
            h_out.tweaked_files.len(),
            h_out.companion_processes.len(),
            h_out.manifest_path.display()
        );
        if !h_out.wine_dll_overrides.is_empty() {
            println!("WineDLL: {}", h_out.wine_dll_overrides.join(";"));
        }
        if let Some(exe) = h_out.launch_exe {
            println!("Launch:  {}", exe.display());
        }
        if !h_out.launch_args.is_empty() {
            println!("Args:    {}", h_out.launch_args.join(" "));
        }
        return Ok(());
    }

    let outcome = apply_patch(&game_dir, resolved_wrapper.as_deref(), &cfg)?;
    println!("Patched: {}", outcome.target_library.display());
    println!("Backup:  {}", outcome.backup_path.display());
    println!("Config:  {}", outcome.config_path.display());
    if eos_only {
        if let Some(w) = &resolved_wrapper {
            println!("Mode:    EOSSDK-only (wrapper: {})", w.display());
        } else if loaded_handler.is_some() {
            println!("Mode:    EOSSDK-only (local handler applied; no steam_api library present)");
        } else {
            println!("Mode:    EOSSDK-only (original EOSSDK backed up; no local handler or Steam API library found)");
        }
    } else if let Some(w) = &resolved_wrapper {
        println!("Wrapper: {}", w.display());
    } else {
        println!("Warning: no steam_api64.dll wrapper found; only openspacefix.ini was written.");
    }
    if !eos_only && experimental {
        println!("Variant: experimental (Shift+Tab overlay)");
    }
    if !cfg.room_code.is_empty() {
        println!("Room:    {}", cfg.room_code);
    }
    if outcome.wrote_steam_appid_txt {
        println!("AppID:   wrote steam_appid.txt ({})", cfg.tunnel_app_id);
    }
    if let Some((loaded, plan)) = loaded_handler {
        let (mut vlan_vars, _) = resolve_cli_vlan_context(local_vlan_ip, host_vlan_ip, false);
        let pname = cfg.player_name.trim();
        if !pname.is_empty() {
            vlan_vars.player_name = Some(pname.to_string());
        }
        let h_out = apply_handler_with_plan(&loaded, &game_dir, &vlan_vars, &plan)?;
        println!(
            "Handler: {} (SHA-256: {})",
            loaded.path.display(),
            loaded.sha256
        );
        println!(
            "         copied {} file(s), {} dir file(s), tweaked {} config(s), {} companion(s), manifest -> {}",
            h_out.copied_files.len(),
            h_out.copied_dir_files.len(),
            h_out.tweaked_files.len(),
            h_out.companion_processes.len(),
            h_out.manifest_path.display()
        );
        if !h_out.wine_dll_overrides.is_empty() {
            println!("WineDLL: {}", h_out.wine_dll_overrides.join(";"));
        }
        if let Some(exe) = h_out.launch_exe {
            println!("Launch:  {}", exe.display());
        }
        if !h_out.launch_args.is_empty() {
            println!("Args:    {}", h_out.launch_args.join(" "));
        }
    }
    Ok(())
}

struct CompanionCleanupGuard(Vec<RunningCompanion>);

impl Drop for CompanionCleanupGuard {
    fn drop(&mut self) {
        if !self.0.is_empty() {
            let stopped = terminate_companions(&mut self.0);
            if stopped > 0 {
                println!("Stopped {stopped} companion process(es).");
            }
        }
    }
}

pub(crate) fn resolve_cli_vlan_context_with_fallback(
    local_vlan_ip: Option<Ipv4Addr>,
    host_vlan_ip: Option<Ipv4Addr>,
    host_flag: bool,
    fallback_state: Option<osf_core::handler::ActiveVlanState>,
) -> (HandlerTemplateVars, bool) {
    if local_vlan_ip.is_none() && host_vlan_ip.is_none() {
        if let Some(st) = fallback_state {
            return (st.to_template_vars(), host_flag || st.is_host);
        }
    }
    let vars = HandlerTemplateVars {
        local_vlan_ip: local_vlan_ip.map(|ip| ip.to_string()),
        host_vlan_ip: host_vlan_ip.map(|ip| ip.to_string()),
        player_name: None,
    };
    (vars, host_flag)
}

fn resolve_cli_vlan_context(
    local_vlan_ip: Option<Ipv4Addr>,
    host_vlan_ip: Option<Ipv4Addr>,
    host_flag: bool,
) -> (HandlerTemplateVars, bool) {
    let fallback = if local_vlan_ip.is_none() && host_vlan_ip.is_none() {
        read_active_vlan_state()
    } else {
        None
    };
    resolve_cli_vlan_context_with_fallback(local_vlan_ip, host_vlan_ip, host_flag, fallback)
}

pub fn handle_launch(
    game_dir: PathBuf,
    exe: Option<PathBuf>,
    is_host: bool,
    local_vlan_ip: Option<Ipv4Addr>,
    host_vlan_ip: Option<Ipv4Addr>,
    extra_args: Vec<String>,
) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let manifest = read_applied_handler_manifest(&game_dir);
    let (mut vlan_vars, is_host) = resolve_cli_vlan_context(local_vlan_ip, host_vlan_ip, is_host);
    if vlan_vars.player_name.is_none() {
        for cfg_path in osf_core::patcher::resolve_config_paths(&game_dir) {
            if let Ok(cfg) = OsfConfig::from_file(&cfg_path) {
                let pname = cfg.player_name.trim();
                if !pname.is_empty() {
                    vlan_vars.player_name = Some(pname.to_string());
                    break;
                }
            }
        }
    }

    if let Some(ref m) = manifest {
        if !m.dynamic_config_tweaks.is_empty() && !vlan_vars.is_empty() {
            let updated = refresh_dynamic_handler_tweaks(&game_dir, &vlan_vars)?;
            if !updated.is_empty() {
                println!(
                    "Updated {} dynamic handler config(s) with VLAN IPs.",
                    updated.len()
                );
            }
        }
    }

    let mut companion_guard = CompanionCleanupGuard(Vec::new());
    if let Some(ref m) = manifest {
        if !m.companion_processes.is_empty() {
            let cmds = resolve_companion_commands(
                &game_dir,
                &m.companion_processes,
                is_host,
                &vlan_vars,
            )?;
            if !cmds.is_empty() {
                println!("Starting {} companion process(es)...", cmds.len());
                companion_guard.0 = spawn_companion_processes(&cmds)?;
            }
        }
    }

    let handler_exe = manifest
        .as_ref()
        .and_then(|m| m.launch_exe.as_ref())
        .and_then(|rel| {
            resolve_safe_dest(&game_dir, &rel.to_string_lossy())
                .ok()
                .map(|(_, full)| full)
        })
        .filter(|p| p.is_file());

    let fallback_title = game_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("game");
    let target_exe = exe
        .or(handler_exe)
        .or_else(|| detect_launch_exe(&game_dir, fallback_title))
        .ok_or_else(|| anyhow::anyhow!("no launch executable found in {}", game_dir.display()))?;

    let mut cmd = std::process::Command::new(&target_exe);
    if let Some(parent) = target_exe.parent() {
        cmd.current_dir(parent);
    }
    if let Some(ref m) = manifest {
        if !m.launch_args.is_empty() {
            let resolved_args = resolve_launch_args(&m.launch_args, &vlan_vars);
            cmd.args(&resolved_args);
        }
    }
    if !extra_args.is_empty() {
        cmd.args(&extra_args);
    }

    println!("Launching {}...", target_exe.display());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch {}", target_exe.display()))?;
    let status = child.wait()?;
    drop(companion_guard);
    if !status.success() {
        bail!("game exited with status {status}");
    }
    Ok(())
}

pub fn handle_unpatch(game_dir: PathBuf) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let outcome = remove_patch_smart(&game_dir)?;
    for file in &outcome.restored_files {
        println!("Restored: {}", file.display());
    }
    for skip in &outcome.skipped_restores {
        match skip.reason {
            SkippedRestoreReason::ReplacedByNewerBinary => {
                println!("Kept (newer / updated by Steam): {}", skip.path.display());
            }
            SkippedRestoreReason::AlreadyMatchesOriginal => {
                println!("Kept (already original): {}", skip.path.display());
            }
            SkippedRestoreReason::TargetMissingOrPlatformSwitched => {
                println!("Skipped (missing / platform changed): {}", skip.path.display());
            }
        }
    }
    for artifact in &outcome.removed_artifacts {
        println!("Cleaned: {}", artifact.display());
    }
    for live in &outcome.live_wrapper_without_backup {
        eprintln!(
            "WARNING: {} appears to be an OpenSpaceFix wrapper without a backup — run Steam 'Verify integrity of game files' to restore the original library.",
            live.display()
        );
    }
    Ok(())
}

pub fn handle_set_avatar(game_dir: PathBuf, avatar: PathBuf) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let written = set_game_avatar(&game_dir, &avatar)?;
    for p in &written {
        println!("Set Steam avatar -> {}", p.display());
    }
    Ok(())
}

pub fn handle_download_wrappers(
    repo: String,
    tag: String,
    dest: Option<PathBuf>,
    allow_unverified: bool,
) -> Result<()> {
    let dest_dir = dest.unwrap_or_else(|| PathBuf::from("target/release"));
    let assets = all_wrapper_assets(&dest_dir);
    let report = sync_wrappers(&repo, &tag, &dest_dir, &assets, allow_unverified)
        .map_err(|e| anyhow::anyhow!(e))?;
    if report.used_manifest {
        println!("Verified against wrappers.sha256 from {repo} ({tag})");
    }
    for name in &report.up_to_date {
        println!("  [UP-TO-DATE] {name}");
    }
    for name in &report.updated {
        println!("  [DOWNLOADED] {name}");
    }
    for name in &report.skipped {
        eprintln!("  [SKIPPED]    {name} (not found or download failed)");
    }
    for err in &report.errors {
        eprintln!("  [ERROR]      {err}");
    }
    if report.updated.is_empty() && report.up_to_date.is_empty() {
        bail!("no wrapper assets could be downloaded from {repo} ({tag})");
    }
    Ok(())
}

pub fn handle_verify(game_dir: PathBuf, manifest: PathBuf) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let raw = fs::read_to_string(&manifest)?;
    let db: GameManifestDb = serde_json::from_str(&raw)?;
    let results = verify_directory(&game_dir, &db, &HashMap::new())?;
    let mut warnings = 0usize;
    for item in results {
        match item.verdict {
            FileVerdict::KnownClean { version } => {
                println!(
                    "[CLEAN v{version}] {} ({})",
                    item.relative_path,
                    &item.sha256[..12]
                );
            }
            FileVerdict::KnownSafeMod { mod_name } => {
                println!("[SAFE MOD: {mod_name}] {}", item.relative_path);
            }
            FileVerdict::UnknownExecutableOrDll => {
                warnings += 1;
                println!(
                    "[WARNING: UNKNOWN] {} (sha256={})",
                    item.relative_path, item.sha256
                );
            }
        }
    }
    println!("Verification finished with {warnings} unknown binary warning(s).");
    if warnings > 0 {
        bail!("verification failed: {warnings} unknown binary warning(s)");
    }
    Ok(())
}

pub fn handle_generate_manifest(
    game_dir: PathBuf,
    appid: u32,
    name: String,
    version: String,
    output: PathBuf,
) -> Result<()> {
    let game_dir = sanitize_dir_path(game_dir);
    let db = generate_manifest(&game_dir, appid, &name, &version)?;
    let json = serde_json::to_string_pretty(&db)?;
    fs::write(&output, format!("{json}\n"))?;
    let count = db
        .versions
        .get(&version)
        .map(|v| v.files.len())
        .unwrap_or(0);
    println!(
        "Generated manifest for {} ({appid}, v{version}) with {count} file(s) -> {}",
        name,
        output.display()
    );
    Ok(())
}

pub fn handle_init_config(output: PathBuf) -> Result<()> {
    OsfConfig::default().save_to_file(&output)?;
    println!("Wrote default config to {}", output.display());
    Ok(())
}

pub fn handle_scan_steam(path: Option<PathBuf>, steam_api_only: bool, json: bool) -> Result<()> {
    let extra = path.map(|p| vec![sanitize_dir_path(p)]).unwrap_or_default();
    let mut games = discover_installed_steam_games(&extra);
    if steam_api_only {
        games.retain(|g| g.has_steam_api);
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&games)?);
    } else if games.is_empty() {
        println!("No Steam games found.");
    } else {
        println!("Found {} Steam game(s):", games.len());
        for g in games {
            let status = if g.patch_state == PatchState::PartialOrBroken {
                "partial"
            } else if g.is_patched {
                "patched"
            } else if g.has_steam_api {
                "steam_api"
            } else {
                "no_steam_api"
            };
            println!(
                "  [{:<9}] {:>7}  {}  ({})",
                status,
                g.appid,
                g.name,
                g.install_dir.display()
            );
        }
    }
    Ok(())
}

pub fn handle_scan_games(
    source: String,
    custom_dirs: Vec<PathBuf>,
    steam_path: Option<PathBuf>,
    steam_api_only: bool,
    eos_only: bool,
    json: bool,
) -> Result<()> {
    let source_lc = source.trim().to_ascii_lowercase();
    let (include_steam, include_epic, include_heroic, include_legendary, include_custom) =
        match source_lc.as_str() {
            "all" => (true, true, true, true, true),
            "steam" => (true, false, false, false, false),
            "epic" => (false, true, false, false, false),
            "heroic" => (false, false, true, false, false),
            "legendary" => (false, false, false, true, false),
            "custom" => (false, false, false, false, true),
            other => {
                bail!("unknown --source '{other}' (expected: all, steam, epic, heroic, legendary, custom)")
            }
        };

    let opts = LibraryDiscoveryOptions {
        extra_steam_roots: steam_path.map(|p| vec![sanitize_dir_path(p)]).unwrap_or_default(),
        custom_roots: custom_dirs.into_iter().map(sanitize_dir_path).collect(),
        include_steam,
        include_epic,
        include_heroic,
        include_legendary,
        include_custom,
        ..LibraryDiscoveryOptions::default()
    };

    let mut games = discover_all_games(&opts);
    if steam_api_only {
        games.retain(|g| g.has_steam_api);
    }
    if eos_only {
        games.retain(|g| g.has_eos_sdk);
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&games)?);
    } else if games.is_empty() {
        println!("No games found.");
    } else {
        println!("Found {} game(s):", games.len());
        for g in games {
            let status = if g.patch_state == PatchState::PartialOrBroken {
                "partial"
            } else if g.is_patched {
                "patched"
            } else if g.has_steam_api {
                "steam_api"
            } else if g.has_eos_sdk {
                "eos_sdk"
            } else {
                "no_api"
            };
            let id_col = if g.appid > 0 {
                g.appid.to_string()
            } else {
                g.external_id.clone().unwrap_or_else(|| "-".to_string())
            };
            println!(
                "  [{:<9}] [{:<9}] {:>12}  {}  ({})",
                g.source.label(),
                status,
                id_col,
                g.name,
                g.install_dir.display()
            );
        }
    }
    Ok(())
}

pub fn handle_export_heroic(
    game_dir: PathBuf,
    name: Option<String>,
    appid: Option<u32>,
    exe: Option<PathBuf>,
    heroic_dir: Option<PathBuf>,
) -> Result<()> {
    let title = name.unwrap_or_else(|| {
        game_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("OpenSpaceFix Game")
            .to_string()
    });
    let out = export_to_heroic(
        &game_dir,
        &title,
        appid,
        exe.as_deref(),
        heroic_dir.as_deref(),
    )?;
    println!("Exported '{title}' to Heroic:");
    println!("  Library: {}", out.config_path.display());
    if let Some(gc) = out.game_config_path {
        println!("  Config:  {}", gc.display());
    }
    println!("  Exe:     {}", out.exe_path.display());
    println!("  Wrapper: {}", out.wrapper_script_path.display());
    Ok(())
}

pub fn handle_export_lutris(
    game_dir: PathBuf,
    name: Option<String>,
    exe: Option<PathBuf>,
    lutris_dir: Option<PathBuf>,
) -> Result<()> {
    let title = name.unwrap_or_else(|| {
        game_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("OpenSpaceFix Game")
            .to_string()
    });
    let out = export_to_lutris(&game_dir, &title, exe.as_deref(), lutris_dir.as_deref())?;
    println!("Exported '{title}' to Lutris:");
    println!("  YAML:    {}", out.config_path.display());
    println!("  Exe:     {}", out.exe_path.display());
    println!("  Wrapper: {}", out.wrapper_script_path.display());
    Ok(())
}
