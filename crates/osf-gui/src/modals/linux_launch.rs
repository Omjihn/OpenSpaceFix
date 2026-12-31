use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::handler::{
    effective_wine_dll_overrides_for_game, format_winedlloverrides_env, manifest_requires_vlan,
    read_applied_handler_manifest, resolve_launch_args, resolve_safe_dest,
};
use osf_core::linux_export::{export_to_heroic, export_to_lutris};
use osf_core::patcher::detect_launch_exe;
use std::path::PathBuf;

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.linux_launch_open {
        return;
    }
    let Some(idx) = app.linux_launch_game_idx else {
        app.linux_launch_open = false;
        return;
    };
    let Some(game) = app.games.get(idx).cloned() else {
        app.linux_launch_open = false;
        return;
    };
    let key = game.install_dir.to_string_lossy().to_string();
    let applied_manifest = read_applied_handler_manifest(&game.install_dir);
    let (vlan_vars, _) = app.active_vlan_context();
    let handler_exe = applied_manifest
        .as_ref()
        .and_then(|m| m.launch_exe.as_ref())
        .and_then(|rel| {
            resolve_safe_dest(&game.install_dir, &rel.to_string_lossy())
                .ok()
                .map(|(_, full)| full)
        })
        .filter(|p| p.is_file());
    let exe_path = app
        .launch_overrides
        .get(&key)
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or(handler_exe)
        .or_else(|| detect_launch_exe(&game.install_dir, &game.name))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| game.install_dir.display().to_string());

    let overrides = effective_wine_dll_overrides_for_game(&game.install_dir);
    let winedll_str = format_winedlloverrides_env(&overrides);
    let nb_keys: Vec<&str> = overrides
        .iter()
        .filter_map(|(dll, mode)| (mode == "n,b").then_some(dll.as_str()))
        .collect();
    let lutris_nb_keys = nb_keys.join(",");
    let custom_overrides: Vec<String> = overrides
        .iter()
        .filter(|(_, mode)| mode != "n,b")
        .map(|(dll, mode)| format!("{dll}={mode}"))
        .collect();
    let resolved_launch_args = applied_manifest
        .as_ref()
        .map(|m| resolve_launch_args(&m.launch_args, &vlan_vars))
        .unwrap_or_default();
    let has_wrapper_features = applied_manifest.as_ref().is_some_and(|m| {
        !m.dynamic_config_tweaks.is_empty()
            || !m.companion_processes.is_empty()
            || !m.launch_args.is_empty()
    });

    let mut open = app.linux_launch_open;
    let mut close = false;
    let mut copied_msg: Option<String> = None;
    let mut export_msg: Option<String> = None;
    let mut download_clicked = false;
    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(560.0).max(320.0);
    let max_h = (screen.height() - 64.0).max(220.0);

    let mut copy_row = |ui: &mut egui::Ui, label: &str, value: &str| {
        ui.horizontal(|ui| {
            ui.label(label);
            if ui.small_button("[COPY]").clicked() {
                ctx.copy_text(value.to_string());
                copied_msg = Some(format!("COPIED {label}"));
            }
        });
        ui.indent(label, |ui| {
            ui.add(
                egui::Label::new(egui::RichText::new(value).color(Color32::WHITE).monospace())
                    .wrap(),
            );
        });
    };

    egui::Window::new("LINUX LAUNCH (WINE / PROTON)")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("GAME: {} ({})", game.name, game.appid))
                        .color(Color32::WHITE)
                        .strong(),
                )
                .wrap(),
            );
            if applied_manifest
                .as_ref()
                .is_some_and(manifest_requires_vlan)
            {
                let active_vlan = app.active_vlan_state();
                ui.horizontal_wrapped(|ui| {
                    if let Some(ref st) = active_vlan {
                        theme::status_pill(
                            ui,
                            "VLAN READY",
                            theme::STATUS_GREEN,
                            Color32::from_rgb(14, 34, 18),
                        );
                        let host_disp = st.host_vlan_ip.as_deref().unwrap_or("-");
                        ui.label(
                            egui::RichText::new(format!(
                                "LOCAL={} | HOST={}",
                                st.local_vlan_ip, host_disp
                            ))
                            .color(theme::TEXT_MUTED)
                            .small(),
                        );
                    } else {
                        theme::status_pill(
                            ui,
                            "VLAN REQUIRED",
                            theme::STATUS_ORANGE,
                            Color32::from_rgb(42, 28, 12),
                        );
                        ui.label(
                            egui::RichText::new(
                                "Start Virtual LAN in Room tab so openspacefix-heroic.sh sees active_vlan.json",
                            )
                            .color(theme::STATUS_ORANGE)
                            .small(),
                        );
                    }
                });
            }
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut app.linux_launch_tab, 0, "[HEROIC]");
                ui.selectable_value(&mut app.linux_launch_tab, 1, "[LUTRIS]");
                ui.selectable_value(&mut app.linux_launch_tab, 2, "[NON-STEAM]");
            });
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("linux_launch_scroll")
                .max_height((max_h - 120.0).max(120.0))
                .show(ui, |ui| match app.linux_launch_tab {
                    0 => {
                        ui.label("1. Open Heroic -> Add Game");
                        copy_row(ui, "2. Title:", &game.name);
                        copy_row(ui, "3. Executable:", &exe_path);
                        copy_row(ui, "4. Env WINEDLLOVERRIDES:", &winedll_str);
                        if !resolved_launch_args.is_empty() {
                            copy_row(
                                ui,
                                "5. Launch Arguments:",
                                &resolved_launch_args.join(" "),
                            );
                        }
                        if has_wrapper_features {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(
                                        "TIP: Click [EXPORT TO HEROIC] below so Heroic's wrapperOptions (openspacefix-heroic.sh) auto-binds VLAN IPs, companion processes, and launch args while preserving your Wine/Proton settings (re-export anytime to update).",
                                    )
                                    .color(theme::STATUS_ORANGE)
                                    .small(),
                                )
                                .wrap(),
                            );
                        }
                    }
                    1 => {
                        ui.label("1. Open Lutris -> + -> Add locally installed game");
                        copy_row(ui, "2. Name:", &game.name);
                        copy_row(ui, "3. Executable:", &exe_path);
                        if !lutris_nb_keys.is_empty() {
                            copy_row(ui, "4. DLL Override Key:", &lutris_nb_keys);
                            copy_row(ui, "   DLL Override Value:", "n,b");
                        }
                        if !custom_overrides.is_empty() {
                            copy_row(
                                ui,
                                "   Extra WINEDLLOVERRIDES:",
                                &custom_overrides.join(";"),
                            );
                        }
                        if !resolved_launch_args.is_empty() {
                            copy_row(
                                ui,
                                "5. Game Arguments:",
                                &resolved_launch_args.join(" "),
                            );
                        }
                    }
                    _ => {
                        ui.label("1. Steam -> Games -> Add a Non-Steam Game...");
                        copy_row(ui, "2. Target .exe:", &exe_path);
                        let launch_opts = if resolved_launch_args.is_empty() {
                            format!("WINEDLLOVERRIDES=\"{winedll_str}\" %command%")
                        } else {
                            let quoted_args: Vec<String> = resolved_launch_args
                                .iter()
                                .map(|a| posix_shell_quote(a))
                                .collect();
                            format!(
                                "WINEDLLOVERRIDES=\"{winedll_str}\" %command% {}",
                                quoted_args.join(" ")
                            )
                        };
                        copy_row(ui, "3. Launch Options:", &launch_opts);
                        ui.label("4. Properties -> Compatibility -> Force Proton");
                        if has_wrapper_features {
                            ui.add_space(4.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(
                                        "NOTE: Non-Steam launch does not run openspacefix-heroic.sh automatically; use [EXPORT TO HEROIC] or `openspacefix launch` for companions/dynamic VLAN IP refresh.",
                                    )
                                    .color(theme::TEXT_MUTED)
                                    .small(),
                                )
                                .wrap(),
                            );
                        }
                    }
                });

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("[EXPORT TO HEROIC]").clicked() {
                    let exe_ov = app
                        .launch_overrides
                        .get(&key)
                        .map(PathBuf::from)
                        .filter(|p| p.is_file());
                    match export_to_heroic(
                        &game.install_dir,
                        &game.name,
                        Some(game.appid),
                        exe_ov.as_deref(),
                        None,
                    ) {
                        Ok(out) => {
                            export_msg = Some(format!(
                                "EXPORTED TO HEROIC -> {}",
                                out.config_path.display()
                            ));
                        }
                        Err(e) => {
                            export_msg = Some(format!("HEROIC EXPORT ERR: {e}"));
                        }
                    }
                }
                if ui.button("[EXPORT TO LUTRIS]").clicked() {
                    let exe_ov = app
                        .launch_overrides
                        .get(&key)
                        .map(PathBuf::from)
                        .filter(|p| p.is_file());
                    match export_to_lutris(
                        &game.install_dir,
                        &game.name,
                        exe_ov.as_deref(),
                        None,
                    ) {
                        Ok(out) => {
                            export_msg = Some(format!(
                                "EXPORTED TO LUTRIS -> {}",
                                out.config_path.display()
                            ));
                        }
                        Err(e) => {
                            export_msg = Some(format!("LUTRIS EXPORT ERR: {e}"));
                        }
                    }
                }
                if ui.button("[DOWNLOAD WRAPPERS]").clicked() {
                    download_clicked = true;
                }
                if ui.button("[CLOSE]").clicked() {
                    close = true;
                }
            });
        });
    if let Some(msg) = copied_msg.or(export_msg) {
        app.set_status(msg);
    }
    if download_clicked {
        app.open_wrapper_download_modal();
    }
    if close || !open {
        app.linux_launch_open = false;
    }
}

pub(crate) fn posix_shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'_' | b'.' | b'/' | b':' | b'=' | b'+' | b',')
        })
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::posix_shell_quote;

    #[test]
    fn posix_shell_quote_escapes_shell_metacharacters() {
        assert_eq!(posix_shell_quote("-windowed"), "-windowed");
        assert_eq!(posix_shell_quote("10.66.0.2:7777"), "10.66.0.2:7777");
        assert_eq!(posix_shell_quote("a; $(id)"), "'a; $(id)'");
        assert_eq!(posix_shell_quote("it's `whoami`"), "'it'\\''s `whoami`'");
        assert_eq!(posix_shell_quote(""), "''");
    }
}
