use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::config::NetworkingMode;
use osf_core::patcher::PrePatchWarningKind;

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    let Some(pending_ref) = app.pending_patch_confirm.as_ref() else {
        return;
    };
    let game_name = app
        .games
        .get(pending_ref.idx)
        .map(|g| g.name.clone())
        .unwrap_or_else(|| "Game".to_string());
    let warnings = pending_ref.warnings.clone();
    let handler_plan = pending_ref.handler.as_ref().map(|(_, p)| p.clone());

    let mut open = true;
    let mut proceed_with_handler = false;
    let mut proceed_without_handler = false;
    let mut patch_offline = false;
    let mut cancel = false;
    let mut copied_sha: Option<String> = None;

    let has_solo = warnings
        .iter()
        .any(|w| w.kind == PrePatchWarningKind::SinglePlayerOnly);
    let has_handler = handler_plan.is_some();

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(580.0).max(320.0);
    let max_h = (screen.height() - 64.0).max(240.0);

    egui::Window::new("PRE-PATCH WARNING")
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
                    egui::RichText::new(format!("TARGET: {game_name}"))
                        .color(Color32::WHITE)
                        .strong(),
                )
                .wrap(),
            );
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("pre_patch_warn_scroll")
                .max_height((max_h - 104.0).max(120.0))
                .show(ui, |ui| {
                    for w in &warnings {
                        if w.kind == PrePatchWarningKind::UnverifiedHandler {
                            continue;
                        }
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("[{}] {}", w.label, w.detail))
                                    .color(Color32::WHITE),
                            )
                            .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("-> {}", w.matched_path.display()))
                                    .color(theme::TEXT_MUTED),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                    }

                    if let Some(ref plan) = handler_plan {
                        egui::Frame::none()
                            .fill(theme::PANEL_BG)
                            .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "SECURITY WARNING: UNVERIFIED LOCAL HANDLER",
                                    )
                                    .color(theme::STATUS_ORANGE)
                                    .strong(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(
                                            "OpenSpaceFix does NOT verify or distribute local handlers or third-party mods. Only proceed if you personally wrote or audited these files.",
                                        )
                                        .color(theme::TEXT_MUTED)
                                        .small(),
                                    )
                                    .wrap(),
                                );
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!("SHA-256: {}", plan.sha256))
                                            .color(Color32::WHITE)
                                            .small(),
                                    );
                                    if ui.small_button("[COPY SHA-256]").clicked() {
                                        ui.ctx().copy_text(plan.sha256.clone());
                                        copied_sha = Some(plan.sha256.clone());
                                    }
                                });
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(format!(
                                            "FILE: {}",
                                            plan.handler_path.display()
                                        ))
                                        .color(theme::TEXT_MUTED)
                                        .small(),
                                    )
                                    .wrap(),
                                );
                                if let Some(ref desc) = plan.description {
                                    if !desc.trim().is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(format!(
                                                    "NOTE: {}",
                                                    desc.trim()
                                                ))
                                                .color(Color32::WHITE)
                                                .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                }
                                ui.separator();
                                for net in &plan.networking_summary {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!("[NET] {net}"))
                                                .color(Color32::WHITE)
                                                .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                for cp in &plan.file_copies {
                                    let action = if cp.skipped_exists {
                                        "SKIP (EXISTS)"
                                    } else if cp.will_overwrite {
                                        "OVERWRITE"
                                    } else {
                                        "COPY NEW"
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[FILE {action}] {} -> {}",
                                                cp.source_rel.display(),
                                                cp.dest_rel.display()
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                for dc in &plan.dir_copies {
                                    let new_cnt = dc
                                        .file_count
                                        .saturating_sub(dc.overwrite_count)
                                        .saturating_sub(dc.skipped_count);
                                    let dst_disp = if dc.dest_rel.as_os_str().is_empty() {
                                        ".".to_string()
                                    } else {
                                        dc.dest_rel.display().to_string()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[DIR] {} -> {dst_disp} ({} file(s): {new_cnt} new, {} overwrite, {} skip)",
                                                dc.source_rel.display(),
                                                dc.file_count,
                                                dc.overwrite_count,
                                                dc.skipped_count
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                for tw in &plan.config_tweaks {
                                    let action = if tw.file_exists { "EDIT" } else { "CREATE" };
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[CFG {action}] {}: {}",
                                                tw.file_rel.display(),
                                                tw.summary
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if plan.uses_dynamic_vlan_tokens {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(
                                                "[VLAN TOKENS] {{LOCAL_VLAN_IP}} / {{HOST_VLAN_IP}} will auto-bind from active Virtual LAN on patch & launch.",
                                            )
                                            .color(theme::STATUS_ORANGE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if plan.uses_player_name_token {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(
                                                "[PLAYER NAME] {{PLAYER_NAME}} will auto-fill from your profile on patch & launch.",
                                            )
                                            .color(theme::TEXT_MUTED)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if plan.requires_vlan {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(
                                                "[VLAN REQUIRED] This handler requires an active Virtual LAN (start VLAN in the Room tab before launching).",
                                            )
                                            .color(theme::STATUS_ORANGE)
                                            .small()
                                            .strong(),
                                        )
                                        .wrap(),
                                    );
                                }
                                for proc_plan in &plan.companion_processes {
                                    let scope = if proc_plan.host_only {
                                        "HOST ONLY"
                                    } else {
                                        "ALL PEERS"
                                    };
                                    let kill = if proc_plan.kill_on_game_exit {
                                        "KILL ON EXIT"
                                    } else {
                                        "KEEP RUNNING"
                                    };
                                    let args_note = if proc_plan.args.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" {}", proc_plan.args.join(" "))
                                    };
                                    let delay_note = if proc_plan.startup_delay_ms > 0 {
                                        format!(", delay {}ms", proc_plan.startup_delay_ms)
                                    } else {
                                        String::new()
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[COMPANION PROCESS] {}{} ({scope}, {kill}{delay_note})",
                                                proc_plan.exe_rel.display(),
                                                args_note
                                            ))
                                            .color(theme::STATUS_ORANGE)
                                            .small()
                                            .strong(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if !plan.wine_dll_overrides.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[WINE DLL OVERRIDES] {}",
                                                plan.wine_dll_overrides.join("; ")
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if let Some(ref exe) = plan.launch_exe_rel {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[LAUNCH EXE] {}",
                                                exe.display()
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                                if !plan.launch_args.is_empty() {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(format!(
                                                "[LAUNCH ARGS] {}",
                                                plan.launch_args.join(" ")
                                            ))
                                            .color(Color32::WHITE)
                                            .small(),
                                        )
                                        .wrap(),
                                    );
                                }
                            });
                    }
                });
            ui.separator();
            let has_steam_api = app
                .pending_patch_confirm
                .as_ref()
                .and_then(|p| app.games.get(p.idx))
                .is_some_and(|g| g.has_steam_api);
            ui.horizontal_wrapped(|ui| {
                if has_solo && has_steam_api && ui.button("[PATCH OFFLINE]").clicked() {
                    patch_offline = true;
                }
                if has_handler {
                    if ui.button("[APPLY UNVERIFIED HANDLER & PATCH]").clicked() {
                        proceed_with_handler = true;
                    }
                    if has_steam_api && ui.button("[PATCH WITHOUT HANDLER]").clicked() {
                        proceed_without_handler = true;
                    }
                } else if has_steam_api && ui.button("[PATCH ANYWAY]").clicked() {
                    proceed_with_handler = true;
                }
                if ui.button("[CANCEL]").clicked() {
                    cancel = true;
                }
            });
        });

    if let Some(sha) = copied_sha {
        app.set_status(format!("COPIED HANDLER SHA-256 {}", &sha[..16]));
    }

    if patch_offline {
        if let Some(mut pending) = app.pending_patch_confirm.take() {
            pending.cfg.mode = NetworkingMode::Offline;
            pending.cfg.room_code.clear();
            app.patch_game_with_cfg(pending.idx, pending.cfg, pending.experimental, None);
        }
    } else if proceed_with_handler {
        if let Some(pending) = app.pending_patch_confirm.take() {
            app.patch_game_with_cfg(pending.idx, pending.cfg, pending.experimental, pending.handler);
        }
    } else if proceed_without_handler {
        if let Some(pending) = app.pending_patch_confirm.take() {
            app.patch_game_with_cfg(pending.idx, pending.cfg, pending.experimental, None);
        }
    } else if cancel || !open {
        app.pending_patch_confirm = None;
        app.set_status("PATCH CANCELLED");
    }
}
