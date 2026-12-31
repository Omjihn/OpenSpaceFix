use crate::app::{OsfGuiApp, MODES};
use eframe::egui::{self, Color32};
use osf_core::config::OsfConfig;

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.custom_patch_open {
        return;
    }
    let Some(idx) = app.custom_patch_game_idx else {
        app.custom_patch_open = false;
        return;
    };
    let Some(game) = app.games.get(idx).cloned() else {
        app.custom_patch_open = false;
        return;
    };
    let mut open = app.custom_patch_open;
    let mut apply_clicked = false;
    let mut cancel_clicked = false;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(480.0).max(300.0);
    let max_h = (screen.height() - 64.0).max(220.0);

    egui::Window::new("CUSTOM PATCH")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(format!("GAME: {} ({})", game.name, game.appid))
                    .color(Color32::WHITE)
                    .strong(),
            );
            ui.separator();
            egui::ScrollArea::vertical()
                .id_salt("custom_patch_scroll")
                .max_height((max_h - 90.0).max(120.0))
                .show(ui, |ui| {
                    let edit_w = (ui.available_width() - 130.0).clamp(140.0, 240.0);
                    egui::Grid::new("custom_patch_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("PLAYER_NAME:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.custom_patch_player_name)
                                    .desired_width(edit_w),
                            );
                            ui.end_row();

                            ui.label("ROOM_CODE:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.custom_patch_room_code)
                                    .desired_width(edit_w),
                            );
                            ui.end_row();

                            ui.label("MODE:");
                            egui::ComboBox::from_id_salt("custom_patch_mode")
                                .selected_text(MODES[app.custom_patch_mode_idx].0)
                                .show_ui(ui, |ui| {
                                    for (i, (label, _)) in MODES.iter().enumerate() {
                                        ui.selectable_value(
                                            &mut app.custom_patch_mode_idx,
                                            i,
                                            *label,
                                        );
                                    }
                                });
                            ui.end_row();

                            ui.label("SIGNAL_SERVER:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.custom_patch_signal_server)
                                    .desired_width(edit_w),
                            );
                            ui.end_row();

                            ui.label("RELAY_SERVER:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.custom_patch_relay_server)
                                    .desired_width(edit_w),
                            );
                            ui.end_row();

                            ui.label("LAUNCH_EXE:");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut app.custom_patch_launch_exe)
                                        .hint_text("auto-detect")
                                        .desired_width((edit_w - 76.0).max(80.0)),
                                );
                                if ui.button("[BROWSE]").clicked() {
                                    if let Some(path) = rfd::FileDialog::new()
                                        .set_directory(&game.install_dir)
                                        .add_filter("Executable", &["exe"])
                                        .pick_file()
                                    {
                                        app.custom_patch_launch_exe =
                                            path.to_string_lossy().to_string();
                                    }
                                }
                            });
                            ui.end_row();
                        });
                    ui.add_space(6.0);
                    ui.checkbox(&mut app.custom_patch_experimental, "EXPERIMENTAL_WRAPPER");
                    ui.checkbox(
                        &mut app.custom_patch_auto_accept_invites,
                        "AUTO_ACCEPT_INVITES",
                    );
                    ui.checkbox(
                        &mut app.custom_patch_auto_send_invites,
                        "AUTO_SEND_INVITES",
                    );
                    if app.custom_patch_auto_accept_invites || app.custom_patch_auto_send_invites {
                        ui.indent("custom_patch_auto_invite_timing", |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;
                                if ui.small_button("[INSTANT (0)]").clicked() {
                                    app.custom_patch_auto_invite_delay_ms = 0;
                                    app.custom_patch_auto_invite_retry_cooldown_ms = 0;
                                    app.custom_patch_auto_invite_max_retries = 0;
                                }
                                if ui.small_button("[3s / 5s × 3]").clicked() {
                                    app.custom_patch_auto_invite_delay_ms = 3000;
                                    app.custom_patch_auto_invite_retry_cooldown_ms = 5000;
                                    app.custom_patch_auto_invite_max_retries = 3;
                                }
                                if ui.small_button("[5s / 8s × 3]").clicked() {
                                    app.custom_patch_auto_invite_delay_ms = 5000;
                                    app.custom_patch_auto_invite_retry_cooldown_ms = 8000;
                                    app.custom_patch_auto_invite_max_retries = 3;
                                }
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.label("DELAY:");
                                ui.add(
                                    egui::DragValue::new(&mut app.custom_patch_auto_invite_delay_ms)
                                        .range(0..=osf_core::config::MAX_AUTO_INVITE_DELAY_MS)
                                        .speed(250.0)
                                        .suffix(" ms"),
                                );
                                ui.label("COOLDOWN:");
                                ui.add(
                                    egui::DragValue::new(
                                        &mut app.custom_patch_auto_invite_retry_cooldown_ms,
                                    )
                                    .range(0..=osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS)
                                    .speed(250.0)
                                    .suffix(" ms"),
                                );
                                ui.label("RETRIES:");
                                ui.add(
                                    egui::DragValue::new(
                                        &mut app.custom_patch_auto_invite_max_retries,
                                    )
                                    .range(0..=osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES),
                                );
                            });
                        });
                    }
                });
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("[APPLY PATCH]").clicked() {
                    apply_clicked = true;
                }
                if ui.button("[CANCEL]").clicked() {
                    cancel_clicked = true;
                }
            });
        });

    if cancel_clicked || !open {
        app.custom_patch_open = false;
    }
    if apply_clicked {
        let mut cfg = OsfConfig::default();
        cfg.real_app_id = game.appid;
        cfg.game_name = game.name.clone();
        cfg.player_name = app.custom_patch_player_name.trim().to_string();
        cfg.room_code = app.custom_patch_room_code.trim().to_ascii_uppercase();
        cfg.mode = MODES[app.custom_patch_mode_idx].1;
        cfg.signaling_server = app.custom_patch_signal_server.trim().to_string();
        cfg.relay_server = app.custom_patch_relay_server.trim().to_string();
        app.populate_room_security_for_config(&mut cfg);
        cfg.auto_accept_invites = app.custom_patch_auto_accept_invites;
        cfg.auto_send_invites = app.custom_patch_auto_send_invites;
        cfg.auto_invite_delay_ms = app
            .custom_patch_auto_invite_delay_ms
            .min(osf_core::config::MAX_AUTO_INVITE_DELAY_MS);
        cfg.auto_invite_retry_cooldown_ms = app
            .custom_patch_auto_invite_retry_cooldown_ms
            .min(osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS);
        cfg.auto_invite_max_retries = app
            .custom_patch_auto_invite_max_retries
            .min(osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES);
        let experimental = app.custom_patch_experimental;
        let key = game.install_dir.to_string_lossy().to_string();
        let exe_override = app.custom_patch_launch_exe.trim().to_string();
        if exe_override.is_empty() {
            app.launch_overrides.remove(&key);
        } else {
            app.launch_overrides.insert(key, exe_override);
        }
        app.save_profile();
        app.custom_patch_open = false;
        app.request_patch_with_cfg(idx, cfg, experimental);
    }
}
