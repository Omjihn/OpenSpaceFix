use crate::app::{install_global_avatar, ConfigSubTab, OsfGuiApp, Tab, MODES};
use crate::deeplink;
use crate::theme::{self, ConnStatus};
use eframe::egui::{self, Color32};
use osf_vlan::service::{standalone_removal_command, VlanServiceState};
use osf_vlan::{parse_pubkey_hex, pubkey_fingerprint};

pub fn render(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    // Sticky sub-tab bar with auto-save indicator
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 24.0),
        egui::Layout::left_to_right(egui::Align::Min),
        |ui| {
            let tabs_w = (ui.available_width() - 84.0).max(160.0);
            ui.allocate_ui(egui::vec2(tabs_w, 0.0), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for (sub, label) in [
                        (ConfigSubTab::GeneralNetwork, "GENERAL & NETWORK"),
                        (ConfigSubTab::WindowAlerts, "WINDOW & ALERTS"),
                        (ConfigSubTab::TransfersFriends, "TRANSFERS & FRIENDS"),
                        (ConfigSubTab::VlanService, "VLAN SERVICE"),
                    ] {
                        if theme::subtab_button(ui, app.config_subtab == sub, label).clicked() {
                            app.config_subtab = sub;
                        }
                    }
                });
            });
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), 24.0),
                egui::Layout::right_to_left(egui::Align::Center),
                |ui| {
                    ui.label(
                        egui::RichText::new("AUTO-SAVED")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    )
                    .on_hover_text("All settings save automatically when changed");
                },
            );
        },
    );
    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt(("config_tab_scroll", app.config_subtab))
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Frame::none()
                .inner_margin(egui::Margin::symmetric(4.0, 6.0))
                .show(ui, |ui| {
                    let avail_w = ui.available_width();
                    let content_w = avail_w.min(760.0).max(280.0);
                    let side_pad = ((avail_w - content_w) * 0.5).max(0.0);
                    ui.horizontal(|ui| {
                        if side_pad > 0.0 {
                            ui.add_space(side_pad);
                        }
                        ui.allocate_ui_with_layout(
                            egui::vec2(content_w, 0.0),
                            egui::Layout::top_down(egui::Align::LEFT),
                            |ui| match app.config_subtab {
                                ConfigSubTab::GeneralNetwork => render_general_network(app, ui),
                                ConfigSubTab::WindowAlerts => render_window_alerts(app, ui),
                                ConfigSubTab::TransfersFriends => render_transfers_friends(app, ui),
                                ConfigSubTab::VlanService => render_vlan_service(app, ui),
                            },
                        );
                    });
                });
        });
}

fn render_general_network(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    theme::section_card(ui, "IDENTITY", None, |ui| {
        theme::kv_row(ui, "PLAYER NAME", 132.0, |ui| {
            let w = ui.available_width().min(320.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut app.player_name).desired_width(w));
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if resp.lost_focus() || enter {
                app.save_profile();
                app.restart_all_room_listeners();
            }
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("[SET GLOBAL AVATAR]").clicked() {
                if let Some(src) = rfd::FileDialog::new()
                    .add_filter("Image", &["png", "jpg", "jpeg"])
                    .pick_file()
                {
                    match install_global_avatar(&src) {
                        Ok(dst) => app.set_status(format!("AVATAR SAVED -> {}", dst.display())),
                        Err(e) => app.set_status(format!("AVATAR ERR: {e}")),
                    }
                }
            }
            if app.first_run_checklist_dismissed && ui.button("[SHOW SETUP CHECKLIST]").clicked() {
                app.first_run_checklist_dismissed = false;
                app.save_profile();
                app.tab = Tab::Room;
            }
        });
    });

    ui.add_space(8.0);
    theme::section_card(ui, "NETWORK & ROOMS", None, |ui| {
        theme::kv_row(ui, "TRANSPORT MODE", 132.0, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, (name, _)) in MODES.iter().enumerate() {
                    if ui.selectable_label(app.mode_idx == i, *name).clicked()
                        && app.mode_idx != i
                    {
                        app.mode_idx = i;
                        app.save_profile();
                    }
                }
            });
        });
        theme::kv_row(ui, "", 132.0, |ui| {
            ui.label(
                egui::RichText::new(
                    "auto / p2p_only / relay_only also control Virtual LAN transport.",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            );
        });
        ui.add_space(4.0);

        theme::kv_row(ui, "SIGNAL SERVER", 132.0, |ui| {
            let w = ui.available_width().min(360.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut app.signal_server).desired_width(w));
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if resp.lost_focus() || enter {
                let new_sig = app.signal_server.trim().to_string();
                let old_sig = app.last_committed_signal_server.trim().to_string();
                if !new_sig.eq_ignore_ascii_case(&old_sig) {
                    app.signal_server = new_sig.clone();
                    app.last_committed_signal_server = new_sig.clone();
                    app.save_profile();
                    app.restart_all_room_listeners();
                    app.queue_global_server_ini_sync(true, &old_sig, &new_sig);
                }
            }
        });
        ui.add_space(4.0);

        theme::kv_row(ui, "RELAY SERVER", 132.0, |ui| {
            let w = ui.available_width().min(360.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut app.relay_server).desired_width(w));
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if resp.lost_focus() || enter {
                let new_rel = app.relay_server.trim().to_string();
                let old_rel = app.last_committed_relay_server.trim().to_string();
                if !new_rel.eq_ignore_ascii_case(&old_rel) {
                    app.relay_server = new_rel.clone();
                    app.last_committed_relay_server = new_rel.clone();
                    app.save_profile();
                    app.queue_global_server_ini_sync(false, &old_rel, &new_rel);
                }
            }
        });
        theme::kv_row(ui, "", 132.0, |ui| {
            ui.label(
                egui::RichText::new(
                    "TLS is required for non-loopback endpoints. Use tls://<host>:39660?pin=<64-hex> or mqtts://<host>:8883?pin=<64-hex> for private servers; 'public' uses third-party MQTT brokers (fine for E2EE Quick Rooms — use self-hosted osf-relay for metadata privacy).",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            );
        });
        ui.add_space(4.0);

        theme::kv_row(ui, "CODE LENGTH", 132.0, |ui| {
            ui.horizontal_wrapped(|ui| {
                for preset_len in [6usize, 16, 24, 32] {
                    if ui
                        .selectable_label(
                            app.permanent_room_code_length == preset_len,
                            format!("{preset_len}"),
                        )
                        .clicked()
                    {
                        app.permanent_room_code_length = preset_len;
                        app.save_profile();
                    }
                }
                ui.add_space(4.0);
                if ui
                    .add(
                        egui::DragValue::new(&mut app.permanent_room_code_length)
                            .range(6..=32)
                            .suffix(" chars"),
                    )
                    .changed()
                {
                    app.save_profile();
                }
            });
        });
        ui.add_space(4.0);
        if ui
            .checkbox(
                &mut app.enable_ipv6,
                "Enable IPv6 Direct P2P (bypasses IPv4 CGNAT)",
            )
            .on_hover_text(
                "Attempts direct IPv6 UDP hole punching alongside IPv4 for lower ping and CGNAT bypass. Uncheck to force IPv4 only.",
            )
            .changed()
        {
            app.save_profile();
        }
    });

    ui.add_space(8.0);
    theme::section_card(ui, "STEAMWORKS & PRESENCE", None, |ui| {
        if ui
            .checkbox(&mut app.experimental, "Experimental overlay (Shift+Tab)")
            .changed()
        {
            app.save_profile();
        }
        if ui
            .checkbox(&mut app.auto_accept_invites, "Auto-accept Steam invites")
            .changed()
        {
            app.save_profile();
        }
        if ui
            .checkbox(&mut app.auto_send_invites, "Auto-send Steam invites")
            .changed()
        {
            app.save_profile();
        }
        if app.auto_accept_invites || app.auto_send_invites {
            ui.indent("auto_invite_timing_global", |ui| {
                ui.add_space(2.0);
                let mut changed = false;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(
                        egui::RichText::new("PRESETS:")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                    if ui
                        .small_button("[INSTANT (0)]")
                        .on_hover_text("No delay, no retries (default)")
                        .clicked()
                    {
                        app.auto_invite_delay_ms = 0;
                        app.auto_invite_retry_cooldown_ms = 0;
                        app.auto_invite_max_retries = 0;
                        changed = true;
                    }
                    if ui
                        .small_button("[SLOW HOST (3s / 5s × 3)]")
                        .on_hover_text("Wait 3s before inviting/accepting, retry every 5s up to 3 times")
                        .clicked()
                    {
                        app.auto_invite_delay_ms = 3000;
                        app.auto_invite_retry_cooldown_ms = 5000;
                        app.auto_invite_max_retries = 3;
                        changed = true;
                    }
                    if ui
                        .small_button("[5s / 8s × 3]")
                        .on_hover_text("Wait 5s before inviting/accepting, retry every 8s up to 3 times")
                        .clicked()
                    {
                        app.auto_invite_delay_ms = 5000;
                        app.auto_invite_retry_cooldown_ms = 8000;
                        app.auto_invite_max_retries = 3;
                        changed = true;
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(egui::RichText::new("DELAY:").color(theme::TEXT_MUTED).small());
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut app.auto_invite_delay_ms)
                                .range(0..=osf_core::config::MAX_AUTO_INVITE_DELAY_MS)
                                .speed(250.0)
                                .suffix(" ms"),
                        )
                        .changed();
                    ui.label(
                        egui::RichText::new("COOLDOWN:")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut app.auto_invite_retry_cooldown_ms)
                                .range(0..=osf_core::config::MAX_AUTO_INVITE_RETRY_COOLDOWN_MS)
                                .speed(250.0)
                                .suffix(" ms"),
                        )
                        .changed();
                    ui.label(
                        egui::RichText::new("MAX RETRIES:")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                    changed |= ui
                        .add(
                            egui::DragValue::new(&mut app.auto_invite_max_retries)
                                .range(0..=osf_core::config::MAX_AUTO_INVITE_MAX_RETRIES),
                        )
                        .changed();
                });
                ui.label(
                    egui::RichText::new(
                        "Optional delay/retry for hosts that expose a lobby before finishing setup (e.g. Ale & Tale Tavern). Retries require Cooldown > 0 and Max Retries > 0.",
                    )
                    .color(theme::TEXT_MUTED)
                    .small(),
                );
                if changed {
                    app.save_profile();
                }
            });
            ui.add_space(4.0);
        }
        if ui
            .checkbox(&mut app.hide_gui_presence, "Hide GUI presence in rooms")
            .changed()
        {
            app.save_profile();
            app.restart_all_room_listeners();
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("[DOWNLOAD WRAPPERS]").clicked() {
                app.open_wrapper_download_modal();
            }
            let update_checking = app.update_checking.is_busy();
            let update_applying = app.update_applying.is_busy();
            let check_label = if update_applying {
                "[UPDATING...]"
            } else if update_checking {
                "[CHECKING...]"
            } else {
                "[CHECK FOR UPDATES]"
            };
            if ui
                .add_enabled(
                    !update_checking && !update_applying,
                    egui::Button::new(check_label),
                )
                .clicked()
            {
                app.trigger_check_for_updates(true);
            }
            if app.available_update.is_some()
                && ui
                    .add_enabled(
                        !update_applying,
                        egui::Button::new("[UPDATE & RESTART]"),
                    )
                    .clicked()
            {
                app.trigger_apply_update();
            }
            let ver_text = match &app.update_status_msg {
                Some(msg) => format!("v{} — {msg}", osf_core::self_updater::current_version()),
                None => format!("v{}", osf_core::self_updater::current_version()),
            };
            ui.label(
                egui::RichText::new(ver_text)
                    .color(if app.available_update.is_some() {
                        theme::STATUS_GREEN
                    } else {
                        theme::TEXT_MUTED
                    })
                    .small(),
            );
        });
    });
}

fn render_window_alerts(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    theme::section_card(ui, "WINDOW & STARTUP", None, |ui| {
        if ui
            .checkbox(
                &mut app.close_to_tray,
                "Close to system tray (keep rooms & Virtual LAN running)",
            )
            .changed()
        {
            app.save_profile();
        }
        if ui
            .checkbox(&mut app.start_in_tray, "Start minimized to tray")
            .changed()
        {
            if app.launch_on_startup {
                app.apply_autostart_setting();
            } else {
                app.save_profile();
            }
        }
        if ui
            .checkbox(&mut app.launch_on_startup, "Launch on OS startup")
            .changed()
        {
            app.apply_autostart_setting();
        }
        if !app.saved_rooms.is_empty() {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new("ALWAYS-ON PERMANENT ROOMS (AUTO-START VLAN):")
                    .color(theme::TEXT_MUTED)
                    .small(),
            );
            let saved_snapshot: Vec<(String, String, bool)> = app
                .saved_rooms
                .iter()
                .map(|s| (s.id.clone(), s.label.clone(), s.auto_connect_on_startup))
                .collect();
            for (sid, label, mut enabled) in saved_snapshot {
                ui.indent(("always_on_room", &sid), |ui| {
                    if ui
                        .checkbox(&mut enabled, format!("{label} — auto-connect VLAN on startup"))
                        .changed()
                    {
                        app.set_saved_room_auto_connect(&sid, enabled);
                    }
                });
            }
            ui.label(
                egui::RichText::new(
                    "Headless servers (no GUI): run `osf-vlan --daemon --config-dir <dir>` (or `--service --config-dir <dir>` on Windows) with live .ini hot-reload.",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            );
        }
        if ui
            .checkbox(
                &mut app.uri_scheme_registered,
                "Register osf:// invite links (1-click browser/chat join, per-user)",
            )
            .changed()
        {
            match deeplink::set_uri_scheme_registered(app.uri_scheme_registered) {
                Ok(()) => {
                    app.auto_register_uri_scheme = app.uri_scheme_registered;
                    app.save_profile();
                    app.set_status(if app.uri_scheme_registered {
                        "REGISTERED OSF:// INVITE LINK HANDLER"
                    } else {
                        "UNREGISTERED OSF:// INVITE LINK HANDLER"
                    });
                }
                Err(e) => {
                    app.uri_scheme_registered = deeplink::is_uri_scheme_registered();
                    app.set_status(format!("OSF:// REGISTRATION ERR: {e}"));
                }
            }
        }
    });

    ui.add_space(8.0);
    theme::section_card(
        ui,
        "DESKTOP NOTIFICATIONS",
        Some("Shown when minimized or unfocused."),
        |ui| {
            if ui
                .checkbox(&mut app.desktop_notifications, "Enable desktop notifications")
                .changed()
            {
                app.save_profile();
            }
            ui.add_enabled_ui(app.desktop_notifications, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(16.0);
                    if ui
                        .checkbox(&mut app.notify_peer_approvals, "Peer approvals")
                        .changed()
                    {
                        app.save_profile();
                    }
                    if ui
                        .checkbox(&mut app.notify_incoming_transfers, "Incoming transfers")
                        .changed()
                    {
                        app.save_profile();
                    }
                    if ui
                        .checkbox(&mut app.notify_room_chat, "Room chat")
                        .changed()
                    {
                        app.save_profile();
                    }
                });
            });
        },
    );

    ui.add_space(8.0);
    theme::section_card(ui, "APPLICATION CONTROLS", None, |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(app.tray.is_active(), egui::Button::new("[HIDE TO TRAY]"))
                .clicked()
            {
                app.hide_to_tray(ui.ctx());
            }
            if ui
                .button("[QUIT APP]")
                .on_hover_text("Exit completely (even if Close to System Tray is enabled)")
                .clicked()
            {
                app.quit_application(ui.ctx());
            }
            if !app.tray.is_active() {
                ui.label(
                    egui::RichText::new("System tray unavailable in current environment")
                        .color(theme::TEXT_MUTED)
                        .small(),
                );
            }
        });
    });
}

fn render_transfers_friends(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    theme::section_card(ui, "FILE TRANSFERS", None, |ui| {
        theme::kv_row(ui, "DOWNLOAD DIR", 116.0, |ui| {
            ui.horizontal_wrapped(|ui| {
                let w = (ui.available_width() - 220.0).max(200.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut app.default_download_dir)
                        .hint_text("Prompt Save As every time (or choose default folder)")
                        .desired_width(w),
                );
                if resp.lost_focus() {
                    app.save_profile();
                }
                if ui.button("[BROWSE...]").clicked() {
                    if let Some(dir) = rfd::FileDialog::new()
                        .set_title("Select default download folder")
                        .pick_folder()
                    {
                        app.default_download_dir = dir.display().to_string();
                        app.save_profile();
                        app.set_status(format!(
                            "DEFAULT DOWNLOAD DIR -> {}",
                            app.default_download_dir
                        ));
                    }
                }
                let has_dir = !app.default_download_dir.trim().is_empty();
                if ui
                    .add_enabled(has_dir, egui::Button::new("[OPEN]"))
                    .clicked()
                {
                    let p = std::path::PathBuf::from(app.default_download_dir.trim());
                    app.open_transfer_folder(&p);
                }
                if ui
                    .add_enabled(has_dir, egui::Button::new("[CLEAR]"))
                    .clicked()
                {
                    app.default_download_dir.clear();
                    app.save_profile();
                    app.set_status("CLEARED DEFAULT DOWNLOAD DIR");
                }
            });
        });
        ui.add_space(4.0);
        if ui
            .checkbox(
                &mut app.auto_accept_trusted_transfers,
                "Auto-accept transfers from trusted / allowlisted peers",
            )
            .changed()
        {
            app.save_profile();
        }
        if app.auto_accept_trusted_transfers && app.default_download_dir.trim().is_empty() {
            ui.label(
                egui::RichText::new(
                    "Set Download Dir above to enable automatic saving without a Save As prompt.",
                )
                .color(theme::STATUS_ORANGE)
                .small(),
            );
        }
    });

    ui.add_space(8.0);
    theme::section_card(
        ui,
        "FRIENDS // ADDRESS BOOK (ED25519)",
        Some("Save nicknames and trusted status by Ed25519 public key across all rooms."),
        |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_friend_nickname)
                        .hint_text("Nickname")
                        .desired_width(130.0),
                );
                let key_w = (ui.available_width() - 125.0).max(220.0);
                ui.add(
                    egui::TextEdit::singleline(&mut app.new_friend_pubkey_hex)
                        .hint_text("64-hex Ed25519 public key or osf1:...")
                        .desired_width(key_w),
                );
                if ui.button("[+ ADD FRIEND]").clicked() {
                    let phex = app.new_friend_pubkey_hex.clone();
                    let nick = app.new_friend_nickname.clone();
                    match app.upsert_friend(&phex, &nick, true) {
                        Ok(saved) => {
                            app.new_friend_nickname.clear();
                            app.new_friend_pubkey_hex.clear();
                            app.friend_book_error = None;
                            app.set_status(format!("ADDED FRIEND {saved}"));
                        }
                        Err(e) => {
                            app.friend_book_error = Some(e);
                        }
                    }
                }
            });
            if let Some(ref err) = app.friend_book_error {
                ui.label(egui::RichText::new(err).color(theme::STATUS_RED).small());
            }
            ui.add_space(4.0);
            if app.friends.is_empty() {
                ui.label(
                    egui::RichText::new(
                        "No saved friends yet — use [NICK] or [TRUST] on any peer row.",
                    )
                    .color(theme::TEXT_MUTED)
                    .small(),
                );
            } else {
                let friends_copy = app.friends.clone();
                let mut toggle_trust: Option<(String, String, bool)> = None;
                let mut edit_friend: Option<(String, String)> = None;
                let mut remove_key: Option<String> = None;
                for f in &friends_copy {
                    let fp = parse_pubkey_hex(&f.pubkey_hex)
                        .map(|pk| pubkey_fingerprint(&pk))
                        .unwrap_or_else(|_| "KEY".to_string());
                    ui.horizontal_wrapped(|ui| {
                        let mut trusted = f.trusted;
                        if ui
                            .checkbox(&mut trusted, "TRUSTED")
                            .on_hover_text("Auto-approve and allowlist this peer across rooms")
                            .clicked()
                        {
                            toggle_trust = Some((f.pubkey_hex.clone(), f.nickname.clone(), trusted));
                        }
                        ui.label(
                            egui::RichText::new(&f.nickname)
                                .color(if f.trusted {
                                    theme::STATUS_GREEN
                                } else {
                                    Color32::WHITE
                                })
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(format!("[{fp}]"))
                                .color(theme::TEXT_MUTED)
                                .small(),
                        )
                        .on_hover_text(&f.pubkey_hex);
                        if ui.small_button("[EDIT]").clicked() {
                            edit_friend = Some((f.pubkey_hex.clone(), f.nickname.clone()));
                        }
                        if ui.small_button("[COPY KEY]").clicked() {
                            ui.ctx().copy_text(f.pubkey_hex.clone());
                            app.set_status(format!("COPIED KEY FOR {} [{fp}]", f.nickname));
                        }
                        if ui.small_button("[REMOVE]").clicked() {
                            remove_key = Some(f.pubkey_hex.clone());
                        }
                    });
                }
                if let Some((phex, nick, trusted)) = toggle_trust {
                    let _ = app.upsert_friend(&phex, &nick, trusted);
                }
                if let Some((phex, nick)) = edit_friend {
                    app.open_friend_edit_modal(&phex, &nick);
                }
                if let Some(phex) = remove_key {
                    app.remove_friend(&phex);
                }
            }
        },
    );
}

fn render_vlan_service(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    theme::section_card(
        ui,
        "VIRTUAL LAN SERVICE (OPT-IN UNPRIVILEGED HELPER)",
        None,
        |ui| {
            let svc = app.vlan_service_status.clone();
            let (svc_conn, svc_badge) = match &svc.state {
                VlanServiceState::ServiceRunning { .. } => {
                    if svc.on_demand_enabled {
                        (ConnStatus::Connected, "SERVICE ACTIVE (ON-DEMAND)")
                    } else {
                        (ConnStatus::Degraded, "SERVICE RUNNING (ALWAYS-ON)")
                    }
                }
                VlanServiceState::ServiceOnDemandReady => {
                    (ConnStatus::Connected, "SERVICE READY (ON-DEMAND)")
                }
                VlanServiceState::LinuxCapHelperReady { .. } => {
                    (ConnStatus::Connected, "CAP_NET_ADMIN READY")
                }
                VlanServiceState::ElevatedDirect => (ConnStatus::Connected, "ELEVATED DIRECT"),
                VlanServiceState::ServiceInstalledStopped => {
                    (ConnStatus::Degraded, "SERVICE STOPPED")
                }
                VlanServiceState::ServiceOutdated { .. } => {
                    (ConnStatus::Degraded, "UPDATE RECOMMENDED")
                }
                VlanServiceState::NotInstalled => (ConnStatus::Disconnected, "NOT INSTALLED"),
            };
            ui.horizontal_wrapped(|ui| {
                theme::status_indicator(ui, svc_conn, svc_badge);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(&svc.detail)
                            .color(theme::TEXT_MUTED)
                            .small(),
                    )
                    .wrap(),
                );
            });
            ui.add_space(6.0);
            let busy = app.vlan_service_busy.is_busy();
            ui.horizontal_wrapped(|ui| {
                match &svc.state {
                    VlanServiceState::ServiceRunning { .. } if !svc.on_demand_enabled => {
                        if ui
                            .add_enabled(!busy, egui::Button::new("[SWITCH TO ON-DEMAND]"))
                            .on_hover_text("Configure service as Manual + auto-stop when idle")
                            .clicked()
                        {
                            app.open_vlan_service_modal(None);
                        }
                    }
                    VlanServiceState::ServiceInstalledStopped => {
                        if ui
                            .add_enabled(!busy, egui::Button::new("[START SERVICE]"))
                            .clicked()
                        {
                            app.trigger_start_vlan_service();
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("[SWITCH TO ON-DEMAND]"))
                            .clicked()
                        {
                            app.open_vlan_service_modal(None);
                        }
                    }
                    VlanServiceState::ServiceOutdated { .. } => {
                        if ui
                            .add_enabled(!busy, egui::Button::new("[UPDATE SERVICE...]"))
                            .clicked()
                        {
                            app.open_vlan_service_modal(None);
                        }
                    }
                    VlanServiceState::NotInstalled => {
                        if ui
                            .add_enabled(!busy, egui::Button::new("[SETUP SERVICE...]"))
                            .clicked()
                        {
                            app.open_vlan_service_modal(None);
                        }
                    }
                    _ => {}
                }
                if cfg!(target_os = "windows") && !svc.wintun_present {
                    if ui
                        .add_enabled(!busy, egui::Button::new("[DOWNLOAD WINTUN.DLL]"))
                        .on_hover_text(
                            "Download official wintun-0.14.1.zip from wintun.net, verify SHA-256, and extract wintun.dll",
                        )
                        .clicked()
                    {
                        app.trigger_download_wintun();
                    }
                }
                if svc.is_removable() {
                    let remove_lbl = if cfg!(target_os = "windows") {
                        "[REMOVE SERVICE]"
                    } else {
                        "[REVOKE CAP_NET_ADMIN]"
                    };
                    if ui
                        .add_enabled(!busy, egui::Button::new(remove_lbl))
                        .clicked()
                    {
                        app.trigger_uninstall_vlan_service();
                    }
                }
                let refreshing = app.vlan_service_refreshing.is_busy();
                let refresh_label = if refreshing {
                    "[REFRESHING...]"
                } else {
                    "[REFRESH]"
                };
                if ui
                    .add_enabled(!refreshing, egui::Button::new(refresh_label))
                    .clicked()
                {
                    app.refresh_vlan_service_status();
                }
                if ui
                    .button("[COPY REMOVAL CMD]")
                    .on_hover_text("Copy standalone removal command (run in Administrator PowerShell on Windows)")
                    .clicked()
                {
                    ui.ctx().copy_text(standalone_removal_command());
                    app.set_status("COPIED STANDALONE REMOVAL COMMAND");
                }
            });
        },
    );
}
