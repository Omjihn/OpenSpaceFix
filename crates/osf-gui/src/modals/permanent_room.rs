use crate::app::OsfGuiApp;
use crate::deeplink::{validate_room_relay_override, validate_room_signal_override};
use crate::modals::firewall_rules::{render_firewall_switcher_combo, SwitcherAction};
use crate::modals::invite_confirm::MAX_PASSPHRASE_BYTES;
use crate::rooms::{
    reconcile_approved_pubkeys_on_edit, AllowedPeerEntry, RoomSession, SavedRoomProfile,
};
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::rendezvous::{generate_room_code_with_len, normalize_room_code};
use osf_vlan::{parse_pubkey_hex, pubkey_fingerprint};
use zeroize::Zeroize;

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.perm_modal_open {
        return;
    }

    let mut open = app.perm_modal_open;
    let mut save_clicked = false;
    let mut delete_clicked = false;
    let mut cancel_clicked = false;
    let mut open_fw_editor = false;
    let mut export_ini_clicked = false;
    let is_editing = app.perm_modal_edit_id.is_some();
    let fw_profiles = app.firewall_profiles.clone();

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(560.0).max(320.0);
    let max_h = (screen.height() - 64.0).max(260.0);

    let title = if is_editing {
        "EDIT PERMANENT ROOM"
    } else {
        "NEW PERMANENT ROOM"
    };

    egui::Window::new(title)
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new("SAVED ENCRYPTED ROOM (CHACHA20-POLY1305 E2EE)")
                    .color(Color32::WHITE)
                    .strong(),
            );
            ui.separator();

            egui::ScrollArea::vertical()
                .id_salt("perm_room_modal_scroll")
                .max_height((max_h - 100.0).max(140.0))
                .show(ui, |ui| {
                    let edit_w = (ui.available_width() - 140.0).clamp(150.0, 320.0);
                    egui::Grid::new("perm_room_grid")
                        .num_columns(2)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("LABEL:");
                            ui.add(
                                egui::TextEdit::singleline(&mut app.perm_modal_label)
                                    .hint_text("e.g. Home Server / Ollama VPN")
                                    .desired_width(edit_w),
                            );
                            ui.end_row();

                            ui.label("ROOM_CODE (6-32):");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut app.perm_modal_code)
                                        .desired_width((edit_w - 86.0).max(100.0)),
                                );
                                if ui.button("[GEN]").clicked() {
                                    app.perm_modal_code = generate_room_code_with_len(
                                        app.permanent_room_code_length,
                                    );
                                }
                            });
                            ui.end_row();

                            ui.label("PASSPHRASE (OPT):");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut app.perm_modal_passphrase)
                                        .password(!app.perm_modal_show_pass)
                                        .char_limit(MAX_PASSPHRASE_BYTES)
                                        .hint_text("Argon2id PSK (optional)")
                                        .desired_width((edit_w - 64.0).max(100.0)),
                                );
                                let vis_lbl = if app.perm_modal_show_pass {
                                    "[HIDE]"
                                } else {
                                    "[SHOW]"
                                };
                                if ui.button(vis_lbl).clicked() {
                                    app.perm_modal_show_pass = !app.perm_modal_show_pass;
                                }
                            });
                            ui.end_row();

                            ui.label("FIREWALL:");
                            ui.horizontal(|ui| {
                                if let Some(action) = render_firewall_switcher_combo(
                                    ui,
                                    "perm_modal_fw_combo",
                                    (edit_w - 86.0).max(120.0),
                                    &app.perm_modal_firewall,
                                    &fw_profiles,
                                ) {
                                    match action {
                                        SwitcherAction::Selected(sel) => {
                                            app.perm_modal_preset_idx = sel.legacy_preset_idx();
                                            app.perm_modal_firewall = sel;
                                        }
                                        SwitcherAction::OpenEditor => open_fw_editor = true,
                                    }
                                }
                                if ui.button("[RULES...]").clicked() {
                                    open_fw_editor = true;
                                }
                            });
                            ui.end_row();
                        });

                    let owner_preview = app.perm_modal_owner_pubkey.trim().to_string();
                    if owner_preview.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.label(
                                egui::RichText::new(
                                    "OWNERSHIP: UNBOUND — any stranger with this code could occupy it first.",
                                )
                                .color(theme::STATUS_ORANGE)
                                .small(),
                            );
                            if ui
                                .small_button("[BIND TO MY KEY]")
                                .on_hover_text("Bind this room to your Ed25519 identity")
                                .clicked()
                            {
                                app.perm_modal_owner_pubkey = app.local_pubkey_hex.clone();
                            }
                        });
                    } else {
                        match parse_pubkey_hex(&owner_preview) {
                            Ok(pk) => {
                                let canonical = hex::encode(pk);
                                let fp = pubkey_fingerprint(&pk);
                                let msg = if canonical.eq_ignore_ascii_case(&app.local_pubkey_hex) {
                                    format!("OWNERSHIP: BOUND TO YOU [{fp}]")
                                } else if let Some(friend) = app.friend_by_pubkey(&canonical) {
                                    format!("OWNERSHIP: BOUND TO {} [{fp}]", friend.nickname)
                                } else {
                                    format!("OWNERSHIP: BOUND TO REMOTE OWNER [{fp}]")
                                };
                                ui.label(
                                    egui::RichText::new(msg)
                                        .color(theme::STATUS_GREEN)
                                        .small(),
                                );
                            }
                            Err(err) => {
                                ui.label(
                                    egui::RichText::new(format!("INVALID OWNER_PUBKEY: {err}"))
                                        .color(theme::STATUS_RED)
                                        .small(),
                                );
                            }
                        }
                    }

                    ui.add_space(4.0);
                    egui::CollapsingHeader::new("ADVANCED (OWNER KEY & CUSTOM SERVERS)")
                        .id_salt("perm_room_advanced")
                        .default_open(false)
                        .show(ui, |ui| {
                            egui::Grid::new("perm_room_advanced_grid")
                                .num_columns(2)
                                .spacing([12.0, 6.0])
                                .show(ui, |ui| {
                                    ui.label("SIGNAL_SERVER (OPT):");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut app.perm_modal_signal_server)
                                            .hint_text("e.g. tls://<host>:39660?pin=<sha256> or public")
                                            .desired_width(edit_w),
                                    );
                                    ui.end_row();

                                    ui.label("RELAY_SERVER (OPT):");
                                    ui.add(
                                        egui::TextEdit::singleline(&mut app.perm_modal_relay_server)
                                            .hint_text("e.g. auto or <host>:39661 (blank = global)")
                                            .desired_width(edit_w),
                                    );
                                    ui.end_row();

                                    ui.label("OWNER_PUBKEY:");
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut app.perm_modal_owner_pubkey)
                                                .hint_text("64-hex Ed25519 owner key (blank = unbound)")
                                                .desired_width((edit_w - 138.0).max(90.0)),
                                        );
                                        if ui
                                            .small_button("[MY KEY]")
                                            .on_hover_text("Bind this room to your Ed25519 identity")
                                            .clicked()
                                        {
                                            app.perm_modal_owner_pubkey = app.local_pubkey_hex.clone();
                                        }
                                        if ui.small_button("[CLEAR]").clicked() {
                                            app.perm_modal_owner_pubkey.clear();
                                        }
                                    });
                                    ui.end_row();
                                });
                        });

                    ui.add_space(6.0);
                    let has_strong = !app.perm_modal_passphrase.trim().is_empty()
                        || !app.perm_modal_allowlist.is_empty();
                    if has_strong {
                        ui.checkbox(
                            &mut app.perm_modal_manual_approval,
                            "REQUIRE MANUAL HOST APPROVAL EVEN WITH AUTH",
                        );
                    } else {
                        let mut locked = true;
                        ui.add_enabled(
                            false,
                            egui::Checkbox::new(
                                &mut locked,
                                "MANUAL HOST APPROVAL (MANDATORY WITHOUT PASSPHRASE OR KEY ALLOWLIST)",
                            ),
                        );
                    }

                    ui.separator();
                    ui.label(
                        egui::RichText::new("ED25519 PUBLIC-KEY ALLOWLIST")
                            .color(Color32::WHITE)
                            .strong(),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "YOUR FINGERPRINT: {}  (USE [COPY MY KEY] TO SHARE)",
                            app.local_fingerprint
                        ))
                        .color(theme::TEXT_MUTED)
                        .small(),
                    );

                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.perm_modal_new_key_label)
                                .hint_text("Peer label")
                                .desired_width(105.0),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut app.perm_modal_new_key_hex)
                                .hint_text("64-hex Ed25519 public key (or osf1:...)")
                                .desired_width(240.0),
                        );
                        if ui.button("[+ ADD KEY]").clicked() {
                            match parse_pubkey_hex(&app.perm_modal_new_key_hex) {
                                Ok(pk) => {
                                    let canonical = hex::encode(pk);
                                    if !app
                                        .perm_modal_allowlist
                                        .iter()
                                        .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
                                    {
                                        let lbl = if app.perm_modal_new_key_label.trim().is_empty()
                                        {
                                            pubkey_fingerprint(&pk)
                                        } else {
                                            app.perm_modal_new_key_label.trim().to_string()
                                        };
                                        app.perm_modal_allowlist.push(AllowedPeerEntry {
                                            label: lbl,
                                            pubkey_hex: canonical,
                                        });
                                    }
                                    app.perm_modal_new_key_label.clear();
                                    app.perm_modal_new_key_hex.clear();
                                    app.perm_modal_error = None;
                                }
                                Err(err) => {
                                    app.perm_modal_error = Some(format!("INVALID KEY: {err}"));
                                }
                            }
                        }
                    });

                    let mut remove_idx: Option<usize> = None;
                    for (i, entry) in app.perm_modal_allowlist.iter().enumerate() {
                        let fp = parse_pubkey_hex(&entry.pubkey_hex)
                            .map(|pk| pubkey_fingerprint(&pk))
                            .unwrap_or_else(|_| "INVALID".to_string());
                        ui.horizontal(|ui| {
                            ui.label(format!("• {}  [{}]", entry.label, fp));
                            if ui.small_button("[REMOVE]").clicked() {
                                remove_idx = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove_idx {
                        app.perm_modal_allowlist.remove(i);
                    }

                    let allow_friend_candidates: Vec<_> = app
                        .friends
                        .iter()
                        .filter(|f| {
                            !app.perm_modal_allowlist
                                .iter()
                                .any(|a| a.pubkey_hex.eq_ignore_ascii_case(&f.pubkey_hex))
                        })
                        .cloned()
                        .collect();
                    if !allow_friend_candidates.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("ADD FRIEND:")
                                    .color(theme::TEXT_MUTED)
                                    .small(),
                            );
                            for f in allow_friend_candidates {
                                if ui.small_button(format!("[+ {}]", f.nickname)).clicked() {
                                    app.perm_modal_allowlist.push(AllowedPeerEntry {
                                        label: f.nickname,
                                        pubkey_hex: f.pubkey_hex,
                                    });
                                }
                            }
                        });
                    }

                    ui.separator();
                    ui.label(
                        egui::RichText::new("CO-HOST PRIORITY LIST (FAILOVER & PEER APPROVAL)")
                            .color(Color32::WHITE)
                            .strong(),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Co-hosts can approve pending peers and take over in priority order if the host leaves.",
                        )
                        .color(theme::TEXT_MUTED)
                        .small(),
                    );

                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut app.perm_modal_new_co_host_label)
                                .hint_text("Co-host label")
                                .desired_width(105.0),
                        );
                        ui.add(
                            egui::TextEdit::singleline(&mut app.perm_modal_new_co_host_hex)
                                .hint_text("64-hex Ed25519 public key (or osf1:...)")
                                .desired_width(240.0),
                        );
                        if ui.button("[+ ADD CO-HOST]").clicked() {
                            match parse_pubkey_hex(&app.perm_modal_new_co_host_hex) {
                                Ok(pk) => {
                                    let canonical = hex::encode(pk);
                                    if !app
                                        .perm_modal_co_hosts
                                        .iter()
                                        .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&canonical))
                                    {
                                        let lbl = if app
                                            .perm_modal_new_co_host_label
                                            .trim()
                                            .is_empty()
                                        {
                                            pubkey_fingerprint(&pk)
                                        } else {
                                            app.perm_modal_new_co_host_label.trim().to_string()
                                        };
                                        app.perm_modal_co_hosts.push(AllowedPeerEntry {
                                            label: lbl,
                                            pubkey_hex: canonical,
                                        });
                                    }
                                    app.perm_modal_new_co_host_label.clear();
                                    app.perm_modal_new_co_host_hex.clear();
                                    app.perm_modal_error = None;
                                }
                                Err(err) => {
                                    app.perm_modal_error =
                                        Some(format!("INVALID CO-HOST KEY: {err}"));
                                }
                            }
                        }
                    });

                    let mut co_move_up: Option<usize> = None;
                    let mut co_move_down: Option<usize> = None;
                    let mut co_remove_idx: Option<usize> = None;
                    let co_len = app.perm_modal_co_hosts.len();
                    for (i, entry) in app.perm_modal_co_hosts.iter().enumerate() {
                        let fp = parse_pubkey_hex(&entry.pubkey_hex)
                            .map(|pk| pubkey_fingerprint(&pk))
                            .unwrap_or_else(|_| "INVALID".to_string());
                        ui.horizontal(|ui| {
                            ui.label(format!("#{} {}  [{}]", i + 1, entry.label, fp));
                            if i > 0 && ui.small_button("[UP]").clicked() {
                                co_move_up = Some(i);
                            }
                            if i + 1 < co_len && ui.small_button("[DN]").clicked() {
                                co_move_down = Some(i);
                            }
                            if ui.small_button("[REMOVE]").clicked() {
                                co_remove_idx = Some(i);
                            }
                        });
                    }
                    if let Some(i) = co_move_up {
                        app.perm_modal_co_hosts.swap(i, i - 1);
                    } else if let Some(i) = co_move_down {
                        app.perm_modal_co_hosts.swap(i, i + 1);
                    } else if let Some(i) = co_remove_idx {
                        app.perm_modal_co_hosts.remove(i);
                    }

                    let cohost_friend_candidates: Vec<_> = app
                        .friends
                        .iter()
                        .filter(|f| {
                            !app.perm_modal_co_hosts
                                .iter()
                                .any(|c| c.pubkey_hex.eq_ignore_ascii_case(&f.pubkey_hex))
                        })
                        .cloned()
                        .collect();
                    if !cohost_friend_candidates.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("ADD FRIEND:")
                                    .color(theme::TEXT_MUTED)
                                    .small(),
                            );
                            for f in cohost_friend_candidates {
                                if ui.small_button(format!("[+ {}]", f.nickname)).clicked() {
                                    app.perm_modal_co_hosts.push(AllowedPeerEntry {
                                        label: f.nickname,
                                        pubkey_hex: f.pubkey_hex,
                                    });
                                }
                            }
                        });
                    }

                    if let Some(ref err) = app.perm_modal_error {
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new(err).color(theme::STATUS_RED));
                    }

                    ui.separator();
                    ui.label(
                        egui::RichText::new("ALWAYS-ON & HEADLESS DEPLOYMENT")
                            .color(Color32::WHITE)
                            .strong(),
                    );
                    ui.checkbox(
                        &mut app.perm_modal_auto_connect,
                        "AUTO-CONNECT VIRTUAL LAN ON STARTUP (ALWAYS-ON / TRAY)",
                    );
                    if app.perm_modal_auto_connect {
                        if !app.launch_on_startup {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "OS login autostart is currently off.",
                                    )
                                    .color(theme::TEXT_MUTED)
                                    .small(),
                                );
                                if ui.small_button("[ENABLE OS STARTUP + TRAY]").clicked() {
                                    app.launch_on_startup = true;
                                    app.start_in_tray = true;
                                    app.close_to_tray = true;
                                    app.apply_autostart_setting();
                                }
                            });
                        }
                        if !has_strong || app.perm_modal_manual_approval {
                            ui.label(
                                egui::RichText::new(
                                    "Note: unattended reconnect works best with a passphrase or Ed25519 allowlist and manual approval disabled.",
                                )
                                .color(theme::STATUS_ORANGE)
                                .small(),
                            );
                        }
                    }
                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .small_button("[EXPORT HEADLESS .INI...]")
                            .on_hover_text(
                                "Export this room for `osf-vlan --daemon --config <file>` (or Linux systemd / Windows service)",
                            )
                            .clicked()
                        {
                            export_ini_clicked = true;
                        }
                        ui.checkbox(
                            &mut app.perm_modal_export_include_pass,
                            egui::RichText::new("Include passphrase (local PC only)").small(),
                        );
                    });
                });

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("[SAVE & CONNECT]").clicked() {
                    save_clicked = true;
                }
                if is_editing && ui.button("[DELETE ROOM]").clicked() {
                    delete_clicked = true;
                }
                if ui.button("[CANCEL]").clicked() {
                    cancel_clicked = true;
                }
            });
        });

    if open_fw_editor {
        app.open_firewall_modal_for_perm_modal();
    }

    if export_ini_clicked {
        match normalize_room_code(&app.perm_modal_code) {
            Ok(code) => {
                let existing_saved = app
                    .perm_modal_edit_id
                    .as_deref()
                    .and_then(|eid| app.saved_rooms.iter().find(|s| s.id == eid).cloned());
                let label = if app.perm_modal_label.trim().is_empty() {
                    format!("Room {}", &code[..code.len().min(8)])
                } else {
                    app.perm_modal_label.trim().to_string()
                };
                let owner_pubkey = {
                    let trimmed = app.perm_modal_owner_pubkey.trim();
                    if trimmed.is_empty() {
                        None
                    } else {
                        match parse_pubkey_hex(trimmed) {
                            Ok(pk) => Some(hex::encode(pk)),
                            Err(err) => {
                                app.perm_modal_error = Some(format!("INVALID OWNER_PUBKEY: {err}"));
                                return;
                            }
                        }
                    }
                };
                let temp_saved = SavedRoomProfile {
                    id: app
                        .perm_modal_edit_id
                        .clone()
                        .unwrap_or_else(|| "export".to_string()),
                    label,
                    room_code: code,
                    passphrase: {
                        let trimmed = app.perm_modal_passphrase.trim();
                        if trimmed.len() > MAX_PASSPHRASE_BYTES {
                            app.perm_modal_error = Some(format!(
                                "PASSPHRASE MUST BE AT MOST {MAX_PASSPHRASE_BYTES} BYTES"
                            ));
                            return;
                        }
                        (!trimmed.is_empty()).then(|| trimmed.to_string())
                    },
                    allowed_pubkeys: app.perm_modal_allowlist.clone(),
                    approved_pubkeys: existing_saved
                        .as_ref()
                        .map(|s| s.approved_pubkeys.clone())
                        .unwrap_or_default(),
                    co_hosts: app.perm_modal_co_hosts.clone(),
                    owner_pubkey,
                    require_manual_approval: app.perm_modal_manual_approval,
                    vlan_preset_idx: app.perm_modal_firewall.legacy_preset_idx(),
                    vlan_custom_ip: existing_saved
                        .as_ref()
                        .map(|s| s.vlan_custom_ip.clone())
                        .unwrap_or_default(),
                    vlan_custom_port_start: existing_saved
                        .as_ref()
                        .map(|s| s.vlan_custom_port_start.clone())
                        .unwrap_or_else(|| "25565".to_string()),
                    vlan_custom_port_end: existing_saved
                        .as_ref()
                        .map(|s| s.vlan_custom_port_end.clone())
                        .unwrap_or_else(|| "25575".to_string()),
                    firewall_selection: Some(app.perm_modal_firewall.clone()),
                    lan_bridge: existing_saved
                        .as_ref()
                        .map(|s| s.lan_bridge.clone())
                        .unwrap_or_default(),
                    accepted_bridge_routes: existing_saved
                        .as_ref()
                        .map(|s| s.accepted_bridge_routes.clone())
                        .unwrap_or_default(),
                    signal_server: (!app.perm_modal_signal_server.trim().is_empty())
                        .then(|| app.perm_modal_signal_server.trim().to_string()),
                    relay_server: (!app.perm_modal_relay_server.trim().is_empty())
                        .then(|| app.perm_modal_relay_server.trim().to_string()),
                    auto_connect_on_startup: app.perm_modal_auto_connect,
                };
                app.export_headless_ini_for_saved(&temp_saved, app.perm_modal_export_include_pass);
            }
            Err(err) => {
                app.perm_modal_error = Some(err);
            }
        }
    }

    if cancel_clicked || !open {
        app.close_perm_modal();
        return;
    }

    if delete_clicked {
        if let Some(edit_id) = app.perm_modal_edit_id.take() {
            app.saved_rooms.retain(|s| s.id != edit_id);
            if let Some(open_id) = app
                .rooms
                .iter()
                .find(|r| r.saved_room_id.as_deref() == Some(edit_id.as_str()))
                .map(|r| r.id.clone())
            {
                app.close_room(&open_id);
            } else {
                app.save_profile();
            }
            app.set_status("DELETED PERMANENT ROOM");
        }
        app.close_perm_modal();
        return;
    }

    if save_clicked {
        let code = match normalize_room_code(&app.perm_modal_code) {
            Ok(c) => c,
            Err(err) => {
                app.perm_modal_error = Some(err);
                return;
            }
        };
        let label = if app.perm_modal_label.trim().is_empty() {
            format!("Room {}", &code[..code.len().min(8)])
        } else {
            app.perm_modal_label.trim().to_string()
        };
        let passphrase = {
            let trimmed = app.perm_modal_passphrase.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.len() > MAX_PASSPHRASE_BYTES {
                app.perm_modal_error = Some(format!(
                    "PASSPHRASE MUST BE AT MOST {MAX_PASSPHRASE_BYTES} BYTES"
                ));
                return;
            } else {
                Some(trimmed.to_string())
            }
        };
        let id = app.perm_modal_edit_id.clone().unwrap_or_else(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(1);
            format!("room-{nanos:x}")
        });

        let existing_saved = app
            .perm_modal_edit_id
            .as_deref()
            .and_then(|eid| app.saved_rooms.iter().find(|s| s.id == eid).cloned());
        let signal_server = match validate_room_signal_override(&app.perm_modal_signal_server) {
            Ok(v) => v,
            Err(err) => {
                app.perm_modal_error = Some(format!("INVALID SIGNAL_SERVER: {err}"));
                return;
            }
        };
        let relay_server = match validate_room_relay_override(&app.perm_modal_relay_server) {
            Ok(v) => v,
            Err(err) => {
                app.perm_modal_error = Some(format!("INVALID RELAY_SERVER: {err}"));
                return;
            }
        };

        let owner_pubkey = {
            let trimmed = app.perm_modal_owner_pubkey.trim();
            if trimmed.is_empty() {
                None
            } else {
                match parse_pubkey_hex(trimmed) {
                    Ok(pk) => Some(hex::encode(pk)),
                    Err(err) => {
                        app.perm_modal_error = Some(format!("INVALID OWNER_PUBKEY: {err}"));
                        return;
                    }
                }
            }
        };

        let approved_pubkeys = reconcile_approved_pubkeys_on_edit(
            existing_saved.as_ref(),
            &code,
            passphrase.as_deref(),
            &app.perm_modal_allowlist,
            &app.perm_modal_co_hosts,
        );
        let saved = SavedRoomProfile {
            id: id.clone(),
            label: label.clone(),
            room_code: code.clone(),
            passphrase,
            allowed_pubkeys: app.perm_modal_allowlist.clone(),
            approved_pubkeys,
            co_hosts: app.perm_modal_co_hosts.clone(),
            owner_pubkey,
            require_manual_approval: app.perm_modal_manual_approval,
            vlan_preset_idx: app.perm_modal_firewall.legacy_preset_idx(),
            vlan_custom_ip: existing_saved
                .as_ref()
                .map(|s| s.vlan_custom_ip.clone())
                .unwrap_or_default(),
            vlan_custom_port_start: existing_saved
                .as_ref()
                .map(|s| s.vlan_custom_port_start.clone())
                .unwrap_or_else(|| "25565".to_string()),
            vlan_custom_port_end: existing_saved
                .as_ref()
                .map(|s| s.vlan_custom_port_end.clone())
                .unwrap_or_else(|| "25575".to_string()),
            firewall_selection: Some(app.perm_modal_firewall.clone()),
            lan_bridge: existing_saved
                .as_ref()
                .map(|s| s.lan_bridge.clone())
                .unwrap_or_default(),
            accepted_bridge_routes: existing_saved
                .as_ref()
                .map(|s| s.accepted_bridge_routes.clone())
                .unwrap_or_default(),
            signal_server,
            relay_server,
            auto_connect_on_startup: app.perm_modal_auto_connect,
        };
        if let Err(err) = saved.to_security_config() {
            app.perm_modal_error = Some(err);
            return;
        }

        if let Some(existing) = app.saved_rooms.iter_mut().find(|s| s.id == id) {
            *existing = saved.clone();
        } else {
            app.saved_rooms.push(saved.clone());
        }

        let lookup_code = existing_saved
            .as_ref()
            .map(|s| s.room_code.trim().to_ascii_uppercase())
            .unwrap_or_else(|| code.clone());

        let (live_id, reconnecting) = if let Some(open_room) = app
            .rooms
            .iter_mut()
            .find(|r| r.saved_room_id.as_deref() == Some(id.as_str()))
        {
            open_room.apply_saved_profile(&saved, &app.firewall_profiles);
            let reconnecting = open_room.chat_room.is_empty()
                || open_room.vlan_restart_pending.is_some();
            (open_room.id.clone(), reconnecting)
        } else {
            let session = RoomSession::from_saved(&saved, &app.firewall_profiles);
            let sid = session.id.clone();
            app.rooms.push(session);
            (sid, false)
        };

        app.switch_active_room(&live_id);
        app.ensure_room_listener_for(&live_id);
        app.save_profile();
        app.close_perm_modal();
        if reconnecting {
            app.set_status(format!(
                "SAVED PERMANENT ROOM {label} ({code}) — RECONNECTING..."
            ));
        } else {
            app.set_status(format!("SAVED PERMANENT ROOM {label} ({code})"));
        }

        // 1. Auto-sync non-disruptive trust/revocation fields immediately so revocations
        // take effect even if the user skips the disruptive confirmation modal.
        let sync_res = if lookup_code.eq_ignore_ascii_case(&code) {
            app.sync_patched_game_room_keys(&code)
        } else {
            app.sync_non_disruptive_trust_for_code_pair(&lookup_code, &code)
        };
        app.report_ini_sync_result(&format!("ROOM '{label}' TRUST SYNCED"), &sync_res);

        // 2. Gate disruptive fields behind confirmation modal when >=1 game config matches.
        // Skip Argon2id derivation on the GUI thread when no patched game references this room.
        if app.has_patched_game_for_room_code(&lookup_code) {
            let mut target_room_key =
                crate::rooms::derive_room_key_opt(&code, saved.passphrase.as_deref())
                    .map(hex::encode);
            let target_signal = saved.effective_signal(&app.signal_server).trim().to_string();
            let target_relay = saved.effective_relay(&app.relay_server).trim().to_string();
            let target_owner = saved.owner_pubkey.clone();
            app.queue_room_disruptive_ini_sync(
                &lookup_code,
                format!("Permanent Room '{label}' updated"),
                &code,
                target_room_key.clone(),
                &target_signal,
                &target_relay,
                target_owner,
            );
            if let Some(ref mut k) = target_room_key {
                k.zeroize();
            }
        }
    }
}
