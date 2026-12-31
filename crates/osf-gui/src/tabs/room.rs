use crate::app::{is_default_guest_name, OsfGuiApp, Tab, WorkerEvent, MODES};
use crate::deeplink;
use crate::modals::firewall_rules::{render_firewall_switcher_combo, SwitcherAction};
use crate::rooms::{
    build_display_peers, estimate_transfer_eta_secs, format_eta, sanitize_display_text,
    vlan_transport_mode_for, DisplayPeer, DisplayPeerKind, FriendEntry, RoomFirewallSelection,
    TransferDirection, TransferStatus,
};
use crate::theme::{self, ConnStatus};
use eframe::egui::{self, Color32};
use osf_core::rendezvous::{
    generate_room_code, generate_room_code_with_len, is_mqtt_signaling, is_public_mqtt_broker,
    is_valid_room_code, is_weak_keyless_room_code, query_mqtt_room, send_mqtt_chat_signed,
};
use osf_core::game_library::DiscoveredGame;
use osf_vlan::service::VlanServiceState;
use osf_vlan::{format_bytes, parse_pubkey_hex, pubkey_fingerprint};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

fn sanitize_chat_text(raw: &str) -> String {
    sanitize_display_text(raw)
}

pub fn render(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    if app.rooms.is_empty() {
        render_host_join_start(app, ui);
        return;
    }

    if !app.first_run_checklist_dismissed {
        render_first_run_checklist(app, ui, true);
        ui.add_space(4.0);
    }

    // ------------------------------------------------------------------------
    // 1. Multi-Room Switcher Strip (Quick Rooms + Permanent Rooms)
    // ------------------------------------------------------------------------
    let mut switch_to: Option<String> = None;
    let mut close_id: Option<String> = None;
    let mut open_saved_id: Option<String> = None;

    theme::toolbar_row(ui, |ui| {
        if ui.button("[+ QUICK ROOM]").clicked() {
            app.create_quick_room();
        }
        if ui.button("[+ PERMANENT]").clicked() {
            app.open_new_permanent_room_modal(None);
        }
        if !app.saved_rooms.is_empty() {
            egui::ComboBox::from_id_salt("saved_rooms_picker")
                .selected_text("SAVED ROOMS...")
                .width(135.0)
                .show_ui(ui, |ui| {
                    for s in &app.saved_rooms {
                        let short = if s.room_code.chars().count() > 10 {
                            format!("{}...", s.room_code.chars().take(8).collect::<String>())
                        } else {
                            s.room_code.clone()
                        };
                        if ui
                            .selectable_label(false, format!("{} ({})", s.label, short))
                            .clicked()
                        {
                            open_saved_id = Some(s.id.clone());
                        }
                    }
                });
        }

        ui.separator();
        ui.label("JOIN:");
        let join_resp = ui.add(
            egui::TextEdit::singleline(&mut app.join_code_input)
                .hint_text("6-32 char code")
                .desired_width(120.0),
        );
        let join_enter = join_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if ui.button("[JOIN]").clicked() || join_enter {
            let raw = app.join_code_input.trim().to_string();
            if !raw.is_empty() {
                app.join_code_input.clear();
                let is_osf_uri = raw.to_ascii_lowercase().contains("osf://");
                let invite = deeplink::extract_invite_from_text(&raw)
                    .unwrap_or_else(|| deeplink::OsfInviteLink::code_only(raw));
                if is_osf_uri {
                    app.open_deeplink_confirm(invite);
                } else {
                    app.join_room_from_invite(invite, None, true);
                }
            }
        }
        if ui
            .button("[PASTE]")
            .on_hover_text("Read room code or osf://join/... link from clipboard and join")
            .clicked()
        {
            app.paste_and_join_from_clipboard();
        }
    });

    egui::ScrollArea::horizontal()
        .id_salt("room_tabs_scroll")
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().interact_size.y = 24.0;
                for r in &app.rooms {
                    let is_active = r.id == app.active_room_id;
                    let kind_tag = if r.is_ephemeral { "Q" } else { "P" };
                    let pend_cnt = r.pending_approval_count();
                    let mut title = format!("[{kind_tag}] {}", r.label);
                    if r.is_vlan_running() {
                        if r.is_userspace_only() {
                            title.push_str(" [NO-TUN]");
                        } else {
                            title.push_str(" [VLAN]");
                        }
                    }
                    if pend_cnt > 0 {
                        title.push_str(&format!(" [!{pend_cnt}]"));
                    }
                    let file_cnt = r.pending_transfer_count();
                    if file_cnt > 0 {
                        title.push_str(&format!(" [FILE!{file_cnt}]"));
                    }
                    if r.vlan_stats
                        .ownership_mismatch
                        .lock()
                        .unwrap()
                        .is_some()
                    {
                        title.push_str(" [!OWNER]");
                    }
                    if r.unread_chat > 0 {
                        title.push_str(&format!(" ({})", r.unread_chat));
                    }

                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 3.0;
                        theme::draw_status_dot(ui, r.conn);
                        let btn = if is_active {
                            egui::Button::new(
                                egui::RichText::new(&title).color(Color32::BLACK).strong(),
                            )
                            .fill(Color32::WHITE)
                        } else {
                            egui::Button::new(&title)
                        };
                        if ui
                            .add(btn)
                            .on_hover_text(format!(
                                "Code: {} | Subnet: {}",
                                r.room_code, r.vlan_subnet_base
                            ))
                            .clicked()
                        {
                            switch_to = Some(r.id.clone());
                        }
                        if ui
                            .add(egui::Button::new("×").min_size(egui::vec2(22.0, 24.0)))
                            .on_hover_text("Leave room")
                            .clicked()
                        {
                            close_id = Some(r.id.clone());
                        }
                    });
                }
            });
        });

    if let Some(sid) = open_saved_id {
        app.open_saved_room(&sid);
    }
    if let Some(rid) = switch_to {
        app.switch_active_room(&rid);
    }
    if let Some(rid) = close_id {
        app.close_room(&rid);
    }
    ui.separator();

    let Some(active_id) = app.active_room().map(|r| r.id.clone()) else {
        return;
    };

    // ------------------------------------------------------------------------
    // 2. Focused Room Header, Variable-Length Code, & Security Status
    // ------------------------------------------------------------------------
    let mut code_changed_need_restart = false;
    let mut code_committed: Option<(String, String)> = None;
    let mut regenerate_code = false;
    let mut query_clicked = false;
    let mut copy_code: Option<String> = None;
    let mut edit_saved_id: Option<String> = None;
    let mut promote_room_id: Option<String> = None;
    let mut set_game_room_code: Option<String> = None;

    {
        let global_sig = app.signal_server.clone();
        let local_pubkey_hex = app.local_pubkey_hex.clone();
        let local_fingerprint = app.local_fingerprint.clone();
        let room = app.room_by_id_mut(&active_id).unwrap();
        let query_busy = room.query_in_flight.is_busy();
        let effective_sig = room.effective_signal(&global_sig).to_string();
        let is_ephemeral = room.is_ephemeral;
        let saved_id = room.saved_room_id.clone();

        theme::toolbar_row(ui, |ui| {
            ui.label(egui::RichText::new("ROOM CODE:").color(theme::TEXT_MUTED));
            let code_w = if room.room_code.len() > 10 {
                190.0
            } else {
                116.0
            };
            let code_resp = ui.add(
                egui::TextEdit::singleline(&mut room.room_code).desired_width(code_w),
            );
            let enter_code =
                code_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if (code_resp.changed() && is_valid_room_code(&room.room_code)) || enter_code {
                room.room_code = room.room_code.trim().to_ascii_uppercase();
                code_changed_need_restart = true;
            } else if code_resp.changed() {
                code_changed_need_restart = true;
            }
            if (code_resp.lost_focus() || enter_code) && is_valid_room_code(&room.room_code) {
                let new_code = room.room_code.trim().to_ascii_uppercase();
                if !new_code.eq_ignore_ascii_case(room.last_committed_room_code.trim()) {
                    let old_code =
                        std::mem::replace(&mut room.last_committed_room_code, new_code.clone());
                    code_committed = Some((old_code, new_code));
                }
            }

            if ui.button("[NEW]").clicked() {
                regenerate_code = true;
            }
            if ui.button("[COPY]").clicked() {
                let code = room.room_code.trim().to_ascii_uppercase();
                if !code.is_empty() {
                    copy_code = Some(code);
                }
            }
            if ui
                .button("[COPY LINK]")
                .on_hover_text("Copy osf://join/<CODE> invite link with owner key and room metadata")
                .clicked()
            {
                let code = room.room_code.trim().to_ascii_uppercase();
                if !code.is_empty() {
                    copy_code = Some(format!("__LINK__{code}"));
                }
            }
            if ui
                .add_enabled(!query_busy, egui::Button::new("[QUERY]"))
                .clicked()
            {
                query_clicked = true;
            }
            if ui
                .button("[USE FOR GAMES]")
                .on_hover_text("Use this room code for Steamworks game patching")
                .clicked()
            {
                set_game_room_code = Some(room.room_code.trim().to_ascii_uppercase());
            }
            if let Some(ref sid) = saved_id {
                if ui.button("[EDIT]").clicked() {
                    edit_saved_id = Some(sid.clone());
                }
            } else if ui
                .button("[SAVE PERMANENT]")
                .on_hover_text("Save as encrypted Permanent Room")
                .clicked()
            {
                promote_room_id = Some(room.id.clone());
            }

            let vlan_sig_ok =
                room.is_vlan_running() && room.vlan_stats.snapshot().signaling_connected;
            let (room_status, room_status_label) = match room.conn {
                ConnStatus::Connected => (ConnStatus::Connected, "CONNECTED"),
                ConnStatus::Degraded => {
                    if is_mqtt_signaling(&effective_sig) {
                        (ConnStatus::Degraded, "CONNECTING")
                    } else if vlan_sig_ok {
                        (ConnStatus::Connected, "OSF-RELAY")
                    } else {
                        (ConnStatus::Degraded, "CUSTOM SIGNAL")
                    }
                }
                ConnStatus::Disconnected => (ConnStatus::Disconnected, "DISCONNECTED"),
            };
            theme::status_indicator(ui, room_status, room_status_label);
        });

        let kind_desc = if is_ephemeral {
            "QUICK ROOM (EPHEMERAL)"
        } else {
            "PERMANENT ROOM (SAVED)"
        };
        let auth_desc = match (room.has_passphrase(), room.has_allowlist()) {
            (true, true) => format!(
                "PASSPHRASE + ALLOWLIST ({} KEY{})",
                room.allowed_pubkeys.len(),
                if room.allowed_pubkeys.len() == 1 { "" } else { "S" }
            ),
            (true, false) => "PASSPHRASE (ARGON2ID)".to_string(),
            (false, true) => format!(
                "ALLOWLIST ({} KEY{})",
                room.allowed_pubkeys.len(),
                if room.allowed_pubkeys.len() == 1 { "" } else { "S" }
            ),
            (false, false) => "OPEN (NO AUTH)".to_string(),
        };
        let approval_desc = if !room.has_strong_auth() {
            "HOST APPROVAL: MANDATORY"
        } else if room.effective_manual_approval() {
            "HOST APPROVAL: ON"
        } else {
            "HOST APPROVAL: AUTO (AUTHED)"
        };

        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 20.0),
            egui::Layout::left_to_right(egui::Align::Min),
            |ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let meta_w = (ui.available_width() - 108.0).max(120.0);
                ui.allocate_ui(egui::vec2(meta_w, 0.0), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.label(
                            egui::RichText::new(format!(
                                "{kind_desc}  |  E2EE: CHACHA20  |  {auth_desc}  |"
                            ))
                            .color(theme::TEXT_MUTED)
                            .small(),
                        );
                        let approval_color = if !room.has_strong_auth() {
                            theme::STATUS_ORANGE
                        } else {
                            theme::STATUS_GREEN
                        };
                        ui.label(egui::RichText::new(approval_desc).color(approval_color).small());

                        let (sig_tag, sig_color, sig_tip) = if is_public_mqtt_broker(&effective_sig) {
                            (
                                "SIGNAL: PUBLIC MQTT",
                                theme::STATUS_ORANGE,
                                "Public MQTT brokers can observe connection timing/IP metadata. For private rooms, use self-hosted osf-relay (tls://<host>:39660?pin=<64-hex>) or private mqtts://.",
                            )
                        } else if is_mqtt_signaling(&effective_sig) {
                            (
                                "SIGNAL: PRIVATE MQTTS",
                                theme::STATUS_GREEN,
                                "Private MQTT signaling configured. Add ?pin=<64-hex> to pin the broker TLS certificate.",
                            )
                        } else if effective_sig.to_ascii_lowercase().starts_with("tls://")
                            || effective_sig.to_ascii_lowercase().starts_with("ssl://")
                            || effective_sig.to_ascii_lowercase().starts_with("tcps://")
                            || !osf_core::mqtt_crypto::is_loopback_host(
                                effective_sig
                                    .split("://")
                                    .nth(1)
                                    .unwrap_or(&effective_sig)
                                    .split(':')
                                    .next()
                                    .unwrap_or(""),
                            )
                        {
                            (
                                "SIGNAL: OSF-RELAY TLS",
                                theme::STATUS_GREEN,
                                "Self-hosted osf-relay signaling over TLS. Use ?pin=<64-hex> for certificate pinning.",
                            )
                        } else {
                            (
                                "SIGNAL: OSF-RELAY LOCAL",
                                theme::TEXT_MUTED,
                                "Loopback osf-relay signaling endpoint.",
                            )
                        };
                        ui.label(egui::RichText::new("|").color(theme::TEXT_MUTED).small());
                        ui.label(egui::RichText::new(sig_tag).color(sig_color).small())
                            .on_hover_text(sig_tip);

                        if let Some(ref raw_owner) = room.owner_pubkey {
                            if let Ok(pk) = parse_pubkey_hex(raw_owner) {
                                let fp = pubkey_fingerprint(&pk);
                                let owner_lbl =
                                    if hex::encode(pk).eq_ignore_ascii_case(&local_pubkey_hex) {
                                        format!("|  OWNER: YOU [{fp}]")
                                    } else {
                                        format!("|  OWNER: [{fp}]")
                                    };
                                ui.label(
                                    egui::RichText::new(owner_lbl)
                                        .color(theme::TEXT_MUTED)
                                        .small(),
                                );
                                let header_snap = room.vlan_stats.snapshot();
                                if header_snap.ownership_mismatch.is_some() {
                                    ui.label(
                                        egui::RichText::new("[OWNER MISMATCH]")
                                            .color(theme::STATUS_RED)
                                            .small()
                                            .strong(),
                                    );
                                } else if room.is_vlan_running() {
                                    if header_snap.ownership_verified {
                                        ui.label(
                                            egui::RichText::new("[OWNER VERIFIED]")
                                                .color(theme::STATUS_GREEN)
                                                .small(),
                                        );
                                    } else {
                                        ui.label(
                                            egui::RichText::new("[AWAITING OWNER]")
                                                .color(theme::STATUS_ORANGE)
                                                .small(),
                                        );
                                    }
                                }
                            }
                        } else if !is_ephemeral {
                            ui.label(
                                egui::RichText::new("|  OWNER: UNBOUND")
                                    .color(theme::STATUS_ORANGE)
                                    .small(),
                            );
                        }
                    });
                });
                ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), 20.0),
                    egui::Layout::right_to_left(egui::Align::Center),
                    |ui| {
                        if ui
                            .small_button("[COPY MY KEY]")
                            .on_hover_text(format!("Fingerprint: {local_fingerprint}"))
                            .clicked()
                        {
                            ui.ctx().copy_text(local_pubkey_hex.clone());
                            copy_code = Some("__PUBKEY__".to_string());
                        }
                    },
                );
            },
        );

        if is_mqtt_signaling(&effective_sig)
            && is_weak_keyless_room_code(&room.room_code, room.has_passphrase())
        {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(
                    egui::RichText::new(
                        "SHORT KEYLESS CODE ON MQTT (<12 CHARS): public brokers allow offline room-code enumeration.",
                    )
                    .color(theme::STATUS_ORANGE)
                    .small(),
                );
                if ui
                    .small_button("[UPGRADE TO 16-CHAR]")
                    .on_hover_text("Generate a new 16-character high-entropy room code")
                    .clicked()
                {
                    regenerate_code = true;
                }
            });
        }
    }

    if regenerate_code {
        let new_code = if app
            .room_by_id(&active_id)
            .is_some_and(|r| r.is_ephemeral)
        {
            generate_room_code()
        } else {
            generate_room_code_with_len(app.permanent_room_code_length)
        };
        if let Some(room) = app.room_by_id_mut(&active_id) {
            let old_code =
                std::mem::replace(&mut room.last_committed_room_code, new_code.clone());
            room.room_code = new_code.clone();
            room.chat_room.clear();
            code_committed = Some((old_code, new_code.clone()));
        }
        app.sync_active_room_code();
        app.ensure_room_listener_for(&active_id);
        app.set_status(format!("GENERATED ROOM {new_code}"));
    } else if code_changed_need_restart {
        app.sync_active_room_code();
        app.ensure_room_listener_for(&active_id);
    }

    if let Some((old_code, new_code)) = code_committed {
        if !old_code.trim().is_empty() && !old_code.trim().eq_ignore_ascii_case(&new_code) {
            let (target_room_key, target_owner) = app
                .room_by_id(&active_id)
                .map(|r| {
                    let rk = crate::rooms::derive_room_key_opt(&new_code, r.passphrase.as_deref())
                        .map(hex::encode);
                    (rk, r.owner_pubkey.clone())
                })
                .unwrap_or((None, None));
            app.queue_room_disruptive_ini_sync(
                &old_code,
                format!("Room code changed ({old_code} -> {new_code})"),
                &new_code,
                target_room_key,
                "",
                "",
                target_owner,
            );
        }
    }

    if let Some(c) = copy_code {
        if c == "__PUBKEY__" {
            app.set_status(format!("COPIED MY ED25519 KEY ({})", app.local_fingerprint));
        } else if let Some(link_code) = c.strip_prefix("__LINK__") {
            let invite = app
                .room_by_id(&active_id)
                .map(|r| {
                    let eff_sig = r.effective_signal(&app.signal_server).trim().to_string();
                    let eff_rel = r.effective_relay(&app.relay_server).trim().to_string();
                    deeplink::OsfInviteLink {
                        room_code: link_code.to_string(),
                        owner_pubkey: r.owner_pubkey.clone(),
                        name: (!deeplink::is_generic_room_name(&r.label))
                            .then(|| r.label.clone()),
                        signal_server: (!deeplink::is_default_signal_server(&eff_sig))
                            .then_some(eff_sig),
                        relay_server: (!deeplink::is_default_relay_server(&eff_rel))
                            .then_some(eff_rel),
                        requires_passphrase: r.has_passphrase(),
                    }
                })
                .unwrap_or_else(|| deeplink::OsfInviteLink::code_only(link_code.to_string()));
            let uri = deeplink::format_osf_join_link(&invite);
            ui.ctx().copy_text(uri.clone());
            if invite.requires_passphrase {
                app.set_status(format!(
                    "COPIED INVITE LINK {uri} (SHARE PASSPHRASE SEPARATELY)"
                ));
            } else {
                app.set_status(format!("COPIED INVITE LINK {uri}"));
            }
        } else {
            ui.ctx().copy_text(c.clone());
            app.set_status(format!("COPIED ROOM CODE {c}"));
        }
    }
    if let Some(gcode) = set_game_room_code {
        app.room_code = gcode.clone();
        app.set_status(format!("GAME PATCH ROOM SET TO {gcode}"));
    }
    if let Some(sid) = edit_saved_id {
        app.open_edit_permanent_room_modal(&sid);
    }
    if let Some(rid) = promote_room_id {
        app.open_promote_room_modal(&rid);
    }

    if query_clicked {
        app.ensure_room_listener_for(&active_id);
        let (sig, code) = {
            let room = app.room_by_id(&active_id).unwrap();
            (
                room.effective_signal(&app.signal_server).to_string(),
                room.room_code.trim().to_ascii_uppercase(),
            )
        };
        if !is_mqtt_signaling(&sig) {
            app.set_status("ROOM QUERY IN GUI SUPPORTS MQTT SIGNALING");
        } else if !is_valid_room_code(&code) {
            app.set_status("ROOM CODE MUST BE 6..=32 ALPHANUMERIC CHARS");
        } else {
            let guard = app
                .room_by_id(&active_id)
                .and_then(|r| r.query_in_flight.try_acquire());
            if let Some(guard) = guard {
                app.set_status(format!("QUERYING ROOM {code}..."));
                let tx = app.tx.clone();
                let rid = active_id.clone();
                let room_passphrase = app
                    .room_by_id(&active_id)
                    .and_then(|r| r.passphrase.clone());
                std::thread::spawn(move || {
                    let room_key = crate::rooms::derive_room_key_opt(&code, room_passphrase.as_deref());
                    let res = query_mqtt_room(&sig, &code, room_key.as_ref(), Duration::from_millis(800));
                    drop(guard);
                    let _ = tx.send(WorkerEvent::RoomQueried {
                        room_id: rid,
                        result: res,
                    });
                });
            }
        }
    }

    ui.separator();

    // ------------------------------------------------------------------------
    // 3. Virtual LAN Controls & Mandatory Host Peer Approval Panel
    // ------------------------------------------------------------------------
    let (
        snap,
        is_running,
        is_userspace_only,
        vlan_status,
        vlan_label,
        subnet_base,
        adapter_name,
        is_perm,
        effective_sig,
    ) = {
        let room = app.room_by_id(&active_id).unwrap();
        let snap = room.vlan_stats.snapshot();
        let running = room.is_vlan_running();
        let userspace_only = room.is_userspace_only();
        let (vs, vl) = room.vlan_conn_status();
        (
            snap,
            running,
            userspace_only,
            vs,
            vl,
            room.vlan_subnet_base,
            room.vlan_adapter_name.clone(),
            !room.is_ephemeral,
            room.effective_signal(&app.signal_server).to_string(),
        )
    };
    let configured_transport_mode = vlan_transport_mode_for(MODES[app.mode_idx].1);
    let mqtt_only_signal = is_mqtt_signaling(&effective_sig);

    let mut start_vlan_clicked = false;
    let mut start_no_tun_clicked = false;
    let mut stop_vlan_clicked = false;
    let mut cancel_reconnect_clicked = false;
    let mut setup_service_clicked = false;
    let mut start_service_clicked = false;
    let mut fw_selection_changed: Option<RoomFirewallSelection> = None;
    let mut open_fw_editor = false;
    let mut open_bridge_editor = false;
    let mut toggle_bridge_route: Option<osf_vlan::AcceptedBridgeRoute> = None;
    let mut copy_bridge_endpoint: Option<String> = None;
    let mut quick_send_request: Option<bool> = None;
    let mut target_send_pick: Option<(String, Ipv4Addr, bool)> = None;
    let svc_state = app.vlan_service_status.state.clone();
    let svc_busy = app.vlan_service_busy.is_busy();
    let fw_profiles = app.firewall_profiles.clone();

    {
        let room = app.room_by_id_mut(&active_id).unwrap();
        theme::toolbar_row(ui, |ui| {
            ui.label(
                egui::RichText::new(if is_running && is_userspace_only {
                    "FILE SHARE:"
                } else {
                    "VIRTUAL LAN:"
                })
                .color(theme::TEXT_MUTED),
            );
            theme::status_indicator(ui, vlan_status, vlan_label);
            if is_running {
                let stop_lbl = if is_userspace_only {
                    "[STOP FILE SHARE]"
                } else {
                    "[STOP VLAN]"
                };
                if ui.button(stop_lbl).clicked() {
                    stop_vlan_clicked = true;
                }
            } else {
                let is_stopping_or_restarting =
                    room.vlan_stopping || room.vlan_restart_pending.is_some();
                if ui
                    .add_enabled(
                        !is_stopping_or_restarting,
                        egui::Button::new("[START VLAN]"),
                    )
                    .clicked()
                {
                    start_vlan_clicked = true;
                }
                if ui
                    .add_enabled(
                        !is_stopping_or_restarting,
                        egui::Button::new("[START FILE SHARE (NO TUN)]"),
                    )
                    .on_hover_text(
                        "Start E2EE P2P file & folder transfers in user space — no wintun.dll, admin, or service required",
                    )
                    .clicked()
                {
                    start_no_tun_clicked = true;
                }
                if room.vlan_restart_pending.is_some() {
                    ui.label(
                        egui::RichText::new("RECONNECTING...")
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                } else if room.vlan_stopping {
                    ui.label(
                        egui::RichText::new("STOPPING...")
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                } else if let Some(next_at) = room.vlan_next_reconnect_at {
                    let secs = next_at
                        .saturating_duration_since(std::time::Instant::now())
                        .as_secs()
                        .max(1);
                    ui.label(
                        egui::RichText::new(format!("RECONNECTING IN {secs}s..."))
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                    if ui.small_button("[CANCEL]").clicked() {
                        cancel_reconnect_clicked = true;
                    }
                }
            }

            if !is_running {
                match svc_state {
                    VlanServiceState::ServiceInstalledStopped => {
                        if ui
                            .add_enabled(!svc_busy, egui::Button::new("[START SERVICE]"))
                            .clicked()
                        {
                            start_service_clicked = true;
                        }
                    }
                    VlanServiceState::NotInstalled | VlanServiceState::ServiceOutdated { .. } => {
                        if ui
                            .add_enabled(!svc_busy, egui::Button::new("[SETUP SERVICE...]"))
                            .clicked()
                        {
                            setup_service_clicked = true;
                        }
                    }
                    _ => {}
                }
            }

            if !(is_running && is_userspace_only) {
                if let Some(action) = render_firewall_switcher_combo(
                    ui,
                    ("vlan_fw_combo", &active_id),
                    205.0,
                    &room.firewall_selection,
                    &fw_profiles,
                ) {
                    match action {
                        SwitcherAction::Selected(sel) => fw_selection_changed = Some(sel),
                        SwitcherAction::OpenEditor => open_fw_editor = true,
                    }
                }
                if ui
                    .button("[RULES...]")
                    .on_hover_text("Open visual per-room firewall & port rules editor")
                    .clicked()
                {
                    open_fw_editor = true;
                }
                let bridge_active = room.lan_bridge.active_rule_count();
                let bridge_lbl = if bridge_active > 0 {
                    format!("[LAN BRIDGE ({bridge_active})]")
                } else {
                    "[LAN BRIDGE...]".to_string()
                };
                if ui
                    .button(bridge_lbl)
                    .on_hover_text("Expose explicitly allowlisted local LAN or 127.0.0.1 mapped ports to approved room peers")
                    .clicked()
                {
                    open_bridge_editor = true;
                }
            }

            if let Some(_ip) = snap.local_ip.filter(|_| is_running) {
                if is_userspace_only {
                    ui.label(
                        egui::RichText::new("FILE TRANSFER ONLY (NO TUN)")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                }
                if !snap.approved_peers.is_empty() {
                    if ui
                        .button("[SEND FILE]")
                        .on_hover_text("Send an E2EE file to an approved peer")
                        .clicked()
                    {
                        quick_send_request = Some(false);
                    }
                    if ui
                        .button("[SEND FOLDER]")
                        .on_hover_text("Stream an E2EE folder to an approved peer")
                        .clicked()
                    {
                        quick_send_request = Some(true);
                    }
                }
            }
        });

        let priv_label = match &svc_state {
            VlanServiceState::ServiceRunning { .. } => "SERVICE: ACTIVE (ON-DEMAND)",
            VlanServiceState::ServiceOnDemandReady => "SERVICE: READY (ON-DEMAND)",
            VlanServiceState::LinuxCapHelperReady { .. } => "CAP_NET_ADMIN HELPER: READY",
            VlanServiceState::ElevatedDirect => "ELEVATED (DIRECT)",
            VlanServiceState::ServiceInstalledStopped => "SERVICE INSTALLED (STOPPED)",
            VlanServiceState::ServiceOutdated { .. } => "SERVICE OUTDATED (UPDATE RECOMMENDED)",
            VlanServiceState::NotInstalled => "UNPRIVILEGED (USE NO-TUN FILE SHARE OR SETUP SERVICE)",
        };
        let signal_desc = if mqtt_only_signal {
            "MQTT P2P (SERVERLESS)".to_string()
        } else {
            format!("OSF-RELAY ({effective_sig})")
        };
        let telemetry = if let Some(ip) = snap.local_ip.filter(|_| is_running) {
            let role = if snap.is_host {
                "HOST"
            } else if snap.is_co_host {
                "CO-HOST"
            } else {
                "PEER"
            };
            let e2ee = if snap.encrypted { "E2EE" } else { "PLAIN" };
            let tmode = snap.transport_mode.as_str().to_ascii_uppercase();
            let prefix = if is_userspace_only {
                format!("NO-TUN ({ip} · USERSPACE)")
            } else {
                format!("IP: {ip} ({adapter_name})")
            };
            let auth_fail_suffix = if snap.auth_failures > 0 {
                format!("  |  AUTH_FAIL: {}", snap.auth_failures)
            } else {
                String::new()
            };
            let dropped_suffix = if snap.dropped_packets > 0 {
                format!("  |  DROPPED: {}", snap.dropped_packets)
            } else {
                String::new()
            };
            format!(
                "{prefix}  |  {role} [{e2ee} | {tmode}]  |  P2P: {}/{}  |  TX: {} (D:{} R:{})  |  RX: {}{dropped_suffix}{auth_fail_suffix}",
                snap.direct_peers,
                snap.total_peers,
                snap.tx_packets,
                snap.direct_tx_packets,
                snap.relay_tx_packets,
                snap.rx_packets,
            )
        } else if is_running {
            if is_userspace_only {
                "INITIALIZING USERSPACE E2EE TRANSFER STACK (NO TUN)...".to_string()
            } else {
                "INITIALIZING ENCRYPTED TUN ADAPTER...".to_string()
            }
        } else {
            format!(
                "PRIVILEGE: {priv_label}  |  SUBNET: {subnet_base}/24  |  MODE: {}  |  SIGNAL: {signal_desc}",
                configured_transport_mode.as_str().to_ascii_uppercase()
            )
        };
        ui.add(egui::Label::new(egui::RichText::new(telemetry).color(theme::TEXT_MUTED)).wrap());

        if let Some(is_folder) = room.send_target_picker_is_folder {
            if !is_running || snap.approved_peers.is_empty() {
                room.send_target_picker_is_folder = None;
            } else {
                let kind_lbl = if is_folder { "FOLDER" } else { "FILE" };
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!("SEND {kind_lbl} TO:"))
                            .color(Color32::WHITE)
                            .strong()
                            .small(),
                    );
                    for vp in &snap.approved_peers {
                        let pname = if vp.name.trim().is_empty() {
                            vp.peer_id.clone()
                        } else {
                            vp.name.trim().to_string()
                        };
                        if ui
                            .small_button(format!("[{pname} ({})]", vp.virtual_ip))
                            .clicked()
                        {
                            target_send_pick = Some((pname, vp.virtual_ip, is_folder));
                        }
                    }
                    if ui.small_button("[CANCEL]").clicked() {
                        room.send_target_picker_is_folder = None;
                    }
                });
            }
        }

        if !room.pending_dropped_paths.is_empty() {
            if !is_running || snap.approved_peers.is_empty() {
                room.pending_dropped_paths.clear();
            } else {
                let drop_count = room.pending_dropped_paths.len();
                let mut picked_peer: Option<(String, std::net::Ipv4Addr)> = None;
                let mut cancel_drop = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!("SEND {drop_count} DROPPED ITEM(S) TO:"))
                            .color(theme::STATUS_GREEN)
                            .strong()
                            .small(),
                    );
                    for vp in &snap.approved_peers {
                        let pname = if vp.name.trim().is_empty() {
                            vp.peer_id.clone()
                        } else {
                            vp.name.trim().to_string()
                        };
                        if ui
                            .small_button(format!("[{pname} ({})]", vp.virtual_ip))
                            .clicked()
                        {
                            picked_peer = Some((pname, vp.virtual_ip));
                        }
                    }
                    if ui.small_button("[CANCEL]").clicked() {
                        cancel_drop = true;
                    }
                });
                if let Some((pname, vip)) = picked_peer {
                    let paths = std::mem::take(&mut room.pending_dropped_paths);
                    for path in paths {
                        let is_dir = path.is_dir();
                        app.start_outgoing_transfer(&active_id, pname.clone(), vip, path, is_dir);
                    }
                } else if cancel_drop {
                    if let Some(r) = app.room_by_id_mut(&active_id) {
                        r.pending_dropped_paths.clear();
                    }
                }
            }
        }
    }

    if let Some(is_folder) = quick_send_request {
        if snap.approved_peers.len() == 1 {
            let vp = &snap.approved_peers[0];
            let pname = if vp.name.trim().is_empty() {
                vp.peer_id.clone()
            } else {
                vp.name.trim().to_string()
            };
            app.pick_and_send_transfer(&active_id, pname, vp.virtual_ip, is_folder);
        } else if snap.approved_peers.len() > 1 {
            if let Some(room) = app.room_by_id_mut(&active_id) {
                room.send_target_picker_is_folder =
                    if room.send_target_picker_is_folder == Some(is_folder) {
                        None
                    } else {
                        Some(is_folder)
                    };
            }
        }
    }
    if let Some((pname, vip, is_folder)) = target_send_pick {
        app.pick_and_send_transfer(&active_id, pname, vip, is_folder);
    }
    if let Some(sel) = fw_selection_changed {
        app.apply_firewall_selection_to_room(&active_id, sel);
    }
    if open_fw_editor {
        app.open_firewall_modal_for_room(&active_id);
    }
    if open_bridge_editor {
        app.open_lan_bridge_modal_for_room(&active_id);
    }

    if is_running && !is_userspace_only && !snap.advertised_bridge_routes.is_empty() {
        let accepted = app
            .room_by_id(&active_id)
            .map(|r| r.accepted_bridge_routes.clone())
            .unwrap_or_default();
        theme::panel_frame().inner_margin(8.0).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new("BRIDGED LAN SERVICES (FROM APPROVED PEERS)")
                    .color(Color32::WHITE)
                    .small()
                    .strong(),
            );
            ui.add_space(2.0);
            for r in &snap.advertised_bridge_routes {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let name = if r.label.trim().is_empty() {
                        r.target_cidr.format_display()
                    } else {
                        r.label.clone()
                    };
                    ui.label(
                        egui::RichText::new(format!(
                            "{name}  [{}/{} via {}]",
                            r.protocol.display_label(),
                            r.port_range.format_display(),
                            r.bridge_peer_name
                        ))
                        .small(),
                    );
                    if let Some(vp) = r.virtual_port {
                        let ep = format!("{}:{vp}", r.bridge_virtual_ip);
                        if ui
                            .small_button(format!("[COPY {ep}]"))
                            .on_hover_text("Zero-setup mapped virtual port on bridge node's OSF-VLAN IP")
                            .clicked()
                        {
                            ui.ctx().copy_text(ep.clone());
                            copy_bridge_endpoint = Some(ep);
                        }
                    }
                    if r.routable {
                        let acc_key = osf_vlan::AcceptedBridgeRoute {
                            bridge_pubkey_hex: r.bridge_pubkey_hex.clone(),
                            target_cidr: r.target_cidr,
                        };
                        let is_enabled = accepted.contains(&acc_key);
                        let lbl = if is_enabled {
                            format!("[ROUTED {}]", r.target_cidr.format_display())
                        } else {
                            format!("[ENABLE ROUTE {}]", r.target_cidr.format_display())
                        };
                        let btn = if is_enabled {
                            egui::Button::new(
                                egui::RichText::new(lbl).color(Color32::BLACK).small().strong(),
                            )
                            .fill(theme::STATUS_GREEN)
                        } else {
                            egui::Button::new(egui::RichText::new(lbl).small())
                        };
                        if ui
                            .add(btn)
                            .on_hover_text("Explicit opt-in: install volatile split-tunnel OS route for this CIDR via OSF-VLAN")
                            .clicked()
                        {
                            toggle_bridge_route = Some(acc_key);
                        }
                    }
                });
            }
        });
    }
    if let Some(ep) = copy_bridge_endpoint {
        app.set_status(format!("COPIED BRIDGED ENDPOINT {ep}"));
    }
    if let Some(route) = toggle_bridge_route {
        app.toggle_accepted_bridge_route(&active_id, route);
    }
    if start_vlan_clicked {
        app.start_vlan_for(&active_id);
    }
    if start_no_tun_clicked {
        app.start_userspace_file_share_for(&active_id);
    }
    if stop_vlan_clicked {
        app.stop_vlan_for(&active_id);
    }
    if cancel_reconnect_clicked {
        if let Some(r) = app.room_by_id_mut(&active_id) {
            r.vlan_user_stopped = true;
            r.vlan_next_reconnect_at = None;
            r.vlan_reconnect_attempts = 0;
        }
        app.set_status("AUTO-RECONNECT CANCELLED");
    }
    if setup_service_clicked {
        app.open_vlan_service_modal(None);
    }
    if start_service_clicked {
        app.trigger_start_vlan_service();
    }

    if !snap.pending_peers.is_empty() {
        let mut approve_action: Option<(String, String, String, bool)> = None;
        let mut promote_co_host_action: Option<(String, String, String)> = None;
        let mut reject_action: Option<String> = None;

        egui::Frame::none()
            .fill(theme::PANEL_BG)
            .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
            .inner_margin(8.0)
            .show(ui, |ui| {
                let approver_title = if snap.is_co_host && !snap.is_host {
                    "PENDING CO-HOST PEER APPROVAL"
                } else {
                    "PENDING HOST PEER APPROVAL"
                };
                ui.label(
                    egui::RichText::new(format!(
                        "{approver_title} ({}) — IP:PORT WITHHELD UNTIL ACCEPTED",
                        snap.pending_peers.len()
                    ))
                    .color(theme::STATUS_ORANGE)
                    .strong(),
                );
                ui.add_space(4.0);
                for p in &snap.pending_peers {
                    let display_name = sanitize_display_text(&app.resolve_peer_display_name(
                        &p.pubkey_hex,
                        if p.name.trim().is_empty() {
                            "<unnamed>"
                        } else {
                            p.name.as_str()
                        },
                    ));
                    let allow_tag = if p.in_allowlist { " [ALLOWLISTED]" } else { "" };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(format!(
                            "{display_name} ({})  |  FP: {}{allow_tag}",
                            p.peer_id, p.fingerprint
                        ));
                        if ui.small_button("[ACCEPT]").clicked() {
                            approve_action = Some((
                                p.peer_id.clone(),
                                p.name.clone(),
                                p.pubkey_hex.clone(),
                                false,
                            ));
                        }
                        if is_perm && ui.small_button("[ACCEPT + ALLOWLIST]").clicked() {
                            approve_action = Some((
                                p.peer_id.clone(),
                                p.name.clone(),
                                p.pubkey_hex.clone(),
                                true,
                            ));
                        }
                        if snap.is_host && ui.small_button("[ACCEPT + CO-HOST]").clicked() {
                            promote_co_host_action = Some((
                                p.peer_id.clone(),
                                p.name.clone(),
                                p.pubkey_hex.clone(),
                            ));
                        }
                        if ui.small_button("[REJECT]").clicked() {
                            reject_action = Some(p.pubkey_hex.clone());
                        }
                    });
                }
            });

        if let Some((pid, pname, phex, add_allow)) = approve_action {
            app.approve_vlan_peer(&active_id, &pid, &pname, &phex, add_allow);
        }
        if let Some((pid, pname, phex)) = promote_co_host_action {
            app.approve_vlan_peer(&active_id, &pid, &pname, &phex, false);
            let mut next_co = app
                .rooms
                .iter()
                .find(|r| r.id == active_id)
                .map(|r| r.co_hosts.clone())
                .unwrap_or_default();
            if !next_co
                .iter()
                .any(|e| e.pubkey_hex.eq_ignore_ascii_case(&phex))
            {
                let label = if pname.trim().is_empty() {
                    pid.clone()
                } else {
                    pname.clone()
                };
                next_co.push(crate::rooms::AllowedPeerEntry {
                    label,
                    pubkey_hex: phex,
                });
                app.set_room_co_hosts(&active_id, next_co);
            }
        }
        if let Some(phex) = reject_action {
            app.reject_vlan_peer(&active_id, &phex);
        }
    }

    let current_approved_keys = app
        .rooms
        .iter()
        .find(|r| r.id == active_id)
        .map(|r| r.approved_pubkeys.clone())
        .unwrap_or_default();
    let can_manage_approved = !is_running || snap.can_approve;

    let current_co_hosts = app
        .rooms
        .iter()
        .find(|r| r.id == active_id)
        .map(|r| r.co_hosts.clone())
        .unwrap_or_default();
    if !current_co_hosts.is_empty() {
        let mut updated_co_hosts: Option<Vec<crate::rooms::AllowedPeerEntry>> = None;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("CO-HOST PRIORITY:")
                    .color(theme::TEXT_MUTED)
                    .small(),
            );
            let co_len = current_co_hosts.len();
            for (i, entry) in current_co_hosts.iter().enumerate() {
                let fp = osf_vlan::parse_pubkey_hex(&entry.pubkey_hex)
                    .map(|pk| osf_vlan::pubkey_fingerprint(&pk))
                    .unwrap_or_else(|_| "KEY".to_string());
                ui.label(
                    egui::RichText::new(format!("#{} {} [{}]", i + 1, entry.label, fp)).small(),
                );
                if snap.is_host {
                    if i > 0 && ui.small_button("↑").clicked() {
                        let mut next = current_co_hosts.clone();
                        next.swap(i, i - 1);
                        updated_co_hosts = Some(next);
                    }
                    if i + 1 < co_len && ui.small_button("↓").clicked() {
                        let mut next = current_co_hosts.clone();
                        next.swap(i, i + 1);
                        updated_co_hosts = Some(next);
                    }
                    if ui.small_button("×").clicked() {
                        let mut next = current_co_hosts.clone();
                        next.remove(i);
                        updated_co_hosts = Some(next);
                    }
                }
            }
        });
        if let Some(next) = updated_co_hosts {
            app.set_room_co_hosts(&active_id, next);
        }
    }

    if let Some(ref mismatch_reason) = snap.ownership_mismatch {
        let expected_fp = snap
            .expected_owner_hex
            .as_deref()
            .and_then(|h| parse_pubkey_hex(h).ok())
            .map(|pk| format!("{} ({})", pubkey_fingerprint(&pk), &hex::encode(pk)[..12]))
            .unwrap_or_else(|| "<unknown>".to_string());
        let observed_fp = snap
            .observed_owner_hex
            .as_deref()
            .and_then(|h| parse_pubkey_hex(h).ok())
            .map(|pk| format!("{} ({})", pubkey_fingerprint(&pk), &hex::encode(pk)[..12]))
            .unwrap_or_else(|| {
                snap.observed_owner_hex
                    .clone()
                    .unwrap_or_else(|| "<none>".to_string())
            });
        let saved_id_opt = app
            .room_by_id(&active_id)
            .and_then(|r| r.saved_room_id.clone());
        let mut edit_mismatch_sid: Option<String> = None;
        let mut retry_mismatch = false;
        let mut dismiss_mismatch = false;

        egui::Frame::none()
            .fill(theme::PANEL_BG)
            .stroke(egui::Stroke::new(1.5_f32, theme::STATUS_RED))
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new("ROOM OWNERSHIP MISMATCH — CONNECTION BLOCKED")
                        .color(theme::STATUS_RED)
                        .strong(),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!(
                            "A stranger or unrecognized host is occupying this Permanent Room code. Your IP:port (vlan_endpoints) was NOT sent.\nReason: {mismatch_reason}\nExpected owner: {expected_fp}\nObserved key:   {observed_fp}"
                        ))
                        .color(Color32::WHITE)
                        .small(),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    if let Some(ref sid) = saved_id_opt {
                        if ui.small_button("[EDIT ROOM]").clicked() {
                            edit_mismatch_sid = Some(sid.clone());
                        }
                    }
                    if !is_running && ui.small_button("[RETRY VLAN]").clicked() {
                        retry_mismatch = true;
                    }
                    if ui.small_button("[DISMISS]").clicked() {
                        dismiss_mismatch = true;
                    }
                });
            });

        if let Some(sid) = edit_mismatch_sid {
            app.open_edit_permanent_room_modal(&sid);
        }
        if retry_mismatch {
            app.start_vlan_for(&active_id);
        }
        if dismiss_mismatch {
            if let Some(room) = app.room_by_id(&active_id) {
                *room.vlan_stats.ownership_mismatch.lock().unwrap() = None;
                *room.vlan_stats.observed_owner_hex.lock().unwrap() = None;
                *room.vlan_stats.last_error.lock().unwrap() = None;
            }
        }
    } else if is_running && snap.expected_owner_hex.is_some() && !snap.ownership_verified {
        egui::Frame::none()
            .fill(theme::PANEL_BG)
            .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
            .inner_margin(6.0)
            .show(ui, |ui| {
                ui.label(
                    egui::RichText::new(
                        "AWAITING VERIFIED ROOM OWNER — IP:PORT HELD BACK UNTIL OWNER PROOF SUCCEEDS",
                    )
                    .color(theme::STATUS_ORANGE)
                    .small()
                    .strong(),
                );
            });
    }

    if let Some(ref err) = snap.last_error {
        if snap.ownership_mismatch.is_none() {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("VLAN ERROR: {err}")).color(theme::STATUS_RED),
                )
                .wrap(),
            );
        }
    }

    render_incoming_transfer_prompts(app, ui, &active_id);
    render_transfers_strip(app, ui, &active_id);

    ui.separator();

    // ------------------------------------------------------------------------
    // 4. Active Peers & Room Chat Panels (chat input scoped to chat pane)
    // ------------------------------------------------------------------------
    let mut pending_chat_send: Option<(String, String, String, String)> = None;
    let mut chat_input_buf = app.room_by_id(&active_id).unwrap().chat_input.clone();
    let chat_sender = app.player_name.trim().to_string();
    let chat_global_sig = app.signal_server.clone();
    let chat_room_sig = app
        .room_by_id(&active_id)
        .unwrap()
        .effective_signal(&chat_global_sig)
        .to_string();
    let chat_room_code = app
        .room_by_id(&active_id)
        .unwrap()
        .room_code
        .trim()
        .to_ascii_uppercase();
    let chat_busy = app
        .room_by_id(&active_id)
        .is_some_and(|r| r.chat_send_in_flight.is_busy());

    let no_modal_open = !app.perm_modal_open
        && !app.custom_patch_open
        && !app.vlan_service_modal_open
        && !app.wrapper_dl_open
        && !app.linux_launch_open;
    let (hovered_files, dropped_files, pointer_pos) = if no_modal_open {
        ui.ctx().input(|i| {
            (
                i.raw.hovered_files.clone(),
                i.raw.dropped_files.clone(),
                i.pointer.hover_pos().or_else(|| i.pointer.latest_pos()),
            )
        })
    } else {
        (Vec::new(), Vec::new(), None)
    };
    let hovered_drop_active = !hovered_files.is_empty();
    let mut peer_row_rects: Vec<(egui::Rect, String, Ipv4Addr)> = Vec::new();
    let mut drop_zone_rect = egui::Rect::NOTHING;

    egui::CentralPanel::default()
        .frame(egui::Frame::none())
        .show_inside(ui, |ui| {
            drop_zone_rect = ui.available_rect_before_wrap();
            let avail_w = ui.available_width();
            let avail_h = ui.available_height();
            let mut copied_peer_ip: Option<std::net::Ipv4Addr> = None;
            let mut revoke_vlan_pubkey_hex: Option<String> = None;
            let mut send_peer_transfer: Option<(String, Ipv4Addr, bool)> = None;
            let mut clear_chat = false;

            let can_revoke = is_running && snap.can_approve;
            let local_gui_pid = format!("gui{:05x}", std::process::id() & 0xFFFFF);
            let room_members = app.room_by_id(&active_id).unwrap().members.clone();
            let room_allowed_keys = app.room_by_id(&active_id).unwrap().allowed_pubkeys.clone();
            let chat_log = app.room_by_id(&active_id).unwrap().chat_log.clone();
            let friends_snapshot = app.friends.clone();
            let display_peers = build_display_peers(
                &app.player_name,
                &local_gui_pid,
                is_running,
                &snap,
                &room_members,
            );
            let mut trust_allowlist_peer: Option<(String, String, String)> = None;
            let mut open_nick_modal_for: Option<(String, String)> = None;
            let mut revoke_remembered_hex: Option<String> = None;
            let approved_keys_view: Vec<(String, String, String)> = if can_manage_approved {
                current_approved_keys
                    .iter()
                    .map(|entry| {
                        let fp = osf_vlan::parse_pubkey_hex(&entry.pubkey_hex)
                            .map(|pk| osf_vlan::pubkey_fingerprint(&pk))
                            .unwrap_or_else(|_| "KEY".to_string());
                        let label = app.resolve_peer_display_name(&entry.pubkey_hex, &entry.label);
                        (entry.pubkey_hex.clone(), label, fp)
                    })
                    .collect()
            } else {
                Vec::new()
            };

            if avail_w >= 680.0 {
                let gap = 6.0;
                let left_w = ((avail_w - gap) * 0.56).floor().max(260.0);
                let right_w = (avail_w - gap - left_w).max(200.0);
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::vec2(left_w, avail_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            render_peers_panel(
                                ui,
                                &active_id,
                                &display_peers,
                                &friends_snapshot,
                                &room_allowed_keys,
                                &approved_keys_view,
                                &app.games,
                                can_revoke,
                                is_userspace_only,
                                hovered_drop_active,
                                pointer_pos,
                                &mut peer_row_rects,
                                &mut copied_peer_ip,
                                &mut revoke_vlan_pubkey_hex,
                                &mut revoke_remembered_hex,
                                &mut trust_allowlist_peer,
                                &mut open_nick_modal_for,
                                &mut send_peer_transfer,
                            );
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        egui::vec2(right_w, avail_h),
                        egui::Layout::top_down(egui::Align::LEFT),
                        |ui| {
                            render_chat_panel(
                                ui,
                                &active_id,
                                &chat_log,
                                &mut chat_input_buf,
                                chat_busy,
                                &chat_room_sig,
                                &chat_room_code,
                                &chat_sender,
                                &mut pending_chat_send,
                                &mut clear_chat,
                            );
                        },
                    );
                });
            } else {
                let gap = 6.0;
                let peers_h = (avail_h * 0.52).clamp(96.0, (avail_h - 110.0).max(96.0));
                let chat_h = (avail_h - peers_h - gap).max(96.0);
                ui.allocate_ui_with_layout(
                    egui::vec2(avail_w, peers_h),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        render_peers_panel(
                            ui,
                            &active_id,
                            &display_peers,
                            &friends_snapshot,
                            &room_allowed_keys,
                            &approved_keys_view,
                            &app.games,
                            can_revoke,
                            is_userspace_only,
                            hovered_drop_active,
                            pointer_pos,
                            &mut peer_row_rects,
                            &mut copied_peer_ip,
                            &mut revoke_vlan_pubkey_hex,
                            &mut revoke_remembered_hex,
                            &mut trust_allowlist_peer,
                            &mut open_nick_modal_for,
                            &mut send_peer_transfer,
                        );
                    },
                );
                ui.add_space(gap);
                ui.allocate_ui_with_layout(
                    egui::vec2(avail_w, chat_h),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        render_chat_panel(
                            ui,
                            &active_id,
                            &chat_log,
                            &mut chat_input_buf,
                            chat_busy,
                            &chat_room_sig,
                            &chat_room_code,
                            &chat_sender,
                            &mut pending_chat_send,
                            &mut clear_chat,
                        );
                    },
                );
            }

            if let Some(room) = app.room_by_id_mut(&active_id) {
                room.chat_input = chat_input_buf;
            }
            if let Some((sig, code, sender, text)) = pending_chat_send {
                let guard = app
                    .room_by_id(&active_id)
                    .and_then(|r| r.chat_send_in_flight.try_acquire());
                if let Some(guard) = guard {
                    let tx = app.tx.clone();
                    let rid = active_id.clone();
                    let room_passphrase = app
                        .room_by_id(&active_id)
                        .and_then(|r| r.passphrase.clone());
                    let identity_seed = app.local_identity.secret_seed_bytes();
                    let chat_pid: String = app.local_pubkey_hex.chars().take(8).collect();
                    std::thread::spawn(move || {
                        let room_key = crate::rooms::derive_room_key_opt(&code, room_passphrase.as_deref());
                        let res = send_mqtt_chat_signed(
                            &sig,
                            &code,
                            room_key.as_ref(),
                            &chat_pid,
                            &identity_seed,
                            &sender,
                            &text,
                        )
                        .map(|_| format!("[{sender}] {text}"));
                        drop(guard);
                        let _ = tx.send(WorkerEvent::ChatSent {
                            room_id: rid,
                            result: res,
                        });
                    });
                }
            }
            if let Some(vip) = copied_peer_ip {
                app.set_status(format!("COPIED PEER IP {vip}"));
            }
            if let Some(phex) = revoke_vlan_pubkey_hex.or(revoke_remembered_hex) {
                app.reject_vlan_peer(&active_id, &phex);
            }
            if let Some((pid, pname, phex)) = trust_allowlist_peer {
                app.trust_and_allowlist_peer(&active_id, &pid, &pname, &phex);
            }
            if let Some((phex, rname)) = open_nick_modal_for {
                app.open_friend_edit_modal(&phex, &rname);
            }
            if let Some((pname, vip, is_folder)) = send_peer_transfer {
                app.pick_and_send_transfer(&active_id, pname, vip, is_folder);
            }
            if clear_chat {
                if let Some(room) = app.room_by_id_mut(&active_id) {
                    room.chat_log.clear();
                }
            }
        });

    let hovered_peer = pointer_pos.and_then(|pos| {
        peer_row_rects
            .iter()
            .find(|(rect, _, _)| rect.contains(pos))
            .map(|(_, pname, vip)| (pname.clone(), *vip))
    });

    if hovered_drop_active && drop_zone_rect.is_positive() {
        let painter = ui.ctx().layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("room_drop_overlay"),
        ));
        if let Some((ref pname, vip)) = hovered_peer {
            let banner_w = (drop_zone_rect.width() - 24.0).clamp(220.0, 520.0);
            let banner = egui::Rect::from_center_size(
                egui::pos2(drop_zone_rect.center().x, drop_zone_rect.bottom() - 26.0),
                egui::vec2(banner_w, 32.0),
            );
            painter.rect_filled(
                banner,
                egui::Rounding::ZERO,
                Color32::from_rgba_unmultiplied(8, 22, 12, 235),
            );
            painter.rect_stroke(
                banner,
                egui::Rounding::ZERO,
                egui::Stroke::new(1.5_f32, theme::STATUS_GREEN),
            );
            painter.text(
                banner.center(),
                egui::Align2::CENTER_CENTER,
                format!(
                    "DROP {} ITEM(S) TO SEND TO {pname} ({vip}) OVER E2EE VLAN",
                    hovered_files.len()
                ),
                egui::FontId::monospace(12.0),
                theme::STATUS_GREEN,
            );
        } else {
            let overlay = drop_zone_rect.shrink(6.0);
            painter.rect_filled(
                overlay,
                egui::Rounding::ZERO,
                Color32::from_rgba_unmultiplied(0, 0, 0, 195),
            );
            let (border_col, headline) = if !is_running || snap.approved_peers.is_empty() {
                (
                    theme::STATUS_ORANGE,
                    "START FILE SHARE (NO TUN) OR VIRTUAL LAN & APPROVE A PEER TO SEND DROPPED FILES"
                        .to_string(),
                )
            } else if snap.approved_peers.len() == 1 {
                let vp = &snap.approved_peers[0];
                let pname = if vp.name.trim().is_empty() {
                    vp.peer_id.as_str()
                } else {
                    vp.name.trim()
                };
                (
                    theme::STATUS_GREEN,
                    format!(
                        "DROP {} ITEM(S) TO SEND TO {pname} ({})",
                        hovered_files.len(),
                        vp.virtual_ip
                    ),
                )
            } else {
                (
                    Color32::WHITE,
                    format!(
                        "DROP {} ITEM(S) HERE OR ON A PEER ROW TO SEND OVER E2EE VLAN",
                        hovered_files.len()
                    ),
                )
            };
            painter.rect_stroke(
                overlay,
                egui::Rounding::ZERO,
                egui::Stroke::new(2.0_f32, border_col),
            );
            painter.text(
                overlay.center(),
                egui::Align2::CENTER_CENTER,
                headline,
                egui::FontId::monospace(13.0),
                border_col,
            );
        }
    }

    if !dropped_files.is_empty() {
        let paths: Vec<PathBuf> = dropped_files.into_iter().filter_map(|f| f.path).collect();
        if !paths.is_empty() {
            if !is_running || snap.approved_peers.is_empty() {
                app.set_status("START FILE SHARE (NO TUN) OR VIRTUAL LAN & APPROVE A PEER BEFORE DROPPING FILES");
            } else if let Some((pname, vip)) = hovered_peer {
                for path in paths {
                    let is_dir = path.is_dir();
                    app.start_outgoing_transfer(&active_id, pname.clone(), vip, path, is_dir);
                }
            } else if snap.approved_peers.len() == 1 {
                let vp = &snap.approved_peers[0];
                let pname = if vp.name.trim().is_empty() {
                    vp.peer_id.clone()
                } else {
                    vp.name.trim().to_string()
                };
                for path in paths {
                    let is_dir = path.is_dir();
                    app.start_outgoing_transfer(
                        &active_id,
                        pname.clone(),
                        vp.virtual_ip,
                        path,
                        is_dir,
                    );
                }
            } else if let Some(room) = app.room_by_id_mut(&active_id) {
                let count = paths.len();
                room.pending_dropped_paths = paths;
                app.set_status(format!("SELECT A PEER TO SEND {count} DROPPED ITEM(S)"));
            }
        }
    }
}

fn format_game_suffix(
    games: &[DiscoveredGame],
    app_id: u32,
    status: &str,
    joinable: bool,
) -> String {
    let mut parts = Vec::new();
    if app_id != 0 {
        if let Some(g) = games.iter().find(|g| g.appid == app_id) {
            parts.push(format!("{} ({app_id})", g.name));
        } else {
            parts.push(format!("APP={app_id}"));
        }
    }
    if !status.is_empty() && !status.eq_ignore_ascii_case("Online (Launcher)") {
        parts.push(status.to_string());
    }
    if joinable {
        parts.push("[JOINABLE]".to_string());
    }
    parts.join("  |  ")
}

fn render_incoming_transfer_prompts(app: &mut OsfGuiApp, ui: &mut egui::Ui, active_id: &str) {
    let has_pending = app
        .room_by_id(active_id)
        .is_some_and(|r| !r.pending_incoming_transfers.is_empty());
    if !has_pending {
        return;
    }

    let default_dir = app.configured_download_dir();
    let mut accept_default_id: Option<String> = None;
    let mut accept_save_as_id: Option<String> = None;
    let mut decline_id: Option<String> = None;

    if let Some(room) = app.room_by_id(active_id) {
        for p in &room.pending_incoming_transfers {
            let kind_label = if p.offer.is_folder {
                "INCOMING FOLDER"
            } else {
                "INCOMING FILE"
            };
            let size_str = format_bytes(p.offer.total_bytes);
            let count_str = if p.offer.is_folder {
                format!("{} file(s), {} folder(s)", p.offer.file_count, p.offer.dir_count)
            } else {
                "1 file".to_string()
            };
            let trust_tag = if room.is_trusted_transfer_pubkey(&p.peer_pubkey_hex)
                || app.is_trusted_friend(&p.peer_pubkey_hex)
            {
                " [TRUSTED]"
            } else {
                ""
            };
            let fp_suffix = if p.peer_fingerprint.is_empty() {
                trust_tag.to_string()
            } else {
                format!("  |  FP: {}{trust_tag}", p.peer_fingerprint)
            };

            egui::Frame::none()
                .fill(theme::PANEL_BG)
                .stroke(egui::Stroke::new(1.5_f32, theme::STATUS_ORANGE))
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(format!("{kind_label}:"))
                                .color(theme::STATUS_ORANGE)
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(sanitize_display_text(&p.offer.item_name))
                                .color(Color32::WHITE)
                                .strong(),
                        );
                        ui.label(
                            egui::RichText::new(format!("({size_str} — {count_str})"))
                                .color(theme::TEXT_MUTED),
                        );
                        if p.offer.is_folder
                            && p.offer.supports_diff
                            && default_dir
                                .as_ref()
                                .is_some_and(|d| d.join(&p.offer.item_name).is_dir())
                        {
                            ui.label(
                                egui::RichText::new("[DIFF SYNC — existing folder]")
                                    .color(theme::STATUS_GREEN)
                                    .small()
                                    .strong(),
                            );
                        }
                        if room.userspace_net.is_some()
                            && p.offer.total_bytes >= 1024 * 1024 * 1024
                        {
                            ui.label(
                                egui::RichText::new(
                                    "[LARGE TRANSFER — NO-TUN mode is best for smaller files; use [START VLAN] for faster, more stable transfers]",
                                )
                                .color(theme::STATUS_ORANGE)
                                .small(),
                            );
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "FROM: {} ({}){fp_suffix}  |  E2EE VLAN",
                                p.peer_name, p.peer_ip
                            ))
                            .color(theme::TEXT_MUTED)
                            .small(),
                        );
                        let picking = p.picking_save_path.is_busy();
                        if let Some(ref dir) = default_dir {
                            if ui
                                .add_enabled(!picking, egui::Button::new("[ACCEPT]"))
                                .on_hover_text(format!("Save directly into {}", dir.display()))
                                .clicked()
                            {
                                accept_default_id = Some(p.offer.transfer_id.clone());
                            }
                            let save_as_label = if picking {
                                "[CHOOSING PATH...]"
                            } else {
                                "[SAVE AS...]"
                            };
                            if ui
                                .add_enabled(!picking, egui::Button::new(save_as_label))
                                .clicked()
                            {
                                accept_save_as_id = Some(p.offer.transfer_id.clone());
                            }
                        } else {
                            let accept_label = if picking {
                                "[CHOOSING PATH...]"
                            } else {
                                "[ACCEPT & SAVE AS...]"
                            };
                            if ui
                                .add_enabled(!picking, egui::Button::new(accept_label))
                                .clicked()
                            {
                                accept_save_as_id = Some(p.offer.transfer_id.clone());
                            }
                        }
                        if ui.small_button("[DECLINE]").clicked() {
                            decline_id = Some(p.offer.transfer_id.clone());
                        }
                    });
                });
        }
    }

    if let Some(tid) = accept_default_id {
        app.accept_incoming_transfer_to_default_dir(active_id, &tid);
    }
    if let Some(tid) = accept_save_as_id {
        app.accept_incoming_transfer(active_id, &tid);
    }
    if let Some(tid) = decline_id {
        app.decline_incoming_transfer(active_id, &tid);
    }
}

fn render_transfers_strip(app: &mut OsfGuiApp, ui: &mut egui::Ui, active_id: &str) {
    let has_transfers = app
        .room_by_id(active_id)
        .is_some_and(|r| !r.transfers.is_empty());
    if !has_transfers {
        return;
    }

    let mut dismiss_id: Option<String> = None;
    let mut clear_done = false;
    let mut open_path: Option<PathBuf> = None;

    if let Some(room) = app.room_by_id_mut(active_id) {
        let total_count = room.transfers.len();
        let any_done = room.transfers.iter().any(|t| !t.status.is_active());

        theme::panel_frame().inner_margin(8.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("TRANSFERS ({total_count})"))
                        .color(Color32::WHITE)
                        .strong(),
                );
                if any_done {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("[CLEAR DONE]").clicked() {
                            clear_done = true;
                        }
                    });
                }
            });
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt(("room_transfers_scroll", active_id))
                .max_height(180.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for t in &room.transfers {
                        let (dir_tag, dir_color) = match t.direction {
                            TransferDirection::Outgoing => ("↑ SEND", Color32::from_rgb(110, 195, 255)),
                            TransferDirection::Incoming => ("↓ RECV", theme::STATUS_GREEN),
                        };
                        let kind_tag = if t.is_folder { " [DIR]" } else { "" };

                        let bar_fill = match &t.status {
                            TransferStatus::Verified { .. } => theme::STATUS_GREEN,
                            TransferStatus::WaitingAccept
                            | TransferStatus::Declined(_)
                            | TransferStatus::Cancelled => theme::STATUS_ORANGE,
                            TransferStatus::Failed(_) => theme::STATUS_RED,
                            TransferStatus::InProgress => Color32::from_rgb(76, 175, 255),
                        };
                        let card_stroke = match &t.status {
                            TransferStatus::Verified { .. } => {
                                Color32::from_rgb(48, 120, 64)
                            }
                            TransferStatus::Failed(_) => Color32::from_rgb(130, 48, 48),
                            _ => theme::BORDER_SUBTLE,
                        };

                        egui::Frame::none()
                            .fill(Color32::from_rgb(14, 14, 14))
                            .stroke(egui::Stroke::new(1.0_f32, card_stroke))
                            .inner_margin(6.0)
                            .show(ui, |ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(ui.available_width(), 20.0),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if t.status.is_active() {
                                            if ui.small_button("[CANCEL]").clicked() {
                                                t.cancel
                                                    .store(true, std::sync::atomic::Ordering::Relaxed);
                                            }
                                        } else {
                                            if ui.small_button("[×]").clicked() {
                                                dismiss_id = Some(t.id.clone());
                                            }
                                            if let TransferStatus::Verified {
                                                saved_path: Some(ref p),
                                                ..
                                            } = t.status
                                            {
                                                if ui.small_button("[OPEN FOLDER]").clicked() {
                                                    open_path = Some(p.clone());
                                                }
                                            }
                                        }

                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.label(
                                                    egui::RichText::new(dir_tag)
                                                        .color(dir_color)
                                                        .small()
                                                        .strong(),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{}{kind_tag}",
                                                        sanitize_display_text(&t.item_name)
                                                    ))
                                                    .color(Color32::WHITE)
                                                    .strong(),
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(format!(
                                                            "({} | {})",
                                                            sanitize_display_text(&t.peer_name),
                                                            t.peer_ip
                                                        ))
                                                        .color(theme::TEXT_MUTED)
                                                        .small(),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                    },
                                );

                                let frac = match &t.status {
                                    TransferStatus::Verified { .. } => 1.0_f32,
                                    TransferStatus::InProgress => {
                                        if t.total_bytes == 0 {
                                            1.0_f32
                                        } else {
                                            (t.bytes_transferred as f64 / t.total_bytes as f64)
                                                .clamp(0.0, 1.0)
                                                as f32
                                        }
                                    }
                                    _ => 0.0_f32,
                                };

                                let (bar_rect, bar_resp) = ui.allocate_exact_size(
                                    egui::vec2(ui.available_width(), 8.0),
                                    egui::Sense::hover(),
                                );
                                if ui.is_rect_visible(bar_rect) {
                                    let painter = ui.painter();
                                    painter.rect_filled(
                                        bar_rect,
                                        egui::Rounding::ZERO,
                                        Color32::from_rgb(28, 28, 28),
                                    );
                                    if frac > 0.0 {
                                        let fill_w = (bar_rect.width() * frac).max(2.0);
                                        let fill_rect = egui::Rect::from_min_size(
                                            bar_rect.min,
                                            egui::vec2(fill_w.min(bar_rect.width()), bar_rect.height()),
                                        );
                                        painter.rect_filled(
                                            fill_rect,
                                            egui::Rounding::ZERO,
                                            bar_fill,
                                        );
                                    }
                                    painter.rect_stroke(
                                        bar_rect,
                                        egui::Rounding::ZERO,
                                        egui::Stroke::new(1.0_f32, theme::BORDER_SUBTLE),
                                    );
                                }
                                if let TransferStatus::Verified { ref sha256_hex, .. } = t.status {
                                    bar_resp.on_hover_text(format!("SHA-256: {sha256_hex}"));
                                }

                                ui.add_space(2.0);
                                let (left_text, left_color, right_text) = match &t.status {
                                    TransferStatus::WaitingAccept => (
                                        "WAITING FOR RECEIVER TO ACCEPT...".to_string(),
                                        theme::STATUS_ORANGE,
                                        None,
                                    ),
                                    TransferStatus::InProgress => {
                                        if let Some(phase_label) = t.current_item.strip_prefix("PHASE:") {
                                            let detail = if t.total_bytes > 0 {
                                                let pct = (frac * 100.0).clamp(0.0, 100.0);
                                                format!(
                                                    "{}  •  {pct:.0}%  ({} / {})",
                                                    phase_label.to_ascii_uppercase(),
                                                    format_bytes(t.bytes_transferred),
                                                    format_bytes(t.total_bytes),
                                                )
                                            } else {
                                                phase_label.to_ascii_uppercase()
                                            };
                                            let right = if t.bytes_per_sec >= 1.0 {
                                                let spd = format_bytes(t.bytes_per_sec as u64);
                                                let eta = format_eta(estimate_transfer_eta_secs(
                                                    t.bytes_transferred,
                                                    t.total_bytes,
                                                    t.bytes_per_sec,
                                                ));
                                                Some(format!("{spd}/s  |  ETA {eta}"))
                                            } else {
                                                None
                                            };
                                            (
                                                detail,
                                                Color32::from_rgb(110, 195, 255),
                                                right,
                                            )
                                        } else if t.current_item == "Already up to date" {
                                            (
                                                "ALREADY UP TO DATE".to_string(),
                                                theme::STATUS_GREEN,
                                                None,
                                            )
                                        } else {
                                            let pct = (frac * 100.0).clamp(0.0, 100.0);
                                            let files_suffix = if t.is_folder || t.total_files > 1 {
                                                format!(
                                                    "  •  {}/{} files",
                                                    t.files_completed,
                                                    t.total_files.max(1)
                                                )
                                            } else {
                                                String::new()
                                            };
                                            let spd = format_bytes(t.bytes_per_sec.max(0.0) as u64);
                                            let eta = format_eta(estimate_transfer_eta_secs(
                                                t.bytes_transferred,
                                                t.total_bytes,
                                                t.bytes_per_sec,
                                            ));
                                            (
                                                format!(
                                                    "{pct:.1}%  •  {} / {}{files_suffix}",
                                                    format_bytes(t.bytes_transferred),
                                                    format_bytes(t.total_bytes),
                                                ),
                                                Color32::WHITE,
                                                Some(format!("{spd}/s  |  ETA {eta}")),
                                            )
                                        }
                                    }
                                    TransferStatus::Verified {
                                        sha256_hex,
                                        diff_summary,
                                        ..
                                    } => {
                                        let short = if sha256_hex.len() >= 12 {
                                            &sha256_hex[..12]
                                        } else {
                                            sha256_hex.as_str()
                                        };
                                        let label = if let Some(ds) = diff_summary {
                                            let extra_n = ds.extra_files.len() + ds.extra_dirs.len();
                                            let extra_suffix = if extra_n > 0 {
                                                format!(", {extra_n} extra")
                                            } else {
                                                String::new()
                                            };
                                            let total_saved =
                                                ds.skipped_bytes + ds.delta_reused_bytes;
                                            format!(
                                                "SYNCED ({} upd, {} skip — saved {}{extra_suffix})  •  SHA-256 {short}...",
                                                ds.updated_files,
                                                ds.skipped_files,
                                                format_bytes(total_saved),
                                            )
                                        } else {
                                            format!(
                                                "VERIFIED (SHA-256 {short}...)  •  {}",
                                                format_bytes(t.bytes_transferred)
                                            )
                                        };
                                        (label, theme::STATUS_GREEN, None)
                                    }
                                    TransferStatus::Declined(reason) => (
                                        format!("DECLINED: {reason}"),
                                        theme::STATUS_ORANGE,
                                        None,
                                    ),
                                    TransferStatus::Cancelled => {
                                        ("CANCELLED".to_string(), theme::STATUS_ORANGE, None)
                                    }
                                    TransferStatus::Failed(err) => (
                                        format!("FAILED: {err}"),
                                        theme::STATUS_RED,
                                        None,
                                    ),
                                };

                                ui.allocate_ui_with_layout(
                                    egui::vec2(ui.available_width(), 16.0),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if let Some(rt) = right_text {
                                            ui.label(
                                                egui::RichText::new(rt)
                                                    .color(Color32::WHITE)
                                                    .small()
                                                    .strong(),
                                            );
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(left_text)
                                                            .color(left_color)
                                                            .small(),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                    },
                                );
                            });
                        ui.add_space(4.0);
                    }
                });
        });

        if clear_done {
            room.transfers.retain(|t| t.status.is_active());
        } else if let Some(id) = dismiss_id {
            room.transfers.retain(|t| t.id != id);
        }
    }

    if let Some(p) = open_path {
        app.open_transfer_folder(&p);
    }
}

fn render_peers_panel(
    ui: &mut egui::Ui,
    active_id: &str,
    display_peers: &[DisplayPeer],
    friends: &[FriendEntry],
    room_allowed_keys: &[crate::rooms::AllowedPeerEntry],
    approved_keys: &[(String, String, String)],
    games: &[DiscoveredGame],
    can_revoke: bool,
    userspace_only: bool,
    hovered_drop_active: bool,
    drop_pointer_pos: Option<egui::Pos2>,
    peer_row_rects: &mut Vec<(egui::Rect, String, std::net::Ipv4Addr)>,
    copied_peer_ip: &mut Option<std::net::Ipv4Addr>,
    revoke_vlan_pubkey_hex: &mut Option<String>,
    revoke_remembered_hex: &mut Option<String>,
    trust_allowlist_peer: &mut Option<(String, String, String)>,
    open_nick_modal_for: &mut Option<(String, String)>,
    send_peer_transfer: &mut Option<(String, std::net::Ipv4Addr, bool)>,
) {
    theme::panel_frame().inner_margin(8.0).show(ui, |ui| {
        ui.set_min_height((ui.available_height()).max(0.0));
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 22.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.label(
                    egui::RichText::new(format!("PEERS ({})", display_peers.len()))
                        .color(Color32::WHITE)
                        .strong(),
                );
            },
        );
        ui.separator();
        let approved_reserve = if approved_keys.is_empty() {
            0.0
        } else {
            42.0
        };
        let scroll_max_h = (ui.available_height() - approved_reserve).max(40.0);
        egui::ScrollArea::vertical()
            .id_salt(("room_peers_scroll", active_id))
            .max_height(scroll_max_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if display_peers.is_empty() {
                    ui.label(egui::RichText::new("NO ACTIVE PEERS.").color(theme::TEXT_MUTED));
                    return;
                }
                let row_w = ui.available_width();
                for peer in display_peers {
                    match &peer.kind {
                        DisplayPeerKind::VlanRemote {
                            peer_id,
                            pubkey_hex,
                            virtual_ip,
                            direct,
                            fingerprint,
                            game_app_id,
                            status,
                            joinable,
                        } => {
                            let (peer_status, link_label) = if *direct {
                                (ConnStatus::Connected, "DIRECT")
                            } else {
                                (ConnStatus::Degraded, "RELAY")
                            };
                            let friend_entry = if pubkey_hex.is_empty() {
                                None
                            } else {
                                friends
                                    .iter()
                                    .find(|f| f.pubkey_hex.eq_ignore_ascii_case(pubkey_hex))
                            };
                            let display_name = friend_entry
                                .map(|f| f.nickname.trim())
                                .filter(|n| !n.is_empty())
                                .unwrap_or(peer.name.as_str());
                            let is_trusted_friend = friend_entry.is_some_and(|f| f.trusted);
                            let is_allowlisted = !pubkey_hex.is_empty()
                                && room_allowed_keys
                                    .iter()
                                    .any(|e| e.pubkey_hex.eq_ignore_ascii_case(pubkey_hex));

                            let extra =
                                format_game_suffix(games, *game_app_id, status, *joinable);
                            let link_kind = if userspace_only { "NO-TUN" } else { "VLAN" };
                            let meta = if extra.is_empty() {
                                format!("{virtual_ip}  |  {link_kind}")
                            } else {
                                format!("{virtual_ip}  |  {extra}")
                            };
                            let alias_note = if display_name != peer.name {
                                format!(" (peer: {})", peer.name)
                            } else {
                                String::new()
                            };
                            let hover = if fingerprint.is_empty() {
                                format!("{link_label} | {display_name}{alias_note} | {meta} | id: {peer_id}")
                            } else {
                                format!(
                                    "{link_label} | {display_name}{alias_note} | {meta} | id: {peer_id} | FP: {fingerprint}"
                                )
                            };

                            let single_line = row_w >= 680.0;
                            let mut act_file = false;
                            let mut act_folder = false;
                            let mut act_copy_ip = false;
                            let mut act_nick = false;
                            let mut act_trust = false;
                            let mut act_revoke = false;

                            let row_resp = ui.scope(|ui| {
                                if single_line {
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(row_w, 24.0),
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if can_revoke
                                                && !pubkey_hex.is_empty()
                                                && ui.small_button("[REVOKE]").clicked()
                                            {
                                                act_revoke = true;
                                            }
                                            if !pubkey_hex.is_empty() {
                                                if is_trusted_friend && is_allowlisted {
                                                    if ui
                                                        .small_button(
                                                            egui::RichText::new("[TRUSTED]")
                                                                .color(theme::STATUS_GREEN),
                                                        )
                                                        .on_hover_text(
                                                            "Trusted & allowlisted (click to edit)",
                                                        )
                                                        .clicked()
                                                    {
                                                        act_nick = true;
                                                    }
                                                } else if ui
                                                    .small_button("[TRUST]")
                                                    .on_hover_text(
                                                        "Trust peer in Address Book & add Ed25519 key to allowlist",
                                                    )
                                                    .clicked()
                                                {
                                                    act_trust = true;
                                                }
                                                if ui
                                                    .small_button("[NICK]")
                                                    .on_hover_text(
                                                        "Set local nickname in Address Book",
                                                    )
                                                    .clicked()
                                                {
                                                    act_nick = true;
                                                }
                                            }
                                            if !userspace_only && ui.small_button("[COPY IP]").clicked() {
                                                act_copy_ip = true;
                                            }
                                            if ui
                                                .small_button("[FOLDER]")
                                                .on_hover_text(format!(
                                                    "Send folder to {display_name} over E2EE VLAN"
                                                ))
                                                .clicked()
                                            {
                                                act_folder = true;
                                            }
                                            if ui
                                                .small_button("[FILE]")
                                                .on_hover_text(format!(
                                                    "Send file to {display_name} over E2EE VLAN"
                                                ))
                                                .clicked()
                                            {
                                                act_file = true;
                                            }
                                            ui.with_layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    theme::status_indicator(
                                                        ui,
                                                        peer_status,
                                                        link_label,
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(display_name)
                                                            .color(Color32::WHITE)
                                                            .strong(),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(&meta)
                                                                .color(theme::TEXT_MUTED),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&hover);
                                                },
                                            );
                                        },
                                    );
                                } else {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 3.0;
                                        ui.horizontal(|ui| {
                                            theme::status_indicator(ui, peer_status, link_label);
                                            ui.label(
                                                egui::RichText::new(display_name)
                                                    .color(Color32::WHITE)
                                                    .strong(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&meta)
                                                        .color(theme::TEXT_MUTED),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&hover);
                                        });
                                        ui.horizontal_wrapped(|ui| {
                                            ui.spacing_mut().item_spacing.x = 4.0;
                                            if ui
                                                .small_button("[FILE]")
                                                .on_hover_text(format!(
                                                    "Send file to {display_name} over E2EE VLAN"
                                                ))
                                                .clicked()
                                            {
                                                act_file = true;
                                            }
                                            if ui
                                                .small_button("[FOLDER]")
                                                .on_hover_text(format!(
                                                    "Send folder to {display_name} over E2EE VLAN"
                                                ))
                                                .clicked()
                                            {
                                                act_folder = true;
                                            }
                                            if !userspace_only && ui.small_button("[COPY IP]").clicked() {
                                                act_copy_ip = true;
                                            }
                                            if !pubkey_hex.is_empty() {
                                                if ui
                                                    .small_button("[NICK]")
                                                    .on_hover_text(
                                                        "Set local nickname in Address Book",
                                                    )
                                                    .clicked()
                                                {
                                                    act_nick = true;
                                                }
                                                if is_trusted_friend && is_allowlisted {
                                                    if ui
                                                        .small_button(
                                                            egui::RichText::new("[TRUSTED]")
                                                                .color(theme::STATUS_GREEN),
                                                        )
                                                        .on_hover_text(
                                                            "Trusted & allowlisted (click to edit)",
                                                        )
                                                        .clicked()
                                                    {
                                                        act_nick = true;
                                                    }
                                                } else if ui
                                                    .small_button("[TRUST]")
                                                    .on_hover_text(
                                                        "Trust peer in Address Book & add Ed25519 key to allowlist",
                                                    )
                                                    .clicked()
                                                {
                                                    act_trust = true;
                                                }
                                            }
                                            if can_revoke
                                                && !pubkey_hex.is_empty()
                                                && ui.small_button("[REVOKE]").clicked()
                                            {
                                                act_revoke = true;
                                            }
                                        });
                                        ui.add_space(4.0);
                                    });
                                }
                            });

                            if act_revoke {
                                *revoke_vlan_pubkey_hex = Some(pubkey_hex.clone());
                            } else if act_trust {
                                *trust_allowlist_peer = Some((
                                    peer_id.clone(),
                                    peer.name.clone(),
                                    pubkey_hex.clone(),
                                ));
                            } else if act_nick {
                                *open_nick_modal_for =
                                    Some((pubkey_hex.clone(), peer.name.clone()));
                            } else if act_copy_ip {
                                ui.ctx().copy_text(virtual_ip.to_string());
                                *copied_peer_ip = Some(*virtual_ip);
                            } else if act_folder {
                                *send_peer_transfer =
                                    Some((display_name.to_string(), *virtual_ip, true));
                            } else if act_file {
                                *send_peer_transfer =
                                    Some((display_name.to_string(), *virtual_ip, false));
                            }

                            let rect = row_resp.response.rect;
                            peer_row_rects.push((rect, display_name.to_string(), *virtual_ip));
                            if hovered_drop_active
                                && drop_pointer_pos.is_some_and(|pos| rect.contains(pos))
                            {
                                ui.painter().rect_filled(
                                    rect,
                                    egui::Rounding::ZERO,
                                    Color32::from_rgba_unmultiplied(76, 217, 100, 32),
                                );
                                ui.painter().rect_stroke(
                                    rect,
                                    egui::Rounding::ZERO,
                                    egui::Stroke::new(1.5_f32, theme::STATUS_GREEN),
                                );
                            }
                        }
                        DisplayPeerKind::MqttRemote {
                            peer_id,
                            direct,
                            game_app_id,
                            status,
                            joinable,
                        } => {
                            let (peer_status, link_label) = if *game_app_id == 0 {
                                (ConnStatus::Connected, "ONLINE")
                            } else if *direct {
                                (ConnStatus::Connected, "DIRECT")
                            } else {
                                (ConnStatus::Degraded, "RELAY")
                            };
                            let extra =
                                format_game_suffix(games, *game_app_id, status, *joinable);
                            let meta = if extra.is_empty() {
                                "LAUNCHER".to_string()
                            } else {
                                extra
                            };
                            let hover = format!("{link_label} | {} | {meta} | id: {peer_id}", peer.name);
                            ui.horizontal(|ui| {
                                theme::status_indicator(ui, peer_status, link_label);
                                ui.label(
                                    egui::RichText::new(&peer.name)
                                        .color(Color32::WHITE)
                                        .strong(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(meta).color(theme::TEXT_MUTED),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(hover);
                            });
                        }
                        DisplayPeerKind::LocalSelf {
                            virtual_ip,
                            role_label,
                        } => {
                            let meta = match virtual_ip {
                                Some(vip) => format!("{vip}  |  {role_label}"),
                                None => (*role_label).to_string(),
                            };
                            let copy_vip = if !userspace_only { *virtual_ip } else { None };
                            if row_w >= 340.0 {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(row_w, 24.0),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if let Some(vip) = copy_vip {
                                            if ui.small_button("[COPY IP]").clicked() {
                                                ui.ctx().copy_text(vip.to_string());
                                                *copied_peer_ip = Some(vip);
                                            }
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                theme::status_indicator(
                                                    ui,
                                                    ConnStatus::Connected,
                                                    "YOU",
                                                );
                                                ui.label(
                                                    egui::RichText::new(&peer.name)
                                                        .color(Color32::WHITE)
                                                        .strong(),
                                                );
                                                ui.add(
                                                    egui::Label::new(
                                                        egui::RichText::new(&meta)
                                                            .color(theme::TEXT_MUTED),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                    },
                                );
                            } else {
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    ui.horizontal(|ui| {
                                        theme::status_indicator(
                                            ui,
                                            ConnStatus::Connected,
                                            "YOU",
                                        );
                                        ui.label(
                                            egui::RichText::new(&peer.name)
                                                .color(Color32::WHITE)
                                                .strong(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&meta)
                                                    .color(theme::TEXT_MUTED),
                                            )
                                            .truncate(),
                                        );
                                    });
                                    if let Some(vip) = copy_vip {
                                        if ui.small_button("[COPY IP]").clicked() {
                                            ui.ctx().copy_text(vip.to_string());
                                            *copied_peer_ip = Some(vip);
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            });
        if !approved_keys.is_empty() {
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("APPROVED KEYS:")
                        .color(theme::TEXT_MUTED)
                        .small(),
                );
                for (phex, label, fp) in approved_keys {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        ui.label(
                            egui::RichText::new(format!("{label} [{fp}]"))
                                .small()
                                .color(Color32::WHITE),
                        )
                        .on_hover_text(phex.as_str());
                        if ui
                            .small_button("[REVOKE]")
                            .on_hover_text("Revoke approved Ed25519 key")
                            .clicked()
                        {
                            *revoke_remembered_hex = Some(phex.clone());
                        }
                    });
                }
            });
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_chat_panel(
    ui: &mut egui::Ui,
    active_id: &str,
    chat_log: &[String],
    chat_input: &mut String,
    busy: bool,
    room_sig: &str,
    room_code: &str,
    sender: &str,
    pending_chat_send: &mut Option<(String, String, String, String)>,
    clear_chat: &mut bool,
) {
    theme::panel_frame().inner_margin(8.0).show(ui, |ui| {
        ui.set_min_height((ui.available_height()).max(0.0));
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 22.0),
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                if ui.small_button("[CLEAR]").clicked() {
                    *clear_chat = true;
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new("ROOM CHAT")
                            .color(Color32::WHITE)
                            .strong(),
                    );
                });
            },
        );
        ui.separator();
        let scroll_h = (ui.available_height() - 32.0).max(40.0);
        egui::ScrollArea::vertical()
            .id_salt(("room_chat_scroll", active_id))
            .max_height(scroll_h)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if chat_log.is_empty() {
                    ui.label(egui::RichText::new("NO MESSAGES YET.").color(theme::TEXT_MUTED));
                } else {
                    for line in chat_log {
                        ui.add(egui::Label::new(sanitize_chat_text(line)).wrap());
                    }
                }
            });
        ui.add_space(4.0);
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 24.0),
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                let send_clicked = ui
                    .add_enabled(!busy, egui::Button::new("[SEND]"))
                    .clicked();
                let resp = ui.add(
                    egui::TextEdit::singleline(chat_input)
                        .hint_text("Message room...")
                        .desired_width(ui.available_width()),
                );
                let enter_pressed =
                    resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (send_clicked || enter_pressed) && !busy && !chat_input.trim().is_empty() {
                    let text = sanitize_chat_text(chat_input);
                    chat_input.clear();
                    if !text.is_empty() {
                        *pending_chat_send = Some((
                            room_sig.to_string(),
                            room_code.to_string(),
                            sender.to_string(),
                            text,
                        ));
                    }
                    resp.request_focus();
                }
            },
        );
    });
}

fn render_host_card(
    ui: &mut egui::Ui,
    min_height: f32,
    host_quick: &mut bool,
    open_perm_modal: &mut bool,
) {
    theme::panel_frame().inner_margin(12.0).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        if min_height > 0.0 {
            ui.set_min_height(min_height);
        }
        ui.label(
            egui::RichText::new("HOST A ROOM")
                .color(Color32::WHITE)
                .strong(),
        );
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new("Create a new room and share the code with peers.")
                    .color(theme::TEXT_MUTED)
                    .small(),
            )
            .wrap(),
        );
        if min_height > 0.0 {
            ui.add_space(34.0);
        } else {
            ui.add_space(10.0);
        }
        let primary = egui::Button::new(
            egui::RichText::new("[ HOST QUICK ROOM ]")
                .color(Color32::BLACK)
                .strong(),
        )
        .fill(Color32::WHITE)
        .min_size(egui::vec2(ui.available_width(), 28.0));
        if ui.add(primary).clicked() {
            *host_quick = true;
        }
        ui.add_space(6.0);
        if ui
            .add(
                egui::Button::new("[ + NEW PERMANENT ROOM ]")
                    .min_size(egui::vec2(ui.available_width(), 26.0)),
            )
            .clicked()
        {
            *open_perm_modal = true;
        }
    });
}

fn checklist_vlan_button(state: &VlanServiceState) -> (&'static str, &'static str, Color32) {
    match state {
        VlanServiceState::ElevatedDirect
        | VlanServiceState::ServiceRunning { .. }
        | VlanServiceState::ServiceOnDemandReady
        | VlanServiceState::LinuxCapHelperReady { .. } => (
            "[VLAN READY]",
            "Virtual LAN service is already installed — click to view status or remove",
            theme::STATUS_GREEN,
        ),
        VlanServiceState::ServiceOutdated { .. } => (
            "[UPDATE VLAN]",
            "Installed VLAN service is outdated — click to update",
            theme::STATUS_ORANGE,
        ),
        VlanServiceState::ServiceInstalledStopped => (
            "[START VLAN SVC]",
            "VLAN service is installed but stopped — click to start",
            theme::STATUS_ORANGE,
        ),
        VlanServiceState::NotInstalled => (
            "[VLAN SETUP]",
            "Set up optional Virtual LAN service (not needed for NO-TUN File Share)",
            Color32::WHITE,
        ),
    }
}

fn render_first_run_checklist(app: &mut OsfGuiApp, ui: &mut egui::Ui, compact: bool) {
    let name_done = !is_default_guest_name(&app.player_name);
    let wrappers_or_vlan_done = app.wrappers_ready_regular
        || app.wrappers_ready_experimental
        || app.vlan_service_status.can_start_vlan();
    let room_done = !app.rooms.is_empty() || !app.saved_rooms.is_empty();
    let done_count = [name_done, wrappers_or_vlan_done, room_done]
        .into_iter()
        .filter(|&b| b)
        .count();

    let mut dismiss = false;
    let mut go_config = false;
    let mut open_wrappers = false;
    let mut open_vlan = false;
    let mut host_quick = false;
    let mut paste_join = false;

    theme::panel_frame()
        .inner_margin(if compact { 8.0 } else { 10.0 })
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("FIRST-RUN CHECKLIST ({done_count}/3)"))
                        .color(Color32::WHITE)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("[DISMISS]").clicked() {
                        dismiss = true;
                    }
                });
            });
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                let tag = if name_done { "[x]" } else { "[ ]" };
                let color = if name_done {
                    theme::STATUS_GREEN
                } else {
                    Color32::WHITE
                };
                ui.label(egui::RichText::new(format!("{tag} 1. Set Player Name")).color(color));
                if !name_done && ui.small_button("[SET NAME]").clicked() {
                    go_config = true;
                }
            });

            ui.horizontal_wrapped(|ui| {
                let tag = if wrappers_or_vlan_done { "[x]" } else { "[ ]" };
                let color = if wrappers_or_vlan_done {
                    theme::STATUS_GREEN
                } else {
                    Color32::WHITE
                };
                ui.label(
                    egui::RichText::new(format!(
                        "{tag} 2. Wrappers / VLAN Service (optional — NO-TUN File Share needs neither)"
                    ))
                    .color(color),
                );
                if ui.small_button("[WRAPPERS]").clicked() {
                    open_wrappers = true;
                }
                let (vlan_lbl, vlan_tip, vlan_color) =
                    checklist_vlan_button(&app.vlan_service_status.state);
                if ui
                    .small_button(egui::RichText::new(vlan_lbl).color(vlan_color))
                    .on_hover_text(vlan_tip)
                    .clicked()
                {
                    open_vlan = true;
                }
            });

            ui.horizontal_wrapped(|ui| {
                let tag = if room_done { "[x]" } else { "[ ]" };
                let color = if room_done {
                    theme::STATUS_GREEN
                } else {
                    Color32::WHITE
                };
                ui.label(
                    egui::RichText::new(format!("{tag} 3. Create or Join a Room")).color(color),
                );
                if app.rooms.is_empty() {
                    if ui.small_button("[HOST QUICK]").clicked() {
                        host_quick = true;
                    }
                    if ui.small_button("[PASTE & JOIN]").clicked() {
                        paste_join = true;
                    }
                }
            });
        });

    if dismiss {
        app.first_run_checklist_dismissed = true;
        app.save_profile();
        app.set_status("SETUP CHECKLIST DISMISSED (RE-ENABLE IN CONFIG)");
    } else if go_config {
        app.tab = Tab::Config;
    } else if open_wrappers {
        app.open_wrapper_download_modal();
    } else if open_vlan {
        app.open_vlan_service_modal(None);
    } else if host_quick {
        app.create_quick_room();
    } else if paste_join {
        app.paste_and_join_from_clipboard();
    }
}

fn render_join_card(
    ui: &mut egui::Ui,
    min_height: f32,
    join_code_input: &mut String,
    join_invite_out: &mut Option<(deeplink::OsfInviteLink, bool)>,
    paste_join_out: &mut bool,
) {
    theme::panel_frame().inner_margin(12.0).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        if min_height > 0.0 {
            ui.set_min_height(min_height);
        }
        ui.label(
            egui::RichText::new("JOIN A ROOM")
                .color(Color32::WHITE)
                .strong(),
        );
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(
                    "Enter a 6-32 character room code or paste an osf://join/ invite link.",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            )
            .wrap(),
        );
        ui.add_space(10.0);
        let resp = ui.add(
            egui::TextEdit::singleline(join_code_input)
                .hint_text("6-32 char code or osf://join/...")
                .desired_width(ui.available_width()),
        );
        let enter_pressed = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(6.0);
        let join_btn = egui::Button::new(
            egui::RichText::new("[ JOIN ROOM ]")
                .color(Color32::BLACK)
                .strong(),
        )
        .fill(Color32::WHITE)
        .min_size(egui::vec2(ui.available_width(), 28.0));
        if ui.add(join_btn).clicked() || enter_pressed {
            let trimmed = join_code_input.trim().to_string();
            if !trimmed.is_empty() {
                join_code_input.clear();
                let is_osf_uri = trimmed.to_ascii_lowercase().contains("osf://");
                let extracted = deeplink::extract_invite_from_text(&trimmed)
                    .unwrap_or_else(|| deeplink::OsfInviteLink::code_only(trimmed));
                *join_invite_out = Some((extracted, is_osf_uri));
            }
        }
        ui.add_space(6.0);
        if ui
            .add(
                egui::Button::new("[ PASTE & JOIN ]")
                    .min_size(egui::vec2(ui.available_width(), 26.0)),
            )
            .on_hover_text("Auto-extract room code or osf://join/ link from clipboard")
            .clicked()
        {
            *paste_join_out = true;
        }
    });
}

fn render_host_join_start(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    let mut host_quick = false;
    let mut open_perm_modal = false;
    let mut join_invite_out: Option<(deeplink::OsfInviteLink, bool)> = None;
    let mut paste_join_clicked = false;
    let mut connect_saved_id: Option<String> = None;
    let mut edit_saved_id: Option<String> = None;
    let mut save_identity = false;
    let mut open_settings = false;

    egui::ScrollArea::vertical()
        .id_salt("host_join_start_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let avail_w = ui.available_width();
            let max_w = avail_w.min(720.0).max(280.0);
            let side_pad = ((avail_w - max_w) * 0.5).max(0.0);

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if side_pad > 0.0 {
                    ui.add_space(side_pad);
                }
                ui.allocate_ui_with_layout(
                    egui::vec2(max_w, ui.available_height()),
                    egui::Layout::top_down(egui::Align::LEFT),
                    |ui| {
                        if !app.first_run_checklist_dismissed {
                            render_first_run_checklist(app, ui, false);
                            ui.add_space(10.0);
                        }

                        ui.horizontal(|ui| {
                            theme::draw_osf_logo(ui, 28.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.label(
                                    egui::RichText::new("HOST OR JOIN A ROOM")
                                        .color(Color32::WHITE)
                                        .strong(),
                                );
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(
                                            "Host an ephemeral Quick Room, join a friend's room code, or connect to a saved Permanent Room.",
                                        )
                                        .color(theme::TEXT_MUTED)
                                        .small(),
                                    )
                                    .wrap(),
                                );
                            });
                        });
                        ui.add_space(10.0);

                        if max_w >= 540.0 {
                            let gap = 10.0;
                            let col_w = ((max_w - gap) * 0.5).floor();
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(col_w, 0.0),
                                    egui::Layout::top_down(egui::Align::LEFT),
                                    |ui| {
                                        render_host_card(
                                            ui,
                                            158.0,
                                            &mut host_quick,
                                            &mut open_perm_modal,
                                        );
                                    },
                                );
                                ui.add_space(gap);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(max_w - gap - col_w, 0.0),
                                    egui::Layout::top_down(egui::Align::LEFT),
                                    |ui| {
                                        render_join_card(
                                            ui,
                                            158.0,
                                            &mut app.join_code_input,
                                            &mut join_invite_out,
                                            &mut paste_join_clicked,
                                        );
                                    },
                                );
                            });
                        } else {
                            render_host_card(ui, 0.0, &mut host_quick, &mut open_perm_modal);
                            ui.add_space(8.0);
                            render_join_card(
                                ui,
                                0.0,
                                &mut app.join_code_input,
                                &mut join_invite_out,
                                &mut paste_join_clicked,
                            );
                        }

                        if !app.saved_rooms.is_empty() {
                            ui.add_space(10.0);
                            theme::panel_frame().inner_margin(12.0).show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.label(
                                    egui::RichText::new(format!(
                                        "SAVED PERMANENT ROOMS ({})",
                                        app.saved_rooms.len()
                                    ))
                                    .color(Color32::WHITE)
                                    .strong(),
                                );
                                ui.separator();
                                for saved in &app.saved_rooms {
                                    let short_code = if saved.room_code.chars().count() > 12 {
                                        format!("{}...", saved.room_code.chars().take(10).collect::<String>())
                                    } else {
                                        saved.room_code.clone()
                                    };
                                    let auth_tag = match (saved.has_passphrase(), saved.has_allowlist()) {
                                        (true, true) => "PSK + ALLOWLIST",
                                        (true, false) => "PSK",
                                        (false, true) => "ALLOWLIST",
                                        (false, false) => "MANUAL",
                                    };
                                    let owner_tag = if saved.owner_pubkey.is_some() {
                                        "  |  OWNER-BOUND"
                                    } else {
                                        ""
                                    };
                                    let auto_tag = if saved.auto_connect_on_startup {
                                        "  |  [AUTO]"
                                    } else {
                                        ""
                                    };
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(ui.available_width(), 26.0),
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("[EDIT]").clicked() {
                                                edit_saved_id = Some(saved.id.clone());
                                            }
                                            if ui.small_button("[CONNECT]").clicked() {
                                                connect_saved_id = Some(saved.id.clone());
                                            }
                                            ui.with_layout(
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = 8.0;
                                                    ui.label(
                                                        egui::RichText::new(&saved.label)
                                                            .color(Color32::WHITE)
                                                            .strong(),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(format!(
                                                                "{short_code}  |  {auth_tag}{owner_tag}{auto_tag}"
                                                            ))
                                                            .color(theme::TEXT_MUTED),
                                                        )
                                                        .truncate(),
                                                    );
                                                },
                                            );
                                        },
                                    );
                                }
                            });
                        }

                        ui.add_space(10.0);
                        theme::panel_frame().inner_margin(10.0).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            let mode_name = MODES[app.mode_idx].0;
                            let sig_summary = if is_mqtt_signaling(&app.signal_server) {
                                "MQTT P2P"
                            } else {
                                app.signal_server.trim()
                            };
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), 26.0),
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("[SETTINGS]").clicked() {
                                        open_settings = true;
                                    }
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "MODE: {mode_name}  |  SIGNAL: {sig_summary}"
                                        ))
                                        .color(theme::TEXT_MUTED)
                                        .small(),
                                    );
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.label(
                                                egui::RichText::new("PLAYER NAME:")
                                                    .color(theme::TEXT_MUTED),
                                            );
                                            let name_resp = ui.add(
                                                egui::TextEdit::singleline(&mut app.player_name)
                                                    .desired_width(150.0),
                                            );
                                            let name_enter = name_resp.lost_focus()
                                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                            if ui.small_button("[SAVE]").clicked() || name_enter {
                                                save_identity = true;
                                            }
                                        },
                                    );
                                },
                            );
                        });
                    },
                );
            });
        });

    if host_quick {
        app.create_quick_room();
    } else if open_perm_modal {
        app.open_new_permanent_room_modal(None);
    } else if paste_join_clicked {
        app.paste_and_join_from_clipboard();
    } else if let Some((invite, is_osf_uri)) = join_invite_out {
        if is_osf_uri {
            app.open_deeplink_confirm(invite);
        } else {
            app.join_room_from_invite(invite, None, true);
        }
    } else if let Some(sid) = connect_saved_id {
        app.open_saved_room(&sid);
    } else if let Some(sid) = edit_saved_id {
        app.open_edit_permanent_room_modal(&sid);
    }
    if save_identity {
        app.save_profile();
        app.set_status("PLAYER NAME SAVED");
    }
    if open_settings {
        app.tab = Tab::Config;
    }
}
