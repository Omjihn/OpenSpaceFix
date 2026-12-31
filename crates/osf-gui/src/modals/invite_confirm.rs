use crate::app::OsfGuiApp;
use crate::rooms::sanitize_display_text;
use crate::theme;
use eframe::egui::{self, Color32};
use std::time::Duration;

pub const MAX_PASSPHRASE_BYTES: usize = 256;
pub const DEEPLINK_CONFIRM_COOLDOWN: Duration = Duration::from_millis(400);

fn validate_modal_passphrase(
    raw: &str,
    saved_has_pass: bool,
    passphrase_required: bool,
) -> Result<Option<String>, String> {
    if saved_has_pass {
        return Ok(None);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if passphrase_required {
            return Err("Enter the room passphrase to join.".to_string());
        }
        return Ok(None);
    }
    if trimmed.len() > MAX_PASSPHRASE_BYTES {
        return Err(format!(
            "Passphrase must be at most {MAX_PASSPHRASE_BYTES} bytes."
        ));
    }
    Ok(Some(trimmed.to_string()))
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    let Some(pending_invite) = app.pending_deeplink.clone() else {
        return;
    };

    let mut open = true;
    let mut confirm_join = false;
    let mut keep_saved_join = false;
    let mut update_owner_join = false;
    let mut cancel_join = false;

    let matched_saved = app
        .saved_rooms
        .iter()
        .find(|s| s.room_code.eq_ignore_ascii_case(&pending_invite.room_code))
        .cloned();
    let has_owner_conflict = app.find_saved_owner_conflict(&pending_invite).is_some();
    let saved_has_pass = matched_saved.as_ref().is_some_and(|s| s.has_passphrase());
    let unbound_link_on_bound_saved = matched_saved
        .as_ref()
        .is_some_and(|s| s.owner_pubkey.is_some())
        && pending_invite.owner_pubkey.is_none();
    let passphrase_required = !saved_has_pass && pending_invite.requires_passphrase;

    let remaining_cooldown = app
        .pending_deeplink_opened_at
        .and_then(|t| DEEPLINK_CONFIRM_COOLDOWN.checked_sub(t.elapsed()));
    let cooldown_ready = remaining_cooldown.is_none();
    if let Some(rem) = remaining_cooldown {
        ctx.request_repaint_after(rem);
    }

    egui::Window::new("CONFIRM INVITE LINK")
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
        .show(ctx, |ui| {
            if app.pending_deeplink_replaced {
                ui.label(
                    egui::RichText::new(
                        "Invite link changed while open — verify room code and owner before joining.",
                    )
                    .color(theme::STATUS_ORANGE)
                    .strong()
                    .small(),
                );
                ui.add_space(4.0);
            }

            ui.label("An osf:// invite link asked to join room:");
            ui.add_space(4.0);
            let heading = if let Some(ref inv_name) = pending_invite.name {
                format!(
                    "{}  ({})",
                    sanitize_display_text(&pending_invite.room_code),
                    sanitize_display_text(inv_name)
                )
            } else {
                sanitize_display_text(&pending_invite.room_code)
            };
            ui.label(
                egui::RichText::new(heading)
                    .monospace()
                    .strong()
                    .color(theme::STATUS_GREEN),
            );
            ui.add_space(2.0);
            let owner_desc = match pending_invite.owner_pubkey.as_deref() {
                Some(pk_hex) => format!("Owner: {}", app.format_owner_identity(pk_hex)),
                None => "Owner: Unbound (no owner key in link)".to_string(),
            };
            let owner_color = if pending_invite.owner_pubkey.is_some() {
                Color32::WHITE
            } else {
                theme::STATUS_ORANGE
            };
            ui.label(egui::RichText::new(owner_desc).color(owner_color).small());

            if unbound_link_on_bound_saved {
                ui.label(
                    egui::RichText::new(
                        "Link omits owner key; your saved owner binding will be enforced.",
                    )
                    .color(theme::STATUS_ORANGE)
                    .small(),
                );
            } else if pending_invite.owner_pubkey.is_none()
                && pending_invite.requires_passphrase
                && matched_saved.is_none()
            {
                ui.label(
                    egui::RichText::new(
                        "Unbound link: manual peer approval remains enforced.",
                    )
                    .color(theme::STATUS_ORANGE)
                    .small(),
                );
            }

            if pending_invite.has_custom_servers() {
                ui.add_space(6.0);
                ui.group(|ui| {
                    ui.label(
                        egui::RichText::new("CUSTOM SERVERS IN INVITE LINK:")
                            .color(theme::STATUS_ORANGE)
                            .strong()
                            .small(),
                    );
                    if let Some(ref sig) = pending_invite.signal_server {
                        ui.label(
                            egui::RichText::new(format!(
                                "Signal: {}",
                                sanitize_display_text(sig)
                            ))
                            .color(theme::STATUS_ORANGE)
                            .monospace()
                            .small(),
                        );
                    }
                    if let Some(ref rel) = pending_invite.relay_server {
                        ui.label(
                            egui::RichText::new(format!(
                                "Relay: {}",
                                sanitize_display_text(rel)
                            ))
                            .color(theme::STATUS_ORANGE)
                            .monospace()
                            .small(),
                        );
                    }
                });
            }

            if let Some(ref saved) = matched_saved {
                ui.add_space(6.0);
                let saved_label = sanitize_display_text(&saved.label);
                if has_owner_conflict {
                    let saved_owner_desc = match saved.owner_pubkey.as_deref() {
                        Some(pk_hex) => app.format_owner_identity(pk_hex),
                        None => "Unbound".to_string(),
                    };
                    let inv_owner_desc = pending_invite
                        .owner_pubkey
                        .as_deref()
                        .map(|pk_hex| app.format_owner_identity(pk_hex))
                        .unwrap_or_else(|| "Unbound".to_string());
                    ui.label(
                        egui::RichText::new(format!(
                            "OWNER CONFLICT with saved room '{saved_label}'!"
                        ))
                        .color(theme::STATUS_RED)
                        .strong(),
                    );
                    ui.label(
                        egui::RichText::new(format!("Saved owner:  {saved_owner_desc}"))
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                    ui.label(
                        egui::RichText::new(format!("Invite owner: {inv_owner_desc}"))
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                } else {
                    ui.label(
                        egui::RichText::new(format!(
                            "Matches your saved permanent room '{saved_label}'."
                        ))
                        .color(theme::STATUS_ORANGE)
                        .small(),
                    );
                }
            }

            ui.add_space(6.0);
            if saved_has_pass {
                let saved_label = matched_saved
                    .as_ref()
                    .map(|s| sanitize_display_text(&s.label))
                    .unwrap_or_default();
                ui.label(
                    egui::RichText::new(format!(
                        "Using saved passphrase for '{saved_label}' (use [EDIT] in Room settings to change)."
                    ))
                    .color(theme::TEXT_MUTED)
                    .small(),
                );
            } else {
                if passphrase_required {
                    let notice = if let Some(ref saved) = matched_saved {
                        format!(
                            "PASSPHRASE REQUIRED — Saved room '{}' has no passphrase saved.",
                            sanitize_display_text(&saved.label)
                        )
                    } else {
                        "PASSPHRASE REQUIRED — Enter the room passphrase shared by the host."
                            .to_string()
                    };
                    ui.label(
                        egui::RichText::new(notice)
                            .color(theme::STATUS_ORANGE)
                            .strong()
                            .small(),
                    );
                    ui.add_space(2.0);
                }
                ui.horizontal(|ui| {
                    let lbl = if passphrase_required {
                        "PASSPHRASE:"
                    } else {
                        "PASSPHRASE (OPT):"
                    };
                    ui.label(lbl);
                    let hint = if passphrase_required {
                        "Enter room passphrase"
                    } else {
                        "Optional — only if room requires a password"
                    };
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut app.pending_deeplink_passphrase)
                            .password(!app.pending_deeplink_show_pass)
                            .char_limit(MAX_PASSPHRASE_BYTES)
                            .hint_text(hint)
                            .desired_width(210.0),
                    );
                    if resp.changed() {
                        app.pending_deeplink_error = None;
                    }
                    if app.pending_deeplink_focus_pass
                        && passphrase_required
                        && !app.pending_deeplink_replaced
                    {
                        resp.request_focus();
                        app.pending_deeplink_focus_pass = false;
                    }
                    let vis_lbl = if app.pending_deeplink_show_pass {
                        "[HIDE]"
                    } else {
                        "[SHOW]"
                    };
                    if ui.button(vis_lbl).clicked() {
                        app.pending_deeplink_show_pass = !app.pending_deeplink_show_pass;
                    }
                    if !has_owner_conflict
                        && cooldown_ready
                        && resp.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        confirm_join = true;
                    }
                });
            }

            if let Some(ref err) = app.pending_deeplink_error {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(err).color(theme::STATUS_RED).small());
            }

            if matched_saved.is_none() {
                ui.add_space(6.0);
                ui.checkbox(
                    &mut app.pending_deeplink_save_permanent,
                    "Save as Permanent Room",
                );
            }

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                if has_owner_conflict {
                    if ui.button("[KEEP SAVED & JOIN]").clicked() {
                        keep_saved_join = true;
                    }
                    if ui
                        .add_enabled(cooldown_ready, egui::Button::new("[UPDATE OWNER & JOIN]"))
                        .clicked()
                    {
                        update_owner_join = true;
                    }
                    if ui.button("[CANCEL]").clicked() {
                        cancel_join = true;
                    }
                } else {
                    if ui
                        .add_enabled(cooldown_ready, egui::Button::new("[JOIN ROOM]"))
                        .clicked()
                    {
                        confirm_join = true;
                    }
                    if ui.button("[CANCEL]").clicked() {
                        cancel_join = true;
                    }
                }
            });
        });

    if keep_saved_join {
        app.clear_pending_deeplink();
        if let Some(saved) = matched_saved {
            app.open_saved_room(&saved.id);
        }
    } else if update_owner_join {
        match validate_modal_passphrase(
            &app.pending_deeplink_passphrase,
            saved_has_pass,
            passphrase_required,
        ) {
            Ok(entered_pass) => {
                app.clear_pending_deeplink();
                app.apply_deeplink_update_saved_owner(pending_invite, entered_pass);
            }
            Err(msg) => {
                app.pending_deeplink_error = Some(msg);
            }
        }
    } else if confirm_join {
        match validate_modal_passphrase(
            &app.pending_deeplink_passphrase,
            saved_has_pass,
            passphrase_required,
        ) {
            Ok(entered_pass) => {
                let save_perm = app.pending_deeplink_save_permanent && matched_saved.is_none();
                app.clear_pending_deeplink();
                if save_perm {
                    app.join_and_save_permanent_from_invite(pending_invite, entered_pass);
                } else {
                    app.join_room_from_invite(pending_invite, entered_pass, false);
                }
            }
            Err(msg) => {
                app.pending_deeplink_error = Some(msg);
            }
        }
    } else if cancel_join || !open {
        app.clear_pending_deeplink();
        app.set_status("INVITE LINK CANCELLED");
    }
}
