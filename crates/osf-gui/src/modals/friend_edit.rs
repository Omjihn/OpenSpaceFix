use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_vlan::{parse_pubkey_hex, pubkey_fingerprint};

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.friend_modal_open {
        return;
    }

    let mut open = app.friend_modal_open;
    let mut save_clicked = false;
    let mut remove_clicked = false;
    let mut cancel_clicked = false;

    let fp = parse_pubkey_hex(&app.friend_modal_pubkey_hex)
        .map(|pk| pubkey_fingerprint(&pk))
        .unwrap_or_else(|_| "INVALID KEY".to_string());
    let has_saved = app.friend_by_pubkey(&app.friend_modal_pubkey_hex).is_some();

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(430.0).max(300.0);

    egui::Window::new("FRIEND // NICKNAME & TRUST")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .show(ctx, |ui| {
            ui.label(
                egui::RichText::new(format!("ED25519 FINGERPRINT: {fp}"))
                    .color(Color32::WHITE)
                    .strong(),
            );
            if !app.friend_modal_reported_name.trim().is_empty() {
                ui.label(
                    egui::RichText::new(format!(
                        "REPORTED NAME: {}",
                        app.friend_modal_reported_name
                    ))
                    .color(theme::TEXT_MUTED)
                    .small(),
                );
            }
            ui.separator();

            theme::kv_row(ui, "NICKNAME:", 96.0, |ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut app.friend_modal_nickname)
                        .hint_text("Local alias (blank = use peer name)")
                        .desired_width(ui.available_width()),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    save_clicked = true;
                }
            });
            ui.add_space(4.0);
            ui.checkbox(
                &mut app.friend_modal_trusted,
                "TRUSTED PEER (ELIGIBLE FOR AUTO-ACCEPT TRANSFERS)",
            );

            if let Some(ref err) = app.friend_modal_error {
                ui.add_space(4.0);
                ui.label(egui::RichText::new(err).color(theme::STATUS_RED).small());
            }

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("[SAVE]").clicked() {
                    save_clicked = true;
                }
                if ui.small_button("[COPY KEY]").clicked() {
                    ctx.copy_text(app.friend_modal_pubkey_hex.clone());
                    app.set_status(format!("COPIED PEER KEY [{fp}]"));
                }
                if has_saved && ui.button("[REMOVE]").clicked() {
                    remove_clicked = true;
                }
                if ui.button("[CANCEL]").clicked() {
                    cancel_clicked = true;
                }
            });
        });

    if cancel_clicked || !open {
        app.friend_modal_open = false;
        return;
    }

    if remove_clicked {
        let phex = app.friend_modal_pubkey_hex.clone();
        app.remove_friend(&phex);
        app.friend_modal_open = false;
        return;
    }

    if save_clicked {
        let phex = app.friend_modal_pubkey_hex.clone();
        let nick = if app.friend_modal_nickname.trim().is_empty() {
            app.friend_modal_reported_name.trim().to_string()
        } else {
            app.friend_modal_nickname.trim().to_string()
        };
        let trusted = app.friend_modal_trusted;
        match app.upsert_friend(&phex, &nick, trusted) {
            Ok(saved_nick) => {
                app.set_status(format!(
                    "SAVED FRIEND {saved_nick} [{fp}]{}",
                    if trusted { " (TRUSTED)" } else { "" }
                ));
                app.friend_modal_open = false;
            }
            Err(err) => {
                app.friend_modal_error = Some(err);
            }
        }
    }
}
