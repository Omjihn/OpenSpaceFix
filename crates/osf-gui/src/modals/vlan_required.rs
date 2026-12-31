use crate::app::{OsfGuiApp, Tab};
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::handler::{manifest_vlan_reasons, read_applied_handler_manifest};

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.vlan_required_open {
        return;
    }
    let Some(idx) = app.vlan_required_game_idx else {
        app.vlan_required_open = false;
        return;
    };
    let Some(game) = app.games.get(idx).cloned() else {
        app.vlan_required_open = false;
        app.vlan_required_game_idx = None;
        return;
    };

    let reasons = read_applied_handler_manifest(&game.install_dir)
        .map(|m| manifest_vlan_reasons(&m))
        .unwrap_or_default();

    let mut open = app.vlan_required_open;
    let mut action: Option<u8> = None; // 0 = go to room & start vlan, 1 = launch anyway, 2 = cancel
    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(480.0).max(300.0);

    egui::Window::new("VIRTUAL LAN REQUIRED")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                theme::status_pill(
                    ui,
                    "VLAN REQUIRED",
                    theme::STATUS_ORANGE,
                    Color32::from_rgb(42, 28, 12),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(game.name.to_ascii_uppercase())
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .wrap(),
                );
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "This game's handler requires an active Virtual LAN session to bind peer IPs and/or start host-only companion processes.",
                    )
                    .color(Color32::WHITE),
                )
                .wrap(),
            );
            if !reasons.is_empty() {
                ui.add_space(4.0);
                for reason in reasons {
                    ui.label(
                        egui::RichText::new(format!("• {reason}"))
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                }
            }
            ui.add_space(10.0);
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui.button("[GO TO ROOM & START VLAN]").clicked() {
                    action = Some(0);
                }
                if ui.button("[LAUNCH ANYWAY]").clicked() {
                    action = Some(1);
                }
                if ui.button("[CANCEL]").clicked() {
                    action = Some(2);
                }
            });
        });

    if !open {
        action = Some(2);
    }

    match action {
        Some(0) => {
            app.vlan_required_open = false;
            app.vlan_required_game_idx = None;
            app.tab = Tab::Room;
            let active_room_id = app.active_room_id.clone();
            if !active_room_id.is_empty() {
                app.start_vlan_for(&active_room_id);
            } else {
                app.set_status("CREATE OR JOIN A ROOM, THEN CLICK [START VLAN]");
            }
        }
        Some(1) => {
            app.vlan_required_open = false;
            app.vlan_required_game_idx = None;
            app.launch_selected_inner(idx, true);
        }
        Some(2) => {
            app.vlan_required_open = false;
            app.vlan_required_game_idx = None;
        }
        _ => {}
    }
}
