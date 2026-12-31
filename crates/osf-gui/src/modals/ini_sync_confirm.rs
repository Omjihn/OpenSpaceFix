use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::config::OsfConfig;
use std::path::PathBuf;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IniSyncResult {
    pub updated_games: usize,
    pub updated_files: usize,
    pub failed_files: usize,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct IniDisruptivePatch {
    pub room_code: Option<String>,
    /// `Some(Some(hex))` sets `RoomKey` and clears `RoomPassphrase`;
    /// `Some(None)` clears both `RoomKey` and `RoomPassphrase`.
    pub room_key: Option<Option<String>>,
    pub signaling_server: Option<String>,
    pub relay_server: Option<String>,
    /// `Some(Some(hex))` sets `OwnerPubkey`; `Some(None)` clears it.
    pub owner_pubkey: Option<Option<String>>,
}

impl IniDisruptivePatch {
    pub fn apply_to(&self, cfg: &mut OsfConfig) -> bool {
        let before = cfg.to_ini();
        if let Some(ref code) = self.room_code {
            cfg.room_code = code.trim().to_ascii_uppercase();
        }
        if let Some(ref rk) = self.room_key {
            cfg.room_key = rk
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
            // Always clear stale manual passphrase whenever room_key is updated or cleared.
            cfg.room_passphrase = None;
        }
        if let Some(ref sig) = self.signaling_server {
            cfg.signaling_server = sig.trim().to_string();
        }
        if let Some(ref rel) = self.relay_server {
            cfg.relay_server = rel.trim().to_string();
        }
        if let Some(ref owner) = self.owner_pubkey {
            cfg.owner_pubkey = owner
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase());
        }
        cfg.to_ini() != before
    }
}

#[derive(Debug, Clone)]
pub struct IniSyncGameTarget {
    pub game_name: String,
    pub ini_paths: Vec<PathBuf>,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct PendingIniSyncConfirm {
    pub reason: String,
    pub changes: Vec<String>,
    pub patch: IniDisruptivePatch,
    pub targets: Vec<IniSyncGameTarget>,
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if app.pending_ini_sync_confirm.is_none() {
        return;
    }

    let mut open = true;
    let mut confirm_clicked = false;
    let mut skip_clicked = false;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(540.0).max(320.0);

    if let Some(ref mut pending) = app.pending_ini_sync_confirm {
        egui::Window::new("UPDATE PATCHED GAME CONFIGS?")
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
                        "LIVE RECONNECT WARNING",
                        theme::STATUS_ORANGE,
                        Color32::from_rgb(42, 28, 12),
                    );
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(&pending.reason)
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
                            "Rewriting openspacefix.ini for these disruptive changes will disconnect and reconnect any currently running affected game.",
                        )
                        .color(theme::TEXT_MUTED)
                        .small(),
                    )
                    .wrap(),
                );
                if !pending.changes.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("CHANGES TO APPLY:")
                            .color(Color32::WHITE)
                            .small()
                            .strong(),
                    );
                    for change in &pending.changes {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("• {change}"))
                                    .color(theme::STATUS_ORANGE)
                                    .monospace()
                                    .small(),
                            )
                            .wrap(),
                        );
                    }
                }
                ui.add_space(8.0);
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "AFFECTED GAMES ({}):",
                            pending.targets.len()
                        ))
                        .color(Color32::WHITE)
                        .small()
                        .strong(),
                    );
                    if ui.small_button("[SELECT ALL]").clicked() {
                        for t in &mut pending.targets {
                            t.selected = true;
                        }
                    }
                    if ui.small_button("[NONE]").clicked() {
                        for t in &mut pending.targets {
                            t.selected = false;
                        }
                    }
                });
                ui.add_space(4.0);
                egui::ScrollArea::vertical()
                    .id_salt("ini_sync_confirm_targets")
                    .max_height(180.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for target in &mut pending.targets {
                            let label = if target.ini_paths.len() > 1 {
                                format!(
                                    "{} ({} configs)",
                                    target.game_name,
                                    target.ini_paths.len()
                                )
                            } else {
                                target.game_name.clone()
                            };
                            ui.checkbox(&mut target.selected, label);
                        }
                    });
                let selected_count = pending.targets.iter().filter(|t| t.selected).count();
                ui.add_space(6.0);
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add_enabled(
                            selected_count > 0,
                            egui::Button::new(format!("[UPDATE {selected_count} SELECTED]")),
                        )
                        .clicked()
                    {
                        confirm_clicked = true;
                    }
                    if ui.button("[SKIP / KEEP EXISTING]").clicked() {
                        skip_clicked = true;
                    }
                });
            });
    }

    if !open || skip_clicked {
        app.pending_ini_sync_confirm = None;
        app.set_status("SKIPPED PATCHED GAME CONFIG UPDATE");
    } else if confirm_clicked {
        if let Some((reason, result)) = app.apply_pending_ini_sync_confirm() {
            if result.updated_files == 0 && result.failed_files == 0 {
                app.set_status(format!("{reason}: NO GAME CONFIGS CHANGED"));
            } else {
                app.report_ini_sync_result(&reason, &result);
            }
        }
    }
}
