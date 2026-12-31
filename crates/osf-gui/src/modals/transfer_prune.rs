use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_vlan::prune_extra_entries;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct PendingPrunePrompt {
    pub item_name: String,
    pub root_dir: PathBuf,
    pub extra_files: Vec<String>,
    pub extra_dirs: Vec<String>,
}

impl PendingPrunePrompt {
    pub fn total_count(&self) -> usize {
        self.extra_files.len() + self.extra_dirs.len()
    }
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    let Some(prompt) = app.pending_prune_prompt.clone() else {
        return;
    };

    let mut open = true;
    let mut action: Option<bool> = None; // Some(true) = delete, Some(false) = keep
    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(500.0).max(300.0);
    let total = prompt.total_count();

    egui::Window::new("PRUNE REMOVED ITEMS?")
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
                    "DIFF SYNC",
                    theme::STATUS_ORANGE,
                    Color32::from_rgb(42, 28, 12),
                );
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(prompt.item_name.clone())
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .wrap(),
                );
            });
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!(
                        "{total} local item(s) inside {} are no longer in the sender's folder. Delete them?",
                        prompt.root_dir.display()
                    ))
                    .color(Color32::WHITE),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt("transfer_prune_list")
                .max_height(180.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for f in &prompt.extra_files {
                        ui.label(
                            egui::RichText::new(format!("[FILE] {f}"))
                                .color(theme::STATUS_ORANGE)
                                .monospace()
                                .small(),
                        );
                    }
                    for d in &prompt.extra_dirs {
                        ui.label(
                            egui::RichText::new(format!("[DIR]  {d}"))
                                .color(theme::TEXT_MUTED)
                                .monospace()
                                .small(),
                        );
                    }
                });
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Note: Non-empty directories are kept automatically. Symlinks are never deleted.",
                )
                .color(theme::TEXT_MUTED)
                .small(),
            );
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(format!("[DELETE {total} REMOVED ITEM(S)]"))
                    .clicked()
                {
                    action = Some(true);
                }
                if ui.button("[KEEP]").clicked() {
                    action = Some(false);
                }
            });
        });

    if !open {
        action = Some(false);
    }

    match action {
        Some(true) => {
            app.pending_prune_prompt = None;
            match prune_extra_entries(&prompt.root_dir, &prompt.extra_files, &prompt.extra_dirs) {
                Ok(n) => {
                    app.set_status(format!(
                        "PRUNED {n} REMOVED ITEM(S) FROM {}",
                        prompt.item_name
                    ));
                }
                Err(e) => {
                    app.set_status(format!("PRUNE ERR ({}): {e:#}", prompt.item_name));
                }
            }
        }
        Some(false) => {
            app.pending_prune_prompt = None;
            app.set_status(format!(
                "KEPT {total} EXTRA ITEM(S) IN {}",
                prompt.item_name
            ));
        }
        None => {}
    }
}
