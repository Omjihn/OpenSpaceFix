use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::wrapper_updater::all_wrapper_assets;
use std::fs;
use std::path::PathBuf;

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.wrapper_dl_open {
        return;
    }
    let mut open = app.wrapper_dl_open;
    let mut close = false;
    let mut do_download = false;
    let mut do_clear = false;
    let mut copied_dest = false;

    let labels = [
        "steam_api64.dll (Windows 64-bit / Proton)",
        "steam_api64-experimental.dll (Windows 64-bit Overlay)",
        "steam_api.dll (Windows 32-bit / Proton)",
        "steam_api-experimental.dll (Windows 32-bit Overlay)",
        "libsteam_api.so (Linux Native)",
    ];

    let screen = ctx.screen_rect();
    let max_h = (screen.height() - 64.0).max(220.0);
    let max_w = (screen.width() - 40.0).min(540.0).max(320.0);
    let any_selected = app.wrapper_dl_selected.iter().any(|&b| b);
    let dest_preview = PathBuf::from(app.wrapper_dl_dest.trim());
    let mut any_present = false;
    let mut total_bytes: u64 = 0;
    let preview_rows: Vec<(String, String)> = all_wrapper_assets(&dest_preview)
        .into_iter()
        .enumerate()
        .filter_map(|(i, asset)| {
            if !app.wrapper_dl_selected.get(i).copied().unwrap_or(false) {
                return None;
            }
            let rel = asset
                .local_path
                .strip_prefix(&dest_preview)
                .unwrap_or(&asset.local_path)
                .display()
                .to_string();
            let status = match fs::metadata(&asset.local_path) {
                Ok(meta) if meta.is_file() => {
                    any_present = true;
                    total_bytes += meta.len();
                    format!("[{}]", format_bytes(meta.len()))
                }
                _ => "[MISSING]".to_string(),
            };
            Some((rel, status))
        })
        .collect();

    egui::Window::new("DOWNLOAD WRAPPERS")
        .open(&mut open)
        .collapsible(false)
        .resizable(true)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("wrapper_dl_scroll")
                .max_height((max_h - 90.0).max(120.0))
                .show(ui, |ui| {
                    if let Some(ref reason) = app.wrapper_dl_reason {
                        egui::Frame::none()
                            .fill(theme::PANEL_BG)
                            .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(reason)
                                            .color(theme::STATUS_ORANGE)
                                            .small(),
                                    )
                                    .wrap(),
                                );
                            });
                        ui.add_space(6.0);
                    }
                    ui.label("SELECT WHICH WRAPPER(S) TO DOWNLOAD:");
                    for (i, label) in labels.iter().enumerate() {
                        ui.checkbox(&mut app.wrapper_dl_selected[i], *label);
                    }
                    ui.horizontal(|ui| {
                        if ui.button("[SELECT ALL]").clicked() {
                            app.wrapper_dl_selected = [true; 5];
                        }
                        if ui.button("[CLEAR]").clicked() {
                            app.wrapper_dl_selected = [false; 5];
                        }
                    });

                    ui.separator();
                    ui.horizontal_wrapped(|ui| {
                        ui.label("REPO:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.wrapper_dl_repo)
                                .desired_width(170.0),
                        );
                        ui.label("TAG:");
                        ui.add(
                            egui::TextEdit::singleline(&mut app.wrapper_dl_tag)
                                .desired_width(80.0),
                        );
                    });
                    ui.label("DOWNLOAD FOLDER:");
                    ui.horizontal_wrapped(|ui| {
                        let path_w = (ui.available_width() - 170.0).clamp(140.0, 280.0);
                        ui.add(
                            egui::TextEdit::singleline(&mut app.wrapper_dl_dest)
                                .desired_width(path_w),
                        );
                        if ui.button("[BROWSE]").clicked() {
                            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                app.wrapper_dl_dest = dir.display().to_string();
                            }
                        }
                        if ui.button("[COPY PATH]").clicked() {
                            ctx.copy_text(app.wrapper_dl_dest.clone());
                            copied_dest = true;
                        }
                    });

                    if !preview_rows.is_empty() {
                        ui.separator();
                        ui.label("TARGET FILES:");
                        for (rel, status) in &preview_rows {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!("{rel} {status}")).monospace(),
                                )
                                .wrap(),
                            );
                        }
                        if any_present {
                            ui.label(format!("TOTAL ON DISK: {}", format_bytes(total_bytes)));
                        }
                    }

                    if let Some(ref res) = app.wrapper_dl_last_result {
                        ui.separator();
                        ui.add(egui::Label::new(egui::RichText::new(res).monospace()).wrap());
                    }
                });

            ui.separator();
            let dl_busy = app.wrapper_dl_busy.is_busy();
            let has_pending_patch = app.pending_patch_after_wrapper_dl.is_some();
            ui.horizontal_wrapped(|ui| {
                let btn = if dl_busy {
                    egui::Button::new("[DOWNLOADING...]")
                } else if has_pending_patch {
                    egui::Button::new(
                        egui::RichText::new("[DOWNLOAD & PATCH]")
                            .color(Color32::BLACK)
                            .strong(),
                    )
                    .fill(Color32::WHITE)
                } else {
                    egui::Button::new("[DOWNLOAD SELECTED]")
                };
                if ui.add_enabled(!dl_busy && any_selected, btn).clicked() {
                    do_download = true;
                }
                if ui
                    .add_enabled(
                        !dl_busy && any_present,
                        egui::Button::new("[CLEAR FILES]"),
                    )
                    .clicked()
                {
                    do_clear = true;
                }
                if ui.button("[CLOSE]").clicked() {
                    close = true;
                }
            });
        });

    if copied_dest {
        app.set_status(format!("COPIED PATH {}", app.wrapper_dl_dest));
    }
    if do_download {
        app.start_selected_wrapper_download(ctx);
    }
    if do_clear {
        app.clear_selected_wrappers();
    }
    if close || !open {
        app.wrapper_dl_open = false;
        app.wrapper_dl_reason = None;
        app.pending_patch_after_wrapper_dl = None;
    }
}
