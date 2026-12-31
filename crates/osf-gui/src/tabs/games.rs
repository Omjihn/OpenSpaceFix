use crate::app::{
    classify_game_status, game_matches_filter, GameSourceFilter, GameStatusFilter, GameStatusPill,
    OsfGuiApp,
};
use crate::theme;
use eframe::egui::{self, Color32};
use osf_core::game_library::{DiscoveredGame, GameSource};
use osf_core::handler::{
    args_use_dynamic_tokens, manifest_requires_vlan, suggested_handler_filename,
};
use osf_core::patcher::{PatchIssueKind, PatchState};
use osf_core::steam_library::import_steam_cloud_save_from;
use std::path::Path;

fn pill_style(pill: GameStatusPill) -> (&'static str, Color32, Color32) {
    match pill {
        GameStatusPill::PatchBroken => (
            "PATCH ISSUE",
            theme::STATUS_RED,
            Color32::from_rgb(46, 16, 16),
        ),
        GameStatusPill::Patched => (
            "PATCHED",
            theme::STATUS_GREEN,
            Color32::from_rgb(14, 34, 18),
        ),
        GameStatusPill::Vanilla => (
            "VANILLA",
            Color32::from_rgb(205, 205, 205),
            Color32::from_rgb(24, 24, 24),
        ),
        GameStatusPill::NeedsWrapper => (
            "NEEDS WRAPPER",
            theme::STATUS_ORANGE,
            Color32::from_rgb(42, 26, 10),
        ),
        GameStatusPill::EosSdk => (
            "EOS SDK",
            theme::STATUS_ORANGE,
            Color32::from_rgb(42, 26, 10),
        ),
        GameStatusPill::NoApi => (
            "NO API",
            theme::TEXT_MUTED,
            Color32::from_rgb(16, 16, 16),
        ),
    }
}

pub fn render(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    let wrapper_ready = app.has_wrapper_for_active_mode();
    let total_artifacts_count = app.games.iter().filter(|g| g.has_osf_artifacts()).count();
    let base_games: Vec<&DiscoveredGame> = app
        .games
        .iter()
        .filter(|g| {
            let source_ok = match app.game_source_filter {
                GameSourceFilter::All => true,
                GameSourceFilter::Steam => g.source == GameSource::Steam,
                GameSourceFilter::EpicHeroic => matches!(
                    g.source,
                    GameSource::Epic | GameSource::Heroic | GameSource::Legendary
                ),
                GameSourceFilter::Custom => g.source == GameSource::Custom,
            };
            source_ok && (!app.steam_api_only || g.has_steam_api)
        })
        .collect();
    let all_count = base_games.len();
    let patched_count = base_games
        .iter()
        .filter(|g| g.is_patched && !g.has_patch_issue())
        .count();
    let issues_count = base_games.iter().filter(|g| g.has_patch_issue()).count();
    let vanilla_count = base_games
        .iter()
        .filter(|g| classify_game_status(g, wrapper_ready) == GameStatusPill::Vanilla)
        .count();
    let needs_wrapper_count = base_games
        .iter()
        .filter(|g| classify_game_status(g, wrapper_ready) == GameStatusPill::NeedsWrapper)
        .count();

    let query = app.game_search.trim().to_ascii_lowercase();
    let shown_count = app
        .games
        .iter()
        .filter(|g| {
            game_matches_filter(
                g,
                wrapper_ready,
                app.game_status_filter,
                app.game_source_filter,
                app.steam_api_only,
                &query,
            )
        })
        .count();

    // Row 1: Library actions, Search, Count, and right-aligned Revert All (never clips)
    theme::toolbar_row(ui, |ui| {
        if ui
            .add_enabled(!app.scanning_libraries.is_busy(), egui::Button::new("SCAN LIBRARIES"))
            .on_hover_text("Scan Steam, Epic Games Store, Heroic, Legendary, and custom folders")
            .clicked()
        {
            app.trigger_scan_libraries();
        }
        if ui
            .button("ADD FOLDER")
            .on_hover_text("Save a custom/standalone game folder (or library root) and rescan")
            .clicked()
        {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                let name = dir
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("Custom Folder")
                    .to_string();
                let added = app.add_custom_game_dir(dir);
                app.trigger_scan_libraries();
                if added {
                    app.set_status(format!("ADDED FOLDER: {name} — RESCANNING..."));
                } else {
                    app.set_status(format!("FOLDER ALREADY SAVED: {name} — RESCANNING..."));
                }
            }
        }
        let folder_count = app.custom_game_dirs.len();
        if ui
            .button(format!("FOLDERS ({folder_count})"))
            .on_hover_text("Manage custom/standalone library folders")
            .clicked()
        {
            app.custom_folders_modal_open = true;
        }
        ui.separator();
        ui.label(egui::RichText::new("SEARCH:").color(theme::TEXT_MUTED).small());
        let search_resp = ui.add(
            egui::TextEdit::singleline(&mut app.game_search)
                .hint_text("filter games...")
                .desired_width(170.0),
        );
        if search_resp.lost_focus() {
            app.save_profile();
        }
        if !app.game_search.is_empty() && ui.small_button("×").clicked() {
            app.game_search.clear();
            app.save_profile();
        }
        ui.label(
            egui::RichText::new(format!("{shown_count}/{}", app.games.len()))
                .color(theme::TEXT_MUTED)
                .small(),
        );

        if total_artifacts_count > 0 {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button(
                        egui::RichText::new(format!("REVERT ALL ({total_artifacts_count})"))
                            .color(theme::STATUS_ORANGE),
                    )
                    .on_hover_text(
                        "Restore original backups and clean up OpenSpaceFix artifacts (never overwrites newer Steam-updated DLLs)",
                    )
                    .clicked()
                {
                    app.revert_all_confirm_open = true;
                }
            });
        }
    });

    // Row 2: Status filters + compact Source dropdown + Steam API toggle (stays on 1 clean row)
    theme::toolbar_row(ui, |ui| {
        ui.label(
            egui::RichText::new("STATUS:")
                .color(theme::TEXT_MUTED)
                .small(),
        );
        let filters = [
            (GameStatusFilter::All, format!("ALL ({all_count})")),
            (
                GameStatusFilter::Patched,
                format!("PATCHED ({patched_count})"),
            ),
            (
                GameStatusFilter::Issues,
                format!("ISSUES ({issues_count})"),
            ),
            (
                GameStatusFilter::Vanilla,
                format!("VANILLA ({vanilla_count})"),
            ),
            (
                GameStatusFilter::NeedsWrapper,
                format!("WRAPPER ({needs_wrapper_count})"),
            ),
        ];
        for (filt, lbl) in filters {
            let active = app.game_status_filter == filt;
            let btn = if active {
                let fill = if filt == GameStatusFilter::Issues && issues_count > 0 {
                    theme::STATUS_RED
                } else {
                    Color32::WHITE
                };
                egui::Button::new(egui::RichText::new(lbl).color(Color32::BLACK).strong().small())
                    .fill(fill)
            } else if filt == GameStatusFilter::Issues && issues_count > 0 {
                egui::Button::new(
                    egui::RichText::new(lbl)
                        .color(theme::STATUS_RED)
                        .strong()
                        .small(),
                )
            } else {
                egui::Button::new(egui::RichText::new(lbl).small())
            };
            if ui.add(btn).clicked() && app.game_status_filter != filt {
                app.game_status_filter = filt;
                app.save_profile();
            }
        }
        ui.separator();
        ui.label(
            egui::RichText::new("SOURCE:")
                .color(theme::TEXT_MUTED)
                .small(),
        );
        let src_label = match app.game_source_filter {
            GameSourceFilter::All => "ALL",
            GameSourceFilter::Steam => "STEAM",
            GameSourceFilter::EpicHeroic => "EPIC/HEROIC",
            GameSourceFilter::Custom => "CUSTOM",
        };
        egui::ComboBox::from_id_salt("game_source_filter_combo")
            .selected_text(src_label)
            .width(104.0)
            .show_ui(ui, |ui| {
                for (src, lbl) in [
                    (GameSourceFilter::All, "ALL"),
                    (GameSourceFilter::Steam, "STEAM"),
                    (GameSourceFilter::EpicHeroic, "EPIC/HEROIC"),
                    (GameSourceFilter::Custom, "CUSTOM"),
                ] {
                    if ui
                        .selectable_label(app.game_source_filter == src, lbl)
                        .clicked()
                        && app.game_source_filter != src
                    {
                        app.game_source_filter = src;
                        app.save_profile();
                    }
                }
            });
        ui.separator();
        if ui
            .checkbox(&mut app.steam_api_only, "STEAM_API ONLY")
            .changed()
        {
            app.save_profile();
        }
    });
    ui.separator();

    if let Some(idx) = app.selected_game {
        app.ensure_inspector_for(idx);
    }

    let query = app.game_search.trim().to_ascii_lowercase();
    let visible_indices: Vec<usize> = app
        .games
        .iter()
        .enumerate()
        .filter(|(_, g)| {
            game_matches_filter(
                g,
                wrapper_ready,
                app.game_status_filter,
                app.game_source_filter,
                app.steam_api_only,
                &query,
            )
        })
        .map(|(i, _)| i)
        .collect();

    egui::SidePanel::left("games_list_panel")
        .resizable(true)
        .default_width(360.0)
        .width_range(240.0..=520.0)
        .frame(egui::Frame::none().inner_margin(egui::Margin {
            left: 6.0,
            right: 8.0,
            top: 6.0,
            bottom: 4.0,
        }))
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("games_list_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(3.0);
                    if app.games.is_empty() {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "NO GAMES FOUND. CLICK [SCAN LIBRARIES] OR [ADD FOLDER].",
                                )
                                .color(theme::TEXT_MUTED),
                            )
                            .wrap(),
                        );
                        return;
                    }
                    if visible_indices.is_empty() {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new("NO MATCHING GAMES.")
                                    .color(theme::TEXT_MUTED),
                            )
                            .wrap(),
                        );
                        return;
                    }
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                    ui.with_layout(egui::Layout::top_down_justified(egui::Align::LEFT), |ui| {
                        for idx in visible_indices {
                            let g = &app.games[idx];
                            let pill = classify_game_status(g, wrapper_ready);
                            let (pill_label, pill_fg, pill_bg) = pill_style(pill);
                            let short_pill = match pill {
                                GameStatusPill::PatchBroken => "PARTIAL",
                                GameStatusPill::NeedsWrapper => "WRAPPER",
                                GameStatusPill::EosSdk => "EOS",
                                _ => pill_label,
                            };
                            let solo_tag = match app.steam_mp_cache.get(&g.appid) {
                                Some(Some(info)) if info.is_singleplayer_only => " [SOLO]",
                                _ => "",
                            };
                            let appid = g.appid;
                            let selected = app.selected_game == Some(idx);
                            let id_or_tag = if g.source == GameSource::Steam && appid > 0 {
                                format!("{:>7}", appid)
                            } else {
                                format!("[{:^3}]  ", g.source.short_tag())
                            };
                            let row = format!("{id_or_tag}  {}{solo_tag}", g.name);
                            let hover_id = if appid > 0 {
                                format!("AppID: {appid}")
                            } else if let Some(ref ext) = g.external_id {
                                format!("ID: {ext}")
                            } else {
                                "Standalone".to_string()
                            };
                            let mut row_clicked = false;
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), 24.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add_space(2.0);
                                    ui.spacing_mut().item_spacing.x = 6.0;
                                    theme::status_pill_fixed(ui, short_pill, 58.0, pill_fg, pill_bg);
                                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
                                    if ui
                                        .selectable_label(selected, row)
                                        .on_hover_text(format!(
                                            "{} [{}] ({hover_id}) — {pill_label}",
                                            g.name,
                                            g.source.label()
                                        ))
                                        .clicked()
                                    {
                                        row_clicked = true;
                                    }
                                },
                            );
                            if row_clicked {
                                app.selected_game = Some(idx);
                                app.ensure_inspector_for(idx);
                                app.maybe_fetch_steam_mp(appid);
                            }
                        }
                    });
                });
        });

    egui::CentralPanel::default()
        .frame(theme::panel_frame())
        .show_inside(ui, |ui| {
            render_inspector(app, ui);
        });

    if app.revert_all_confirm_open {
        let mut open = app.revert_all_confirm_open;
        let mut confirm = false;
        let mut cancel = false;
        let patched_names: Vec<String> = app
            .games
            .iter()
            .filter(|g| g.has_osf_artifacts())
            .map(|g| {
                if g.has_patch_issue() {
                    format!("• {} (AppID: {}) [PARTIAL — CLEAN UP ONLY]", g.name, g.appid)
                } else {
                    format!("• {} (AppID: {})", g.name, g.appid)
                }
            })
            .collect();
        egui::Window::new("CONFIRM REVERT ALL")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .default_width(440.0)
            .show(ui.ctx(), |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "REVERT {} GAME(S) BACK TO VANILLA?",
                        patched_names.len()
                    ))
                    .color(theme::STATUS_ORANGE)
                    .strong(),
                );
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "Restores original Steamworks backups where the OpenSpaceFix wrapper is still intact, removes openspacefix.ini and .osf_backup, and never overwrites newer Steam-updated DLLs or wrong-platform files:",
                        )
                        .color(theme::TEXT_MUTED)
                        .small(),
                    )
                    .wrap(),
                );
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("revert_all_games_scroll")
                    .max_height(180.0)
                    .show(ui, |ui| {
                        for line in &patched_names {
                            ui.label(line);
                        }
                    });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("[CONFIRM REVERT ALL]").clicked() {
                        confirm = true;
                    }
                    if ui.button("[CANCEL]").clicked() {
                        cancel = true;
                    }
                });
            });
        if confirm {
            app.unpatch_all_patched();
            app.revert_all_confirm_open = false;
        } else if cancel || !open {
            app.revert_all_confirm_open = false;
        }
    }

    if app.custom_folders_modal_open {
        let mut open = app.custom_folders_modal_open;
        let mut remove_idx: Option<usize> = None;
        let mut add_folder = false;
        let mut rescan_and_close = false;
        let mut close_only = false;
        let folders = app.custom_game_dirs.clone();
        egui::Window::new("CUSTOM LIBRARY FOLDERS")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .constrain(true)
            .default_width(480.0)
            .show(ui.ctx(), |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "Add standalone game folders or parent directories containing multiple games (or a SteamLibrary folder). Saved automatically.",
                        )
                        .color(theme::TEXT_MUTED)
                        .small(),
                    )
                    .wrap(),
                );
                ui.separator();
                if folders.is_empty() {
                    ui.label(
                        egui::RichText::new("NO CUSTOM FOLDERS SAVED.")
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("custom_folders_modal_scroll")
                        .max_height(200.0)
                        .show(ui, |ui| {
                            for (i, path) in folders.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    if ui.small_button("[REMOVE]").clicked() {
                                        remove_idx = Some(i);
                                    }
                                    ui.label(path);
                                });
                            }
                        });
                }
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.button("[ADD FOLDER]").clicked() {
                        add_folder = true;
                    }
                    if ui.button("[RESCAN & CLOSE]").clicked() {
                        rescan_and_close = true;
                    }
                    if ui.button("[CLOSE]").clicked() {
                        close_only = true;
                    }
                });
            });
        if let Some(i) = remove_idx {
            if i < app.custom_game_dirs.len() {
                let removed = app.custom_game_dirs.remove(i);
                app.save_profile();
                app.set_status(format!("REMOVED FOLDER: {removed}"));
            }
        }
        if add_folder {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                app.add_custom_game_dir(dir);
            }
        }
        if rescan_and_close {
            app.custom_folders_modal_open = false;
            app.trigger_scan_libraries();
        } else if close_only || !open {
            app.custom_folders_modal_open = false;
        }
    }
}

fn render_inspector(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    let Some(idx) = app.selected_game else {
        let wrapper_ready = app.has_wrapper_for_active_mode();
        let total = app.games.len();
        let patched = app
            .games
            .iter()
            .filter(|g| g.is_patched && !g.has_patch_issue())
            .count();
        let issues = app.games.iter().filter(|g| g.has_patch_issue()).count();
        let vanilla = app
            .games
            .iter()
            .filter(|g| classify_game_status(g, wrapper_ready) == GameStatusPill::Vanilla)
            .count();
        let active_room = if app.room_code.trim().is_empty() {
            "None".to_string()
        } else {
            app.room_code.trim().to_ascii_uppercase()
        };
        let avail_h = ui.available_height();
        let avail_w = ui.available_width();
        let card_w = avail_w.min(360.0).max(220.0);
        ui.add_space(((avail_h - 165.0) * 0.4).max(16.0));
        ui.horizontal(|ui| {
            let side_pad = ((avail_w - card_w) * 0.5).max(0.0);
            if side_pad > 0.0 {
                ui.add_space(side_pad);
            }
            ui.allocate_ui_with_layout(
                egui::vec2(card_w, 0.0),
                egui::Layout::top_down(egui::Align::LEFT),
                |ui| {
                    theme::section_card(
                        ui,
                        "GAME LIBRARY OVERVIEW",
                        Some("Select a game on the left to inspect, patch, or launch."),
                        |ui| {
                            theme::kv_row(ui, "DETECTED:", 110.0, |ui| {
                                ui.label(egui::RichText::new(format!("{total} game(s)")).color(Color32::WHITE));
                            });
                            theme::kv_row(ui, "PATCHED:", 110.0, |ui| {
                                ui.label(
                                    egui::RichText::new(format!("{patched}"))
                                        .color(if patched > 0 { theme::STATUS_GREEN } else { Color32::WHITE }),
                                );
                            });
                            if issues > 0 {
                                theme::kv_row(ui, "ISSUES:", 110.0, |ui| {
                                    ui.label(
                                        egui::RichText::new(format!("{issues} (partial/broken)"))
                                            .color(theme::STATUS_RED)
                                            .strong(),
                                    );
                                });
                            }
                            theme::kv_row(ui, "VANILLA:", 110.0, |ui| {
                                ui.label(egui::RichText::new(format!("{vanilla}")).color(Color32::WHITE));
                            });
                            theme::kv_row(ui, "WRAPPERS:", 110.0, |ui| {
                                ui.label(
                                    egui::RichText::new(if wrapper_ready { "READY" } else { "MISSING" })
                                        .color(if wrapper_ready {
                                            theme::STATUS_GREEN
                                        } else {
                                            theme::STATUS_ORANGE
                                        }),
                                );
                            });
                            theme::kv_row(ui, "ACTIVE ROOM:", 110.0, |ui| {
                                ui.label(egui::RichText::new(active_room).color(Color32::WHITE));
                            });
                        },
                    );
                },
            );
        });
        return;
    };
    let Some(game) = app.games.get(idx).cloned() else {
        ui.label(egui::RichText::new("NO GAME SELECTED.").color(theme::TEXT_MUTED));
        return;
    };

    let pill = classify_game_status(&game, app.has_wrapper_for_active_mode());
    let (pill_label, pill_fg, pill_bg) = pill_style(pill);
    let cache = app.inspector_cache.as_ref().filter(|c| c.idx == idx);
    let scanning = cache.is_none();
    let steam_libs = cache.map(|c| c.steam_libs.clone()).unwrap_or_default();
    let eos_libs = cache.map(|c| c.eos_libs.clone()).unwrap_or_default();
    let warnings = cache.map(|c| c.warnings.clone()).unwrap_or_default();
    let active_cfg = cache.and_then(|c| c.active_cfg.clone());
    let cloud_dirs = cache.map(|c| c.cloud_dirs.clone()).unwrap_or_default();
    let local_handler_path = cache.and_then(|c| c.local_handler_path.clone());
    let applied_manifest = cache.and_then(|c| c.applied_handler_manifest.clone());
    let patch_health = cache.map(|c| c.patch_health.clone());
    let compat_entry = app.compat_db.get(game.appid).cloned();

    let status_text = match pill {
        GameStatusPill::PatchBroken => "PARTIAL / BROKEN PATCH — ACTION REQUIRED",
        GameStatusPill::Patched => "PATCHED",
        GameStatusPill::Vanilla => "VANILLA (WRAPPER READY)",
        GameStatusPill::NeedsWrapper => "NEEDS WRAPPER (DOWNLOAD OR SYNC IN CONFIG)",
        GameStatusPill::EosSdk if local_handler_path.is_some() => {
            "EOS SDK (LOCAL HANDLER READY)"
        }
        GameStatusPill::EosSdk => "EOS SDK DETECTED (NO STEAM_API)",
        GameStatusPill::NoApi => "NO STEAM_API FOUND",
    };
    let store_type = match app.steam_mp_cache.get(&game.appid) {
        Some(Some(info)) if info.is_singleplayer_only => "SINGLEPLAYER ONLY [SOLO]",
        Some(Some(info)) if info.has_multiplayer => "MULTIPLAYER / CO-OP",
        Some(Some(_)) => "UNSPECIFIED",
        Some(None) => "UNAVAILABLE / CHECKING...",
        None => "NOT QUERIED",
    };

    ui.horizontal_wrapped(|ui| {
        theme::status_pill(ui, pill_label, pill_fg, pill_bg);
        ui.add(
            egui::Label::new(
                egui::RichText::new(game.name.to_ascii_uppercase())
                    .color(Color32::WHITE)
                    .strong(),
            )
            .wrap(),
        );
    });
    ui.label(egui::RichText::new(format!("APPID: {}", game.appid)).color(theme::TEXT_MUTED));
    ui.add_space(4.0);

    let block_reason = if scanning && !game.has_steam_api {
        Some("Scanning for local handler...")
    } else {
        OsfGuiApp::patch_unavailable_reason(&game, local_handler_path.is_some())
    };
    ui.horizontal_wrapped(|ui| {
        let patch_busy = app.patching_game.is_busy();
        let can_patch = !patch_busy && block_reason.is_none();
        let disabled_tip = block_reason.unwrap_or("Patching in progress");
        let patch_label = if game.has_patch_issue() {
            "[RE-PATCH]"
        } else {
            "[PATCH]"
        };
        let patch_tip = if game.has_patch_issue() {
            "Refresh backup with the current official library, prune stale wrong-platform backups, and re-apply wrapper"
        } else {
            "Apply OpenSpaceFix wrapper and config"
        };
        if ui
            .add_enabled(can_patch, egui::Button::new(patch_label))
            .on_hover_text(patch_tip)
            .on_disabled_hover_text(disabled_tip)
            .clicked()
        {
            app.patch_selected(idx);
        }
        if ui
            .add_enabled(can_patch, egui::Button::new("[CUSTOM]"))
            .on_hover_text("Per-game patch overrides")
            .on_disabled_hover_text(disabled_tip)
            .clicked()
        {
            app.open_custom_patch(idx);
        }
        if ui.button("[LAUNCH]").clicked() {
            app.launch_selected(idx);
        }
        if game.has_osf_artifacts() {
            let unpatch_lbl = if game.has_patch_issue() {
                "[CLEAN UP]"
            } else {
                "[UNPATCH]"
            };
            let unpatch_tip = if game.has_patch_issue() {
                "Safely remove leftover OpenSpaceFix config/backups without overwriting newer Steam-updated DLLs or wrong-platform files"
            } else {
                "Restore original Steamworks backup and remove OpenSpaceFix artifacts"
            };
            if ui
                .button(unpatch_lbl)
                .on_hover_text(unpatch_tip)
                .clicked()
            {
                app.unpatch_selected(idx);
            }
        }
        if ui.button("[OPEN DIR]").clicked() {
            open_in_shell(&game.install_dir.to_string_lossy());
        }
        if ui.button("[REPORT]").clicked() {
            app.report_selected(idx, ui.ctx());
        }
    });
    if !scanning {
        if let Some(reason) = block_reason {
            ui.add_space(2.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("PATCH UNAVAILABLE: {reason}"))
                        .color(theme::STATUS_ORANGE)
                        .small(),
                )
                .wrap(),
            );
        }
    }
    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt("games_inspector_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if let Some(health) = patch_health
                .as_ref()
                .filter(|h| h.state == PatchState::PartialOrBroken)
            {
                theme::section_card(
                    ui,
                    "PATCH ISSUE DETECTED",
                    Some("This game has partial or stale OpenSpaceFix files. [CLEAN UP] will never overwrite newer official Steam DLLs or recreate wrong-platform directories."),
                    |ui| {
                        for issue in &health.issues {
                            let (color, text) = match issue {
                                PatchIssueKind::WrapperReplacedExternally {
                                    rel_path,
                                    matches_original_backup: true,
                                } => (
                                    theme::STATUS_ORANGE,
                                    format!("• {rel_path} already matches the original backup (Steam Verify restored it)."),
                                ),
                                PatchIssueKind::WrapperReplacedExternally {
                                    rel_path,
                                    matches_original_backup: false,
                                } => (
                                    theme::STATUS_RED,
                                    format!("• {rel_path} was replaced externally (likely a Steam update). openspacefix.ini / .osf_backup are stale — the newer DLL will NOT be overwritten on [CLEAN UP]."),
                                ),
                                PatchIssueKind::PlatformSwitched {
                                    backed_up_rel_path,
                                    backed_up_platform,
                                    current_platforms,
                                } => {
                                    let cur = if current_platforms.is_empty() {
                                        "UNKNOWN".to_string()
                                    } else {
                                        current_platforms
                                            .iter()
                                            .map(|p| p.label())
                                            .collect::<Vec<_>>()
                                            .join("/")
                                    };
                                    (
                                        theme::STATUS_RED,
                                        format!(
                                            "• Platform changed ({} → {cur}): backed-up {backed_up_rel_path} no longer exists. [CLEAN UP] will remove stale backups without recreating the old platform folder.",
                                            backed_up_platform.label()
                                        ),
                                    )
                                }
                                PatchIssueKind::TargetLibraryMissing { rel_path } => (
                                    theme::STATUS_RED,
                                    format!("• Backed-up library {rel_path} is missing from the game folder."),
                                ),
                                PatchIssueKind::ConfigMissing => (
                                    theme::STATUS_ORANGE,
                                    "• openspacefix.ini is missing while OpenSpaceFix backup files remain.".to_string(),
                                ),
                                PatchIssueKind::OrphanedConfigWithoutBackup {
                                    config_paths,
                                    live_wrapper_detected: true,
                                } => (
                                    theme::STATUS_RED,
                                    format!(
                                        "• Orphaned config ({}) and a live OpenSpaceFix wrapper were found with NO .osf_backup. Run Steam 'Verify integrity of game files' to restore the original library.",
                                        config_paths.join(", ")
                                    ),
                                ),
                                PatchIssueKind::OrphanedConfigWithoutBackup {
                                    config_paths,
                                    live_wrapper_detected: false,
                                } => (
                                    theme::STATUS_ORANGE,
                                    format!(
                                        "• Orphaned config ({}) found with no .osf_backup. Click [CLEAN UP] to remove it.",
                                        config_paths.join(", ")
                                    ),
                                ),
                                PatchIssueKind::EmptyOrCorruptBackup => (
                                    theme::STATUS_RED,
                                    "• .osf_backup is empty, corrupt, or unsafe. Click [CLEAN UP] to remove it (or verify game files in Steam).".to_string(),
                                ),
                            };
                            ui.add(
                                egui::Label::new(egui::RichText::new(text).color(color).small())
                                    .wrap(),
                            );
                        }
                    },
                );
                ui.add_space(6.0);
            }
            theme::kv_row(ui, "STATUS:", 108.0, |ui| {
                ui.label(egui::RichText::new(status_text).color(Color32::WHITE));
            });

            theme::kv_row(ui, "SOURCE:", 108.0, |ui| {
                ui.label(egui::RichText::new(game.source.label()).color(Color32::WHITE));
            });

            if let Some(ref ext_id) = game.external_id {
                theme::kv_row(ui, "EXTERNAL_ID:", 108.0, |ui| {
                    ui.label(ext_id);
                });
            }

            if let Some(entry) = &compat_entry {
                theme::kv_row(ui, "COMPAT:", 108.0, |ui| {
                    let text = if entry.note.is_empty() {
                        entry.status.clone()
                    } else {
                        format!("{} — {}", entry.status, entry.note)
                    };
                    ui.label(egui::RichText::new(text).color(Color32::WHITE));
                });
            }

            if game.appid > 0 {
                theme::kv_row(ui, "STEAM_STORE:", 108.0, |ui| {
                    ui.label(store_type);
                });
            }

            theme::kv_row(ui, "STEAM_API:", 108.0, |ui| {
                if scanning {
                    ui.label("SCANNING...");
                } else if steam_libs.is_empty() {
                    ui.label("NONE");
                } else {
                    for lib in &steam_libs {
                        let arch = match lib.file_name().and_then(|n| n.to_str()) {
                            Some("steam_api64.dll") => "[x64]",
                            Some("steam_api.dll") => "[x86]",
                            Some("libsteam_api.so") => "[LINUX]",
                            _ => "",
                        };
                        let rel = lib
                            .strip_prefix(&game.install_dir)
                            .unwrap_or(lib.as_path());
                        ui.label(format!("{arch} {}", rel.display()));
                    }
                }
            });

            if !eos_libs.is_empty() {
                theme::kv_row(ui, "EOS_SDK:", 108.0, |ui| {
                    for lib in &eos_libs {
                        let rel = lib
                            .strip_prefix(&game.install_dir)
                            .unwrap_or(lib.as_path());
                        ui.label(rel.display().to_string());
                    }
                });
            }

            theme::kv_row(ui, "FLAGS:", 108.0, |ui| {
                if scanning {
                    ui.label("SCANNING...");
                } else if warnings.is_empty() {
                    ui.label("CLEAN");
                } else {
                    let labels: Vec<&str> = warnings.iter().map(|w| w.label.as_str()).collect();
                    ui.label(
                        egui::RichText::new(labels.join(", "))
                            .color(Color32::WHITE)
                            .strong(),
                    );
                }
            });

            if let Some(ref hpath) = local_handler_path {
                theme::kv_row(ui, "LOCAL_HANDLER:", 108.0, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "[UNVERIFIED LOCAL HANDLER] {}",
                            hpath.display()
                        ))
                        .color(theme::STATUS_ORANGE),
                    );
                });
            } else if !scanning && (!game.has_steam_api || game.has_eos_sdk) {
                let suggested = suggested_handler_filename(
                    game.appid,
                    game.external_id.as_deref(),
                    &game.install_dir,
                );
                theme::kv_row(ui, "HANDLER_HINT:", 108.0, |ui| {
                    ui.label(
                        egui::RichText::new(suggested)
                            .color(theme::TEXT_MUTED)
                            .small(),
                    );
                });
            }

            if let Some(ref m) = applied_manifest {
                if !m.wine_dll_overrides.is_empty() {
                    theme::kv_row(ui, "WINE_DLLS:", 108.0, |ui| {
                        ui.label(
                            egui::RichText::new(m.wine_dll_overrides.join(", "))
                                .color(Color32::WHITE)
                                .small(),
                        );
                    });
                }
                if !m.companion_processes.is_empty() {
                    theme::kv_row(ui, "COMPANIONS:", 108.0, |ui| {
                        for cp in &m.companion_processes {
                            let scope = if cp.host_only { "host_only" } else { "all" };
                            let kill = if cp.kill_on_game_exit {
                                "kill_on_exit"
                            } else {
                                "keep_running"
                            };
                            ui.label(
                                egui::RichText::new(format!("{} ({scope}, {kill})", cp.exe))
                                    .color(Color32::WHITE)
                                    .small(),
                            );
                        }
                    });
                }
                if manifest_requires_vlan(m) {
                    let active_vlan = app.active_vlan_state();
                    theme::kv_row(ui, "VLAN:", 108.0, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if let Some(ref st) = active_vlan {
                                theme::status_pill(
                                    ui,
                                    "VLAN READY",
                                    theme::STATUS_GREEN,
                                    Color32::from_rgb(14, 34, 18),
                                );
                                let host_disp = st.host_vlan_ip.as_deref().unwrap_or("-");
                                ui.label(
                                    egui::RichText::new(format!(
                                        "LOCAL={} | HOST={}",
                                        st.local_vlan_ip, host_disp
                                    ))
                                    .color(theme::TEXT_MUTED)
                                    .small(),
                                );
                            } else {
                                theme::status_pill(
                                    ui,
                                    "VLAN REQUIRED",
                                    theme::STATUS_ORANGE,
                                    Color32::from_rgb(42, 28, 12),
                                );
                                ui.label(
                                    egui::RichText::new("Start Virtual LAN in Room tab before launching")
                                        .color(theme::STATUS_ORANGE)
                                        .small(),
                                );
                            }
                        });
                    });
                }
                let has_dynamic_tokens = !m.dynamic_config_tweaks.is_empty()
                    || args_use_dynamic_tokens(&m.launch_args)
                    || m.companion_processes
                        .iter()
                        .any(|cp| args_use_dynamic_tokens(&cp.args));
                if has_dynamic_tokens {
                    theme::kv_row(ui, "VLAN_TOKENS:", 108.0, |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} tweak(s) / args auto-bind {{{{LOCAL_VLAN_IP}}}} / {{{{HOST_VLAN_IP}}}} on launch",
                                m.dynamic_config_tweaks.len()
                            ))
                            .color(theme::TEXT_MUTED)
                            .small(),
                        );
                    });
                }
            }

            if let Some(cfg) = &active_cfg {
                theme::kv_row(ui, "ACTIVE_INI:", 108.0, |ui| {
                    ui.label(format!(
                        "MODE={} | ROOM={} | NAME={}",
                        cfg.mode,
                        if cfg.room_code.is_empty() {
                            "-"
                        } else {
                            &cfg.room_code
                        },
                        cfg.player_name
                    ));
                });
            }

            theme::kv_row(ui, "PATH:", 108.0, |ui| {
                ui.label(game.install_dir.display().to_string());
            });

            if !cloud_dirs.is_empty() {
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if app.selected_cloud_save_idx >= cloud_dirs.len() {
                        app.selected_cloud_save_idx = 0;
                    }
                    if ui.button("[IMPORT STEAM SAVE]").clicked() {
                        let src = &cloud_dirs[app.selected_cloud_save_idx];
                        match import_steam_cloud_save_from(src, game.appid) {
                            Ok((count, dst)) => {
                                app.set_status(format!(
                                    "IMPORTED {count} SAVE FILE(S) -> {}",
                                    dst.display()
                                ));
                            }
                            Err(e) => app.set_status(format!("IMPORT ERR: {e}")),
                        }
                    }
                    if cloud_dirs.len() > 1 {
                        let uid_label = |p: &Path| -> String {
                            p.parent()
                                .and_then(|a| a.parent())
                                .and_then(|u| u.file_name())
                                .and_then(|n| n.to_str())
                                .map(|s| format!("UID:{s}"))
                                .unwrap_or_else(|| p.display().to_string())
                        };
                        let current = uid_label(&cloud_dirs[app.selected_cloud_save_idx]);
                        egui::ComboBox::from_id_salt("cloud_save_uid")
                            .selected_text(current)
                            .width(110.0)
                            .show_ui(ui, |ui| {
                                for (i, dir) in cloud_dirs.iter().enumerate() {
                                    let label = uid_label(dir);
                                    ui.selectable_value(&mut app.selected_cloud_save_idx, i, label);
                                }
                            });
                    }
                });
            }
        });
}

fn open_in_shell(target: &str) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let explorer = std::env::var_os("SystemRoot")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
            .join("explorer.exe");
        let exe = if explorer.is_file() {
            explorer
        } else {
            std::path::PathBuf::from("explorer.exe")
        };
        let _ = std::process::Command::new(exe)
            .arg(target)
            .creation_flags(0x0800_0000)
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}
