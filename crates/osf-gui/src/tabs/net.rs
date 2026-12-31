use crate::app::{OsfGuiApp, WorkerEvent};
use crate::theme::{self, ConnStatus};
use eframe::egui;
use osf_core::benchmark::benchmark_stun;
use osf_core::diagnostics::{diagnose_network, NatType};
use std::time::Duration;

pub fn render(app: &mut OsfGuiApp, ui: &mut egui::Ui) {
    theme::toolbar_row(ui, |ui| {
        ui.label(egui::RichText::new("STUN:").color(theme::TEXT_MUTED));
        ui.add(egui::TextEdit::singleline(&mut app.stun_server).desired_width(220.0));
        if ui
            .add_enabled(
                !app.nat_diagnosing.is_busy(),
                egui::Button::new(
                    egui::RichText::new("DIAGNOSE NAT")
                        .color(egui::Color32::BLACK)
                        .strong(),
                )
                .fill(egui::Color32::WHITE),
            )
            .clicked()
        {
            if let Some(guard) = app.nat_diagnosing.try_acquire() {
                let servers: Vec<String> = app
                    .stun_server
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                app.set_status("RUNNING NAT DIAGNOSIS...");
                let tx = app.tx.clone();
                std::thread::spawn(move || {
                    let rep = diagnose_network(&servers, Duration::from_secs(2));
                    drop(guard);
                    let _ = tx.send(WorkerEvent::NatDiagnosed(rep));
                });
            }
        }
        if ui
            .add_enabled(!app.benchmark_running.is_busy(), egui::Button::new("BENCHMARK STUN"))
            .clicked()
        {
            if let Some(guard) = app.benchmark_running.try_acquire() {
                let target = app
                    .stun_server
                    .split(',')
                    .map(str::trim)
                    .find(|s| !s.is_empty())
                    .unwrap_or("stun.l.google.com:19302")
                    .to_string();
                app.set_status(format!("BENCHMARKING {target} (25 PKTS)..."));
                let tx = app.tx.clone();
                std::thread::spawn(move || {
                    let res = benchmark_stun(&target, 25, 40, 800).map_err(|e| e.to_string());
                    drop(guard);
                    let _ = tx.send(WorkerEvent::BenchmarkDone(res));
                });
            }
        }
        if ui.button("COPY OUTPUT").clicked() {
            ui.ctx().copy_text(app.net_output.clone());
            app.set_status("COPIED NETWORK OUTPUT");
        }
    });
    ui.add_space(6.0);

    // 4-column KPI telemetry strip
    let avail_w = ui.available_width();
    let cols = if avail_w >= 640.0 { 4 } else { 2 };
    let gap = 8.0;
    let card_w = ((avail_w - gap * (cols as f32 - 1.0)) / cols as f32).max(120.0);

    let render_kpi = |ui: &mut egui::Ui, title: &str, body: Box<dyn FnOnce(&mut egui::Ui)>| {
        theme::panel_frame().inner_margin(10.0).show(ui, |ui| {
            ui.set_min_width((card_w - 22.0).max(80.0));
            ui.label(egui::RichText::new(title).color(theme::TEXT_MUTED).small());
            ui.add_space(2.0);
            body(ui);
        });
    };

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = egui::vec2(gap, gap);
        let nat_type = app.last_nat_type;
        let ipv6_avail = app.last_ipv6_available;
        render_kpi(
            ui,
            "NAT TYPE",
            Box::new(move |ui| match nat_type {
                Some(NatType::Cone) => {
                    theme::status_indicator(ui, ConnStatus::Connected, "CONE NAT (P2P OK)");
                }
                Some(NatType::Symmetric) if ipv6_avail == Some(true) => {
                    theme::status_indicator(ui, ConnStatus::Connected, "SYMMETRIC + IPv6 OK");
                }
                Some(NatType::Symmetric) => {
                    theme::status_indicator(ui, ConnStatus::Degraded, "SYMMETRIC (RELAY)");
                }
                Some(NatType::UdpBlocked) if ipv6_avail == Some(true) => {
                    theme::status_indicator(ui, ConnStatus::Connected, "v4 BLOCKED + IPv6 OK");
                }
                Some(NatType::UdpBlocked) => {
                    theme::status_indicator(ui, ConnStatus::Disconnected, "UDP BLOCKED");
                }
                None => {
                    ui.label(egui::RichText::new("NOT TESTED").color(theme::TEXT_MUTED));
                }
            }),
        );

        render_kpi(
            ui,
            "IPv6 DIRECT P2P",
            Box::new(move |ui| match ipv6_avail {
                Some(true) => theme::status_indicator(ui, ConnStatus::Connected, "READY"),
                Some(false) => theme::status_indicator(ui, ConnStatus::Degraded, "UNAVAILABLE"),
                None => {
                    ui.label(egui::RichText::new("NOT TESTED").color(theme::TEXT_MUTED));
                }
            }),
        );

        let bench_status = app.last_bench_status.clone();
        render_kpi(
            ui,
            "STUN BENCHMARK",
            Box::new(move |ui| match bench_status {
                Some((st, msg)) => theme::status_indicator(ui, st, &msg),
                None => {
                    ui.label(egui::RichText::new("NOT RUN").color(theme::TEXT_MUTED));
                }
            }),
        );

        let sig_rel = format!("{} · {}", app.signal_server, app.relay_server);
        render_kpi(
            ui,
            "SIGNAL · RELAY",
            Box::new(move |ui| {
                ui.add(
                    egui::Label::new(egui::RichText::new(sig_rel).color(egui::Color32::WHITE))
                        .truncate(),
                );
            }),
        );
    });
    ui.add_space(6.0);

    egui::CentralPanel::default()
        .frame(theme::panel_frame())
        .show_inside(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("net_output_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(egui::Label::new(&app.net_output).wrap());
                });
        });
}
