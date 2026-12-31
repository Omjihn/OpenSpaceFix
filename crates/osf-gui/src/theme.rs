use eframe::egui::{self, Color32, FontFamily, FontId, Rounding, Stroke, TextStyle, Visuals};

pub const STATUS_GREEN: Color32 = Color32::from_rgb(76, 217, 100);
pub const STATUS_ORANGE: Color32 = Color32::from_rgb(255, 165, 50);
pub const STATUS_RED: Color32 = Color32::from_rgb(235, 75, 75);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(142, 142, 142);
pub const PANEL_BG: Color32 = Color32::from_rgb(14, 14, 14);
pub const SURFACE_ELEVATED: Color32 = Color32::from_rgb(22, 22, 22);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(54, 54, 54);
pub const BORDER_DIM: Color32 = Color32::from_rgb(38, 38, 38);

/// Draws the monochrome OpenSpaceFix R2-A Bypass Ring emblem directly via egui Painter.
pub fn draw_osf_logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    let fg = Color32::from_rgb(245, 245, 245);
    let bg = ui.visuals().panel_fill;
    let s = size / 128.0;
    let pt = |x: f32, y: f32| egui::pos2(rect.left() + x * s, rect.top() + y * s);

    // 3-segment P2P Bypass Ring (gaps around the 3 peer medallions)
    let arc_stroke = Stroke::new((5.2 * s).max(1.2), fg);
    for rot_deg in [0.0_f32, 120.0, 240.0] {
        let start_deg = -70.0 + rot_deg;
        let end_deg = 10.0 + rot_deg;
        let steps = 14;
        let mut pts = Vec::with_capacity(steps + 1);
        for i in 0..=steps {
            let a = (start_deg + (end_deg - start_deg) * (i as f32 / steps as f32)).to_radians();
            pts.push(pt(64.0 + 46.0 * a.cos(), 64.0 + 46.0 * a.sin()));
        }
        painter.add(egui::Shape::line(pts, arc_stroke));
    }

    // Central slashed server rack
    let srv_rect = egui::Rect::from_min_max(pt(46.0, 44.0), pt(82.0, 84.0));
    painter.rect_filled(srv_rect, Rounding::same((3.0 * s).max(0.5)), fg);
    for y in [51.0_f32, 61.0, 71.0] {
        let slot = egui::Rect::from_min_max(pt(51.0, y), pt(77.0, y + 6.0));
        painter.rect_filled(slot, Rounding::ZERO, bg);
    }
    // Negative-space diagonal kill-slash + inner crisp white slash
    painter.line_segment(
        [pt(43.0, 85.0), pt(85.0, 43.0)],
        Stroke::new((6.2 * s).max(1.6), bg),
    );
    painter.line_segment(
        [pt(44.0, 84.0), pt(84.0, 44.0)],
        Stroke::new((2.6 * s).max(1.0), fg),
    );

    // 3 Solid Peer Medallions with negative-space player silhouettes
    for (cx, cy) in [(64.0_f32, 18.0_f32), (24.2, 87.0), (103.8, 87.0)] {
        painter.circle_filled(pt(cx, cy), (12.2 * s).max(2.0), fg);
        if size >= 20.0 {
            painter.circle_filled(pt(cx, cy - 3.0), (3.5 * s).max(0.9), bg);
            let shoulders = egui::Rect::from_min_max(
                pt(cx - 6.6, cy + 2.5),
                pt(cx + 6.6, cy + 9.8),
            );
            painter.rect_filled(shoulders, Rounding::same((4.5 * s).max(1.0)), bg);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ConnStatus {
    Connected,
    Degraded,
    Disconnected,
}

pub fn conn_color(status: ConnStatus) -> Color32 {
    match status {
        ConnStatus::Connected => STATUS_GREEN,
        ConnStatus::Degraded => STATUS_ORANGE,
        ConnStatus::Disconnected => STATUS_RED,
    }
}

pub fn draw_status_dot(ui: &mut egui::Ui, status: ConnStatus) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 20.0), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        ui.painter()
            .circle_filled(rect.center(), 3.5, conn_color(status));
    }
}

pub fn status_indicator(ui: &mut egui::Ui, status: ConnStatus, label: &str) {
    let rtl = ui.layout().main_dir() == egui::Direction::RightToLeft;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        if rtl {
            ui.label(egui::RichText::new(label).color(conn_color(status)));
            draw_status_dot(ui, status);
        } else {
            draw_status_dot(ui, status);
            ui.label(egui::RichText::new(label).color(conn_color(status)));
        }
    });
}

pub fn status_pill(ui: &mut egui::Ui, label: &str, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .rounding(Rounding::ZERO)
        .inner_margin(egui::Margin::symmetric(5.0, 1.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).color(fg).small().strong());
        });
}

pub fn status_pill_fixed(ui: &mut egui::Ui, label: &str, min_width: f32, fg: Color32, bg: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, fg))
        .rounding(Rounding::ZERO)
        .inner_margin(egui::Margin::symmetric(5.0, 2.0))
        .show(ui, |ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(min_width, 14.0),
                egui::Layout::centered_and_justified(egui::Direction::LeftToRight),
                |ui| {
                    ui.label(egui::RichText::new(label).color(fg).small().strong());
                },
            );
        });
}

pub fn toolbar_row(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().interact_size.y = 24.0;
        add_contents(ui);
    });
}

pub fn subtab_button(ui: &mut egui::Ui, active: bool, label: &str) -> egui::Response {
    let btn = if active {
        egui::Button::new(egui::RichText::new(label).color(Color32::BLACK).strong())
            .fill(Color32::WHITE)
    } else {
        egui::Button::new(label)
    };
    ui.add(btn)
}

pub fn section_card(
    ui: &mut egui::Ui,
    title: &str,
    subtitle: Option<&str>,
    add_body: impl FnOnce(&mut egui::Ui),
) {
    panel_frame().inner_margin(14.0).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(egui::RichText::new(title).color(Color32::WHITE).strong());
        if let Some(sub) = subtitle {
            ui.add_space(2.0);
            ui.add(egui::Label::new(egui::RichText::new(sub).color(TEXT_MUTED).small()).wrap());
        }
        ui.add_space(8.0);
        add_body(ui);
    });
}

pub fn panel_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(PANEL_BG)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .inner_margin(10.0)
}

pub fn kv_row(ui: &mut egui::Ui, label: &str, label_width: f32, add_value: impl FnOnce(&mut egui::Ui)) {
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(label_width, 0.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.label(egui::RichText::new(label).color(TEXT_MUTED));
            },
        );
        let value_w = (ui.available_width() - 4.0).max(80.0);
        ui.allocate_ui_with_layout(
            egui::vec2(value_w, 0.0),
            egui::Layout::top_down(egui::Align::LEFT),
            |ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
                add_value(ui);
            },
        );
    });
}

pub fn apply_industrial_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.interact_size.y = 24.0;
    style.spacing.window_margin = egui::Margin::same(10.0);

    for (_ts, font) in style.text_styles.iter_mut() {
        font.family = FontFamily::Monospace;
    }
    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(14.5, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Body,
        FontId::new(12.5, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(12.0, FontFamily::Monospace),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(11.0, FontFamily::Monospace),
    );

    let mut v = Visuals::dark();
    v.dark_mode = true;
    v.window_fill = Color32::from_rgb(5, 5, 5);
    v.panel_fill = Color32::from_rgb(10, 10, 10);
    v.faint_bg_color = Color32::from_rgb(18, 18, 18);
    v.extreme_bg_color = Color32::from_rgb(6, 6, 6);
    v.code_bg_color = Color32::from_rgb(16, 16, 16);
    v.window_rounding = Rounding::ZERO;
    v.menu_rounding = Rounding::ZERO;
    v.window_stroke = Stroke::new(1.0_f32, Color32::from_rgb(76, 76, 76));
    v.selection.bg_fill = Color32::WHITE;
    v.selection.stroke = Stroke::new(1.0_f32, Color32::BLACK);

    let border = Stroke::new(1.0_f32, Color32::from_rgb(82, 82, 82));
    let active_border = Stroke::new(1.0_f32, Color32::WHITE);

    v.widgets.noninteractive.bg_fill = Color32::from_rgb(10, 10, 10);
    v.widgets.noninteractive.weak_bg_fill = Color32::from_rgb(10, 10, 10);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_DIM);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(196, 196, 196));
    v.widgets.noninteractive.rounding = Rounding::ZERO;

    v.widgets.inactive.bg_fill = SURFACE_ELEVATED;
    v.widgets.inactive.weak_bg_fill = SURFACE_ELEVATED;
    v.widgets.inactive.bg_stroke = border;
    v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(232, 232, 232));
    v.widgets.inactive.rounding = Rounding::ZERO;

    v.widgets.hovered.bg_fill = Color32::from_rgb(36, 36, 36);
    v.widgets.hovered.weak_bg_fill = Color32::from_rgb(36, 36, 36);
    v.widgets.hovered.bg_stroke = active_border;
    v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.hovered.rounding = Rounding::ZERO;

    // Note: egui::Visuals::strong_text_color() reads widgets.active.fg_stroke.color,
    // so keep it WHITE so .strong() text on dark panels stays crisp white.
    v.widgets.active.bg_fill = Color32::from_rgb(54, 54, 54);
    v.widgets.active.weak_bg_fill = Color32::from_rgb(54, 54, 54);
    v.widgets.active.bg_stroke = active_border;
    v.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.widgets.active.rounding = Rounding::ZERO;

    style.visuals = v;
    ctx.set_style(style);
}
