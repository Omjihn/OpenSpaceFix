#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod autostart;
mod deeplink;
mod modals;
mod rooms;
mod tabs;
mod theme;
mod tray;

use app::{read_start_in_tray_pref, OsfGuiApp};
use eframe::egui;
use std::sync::Arc;

#[cfg(target_os = "windows")]
fn extract_win32_hwnd(cc: &eframe::CreationContext<'_>) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    cc.window_handle()
        .ok()
        .and_then(|wh| match wh.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        })
}

#[cfg(not(target_os = "windows"))]
fn extract_win32_hwnd(_cc: &eframe::CreationContext<'_>) -> Option<isize> {
    None
}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cli_tray = args.iter().any(|a| a == "--tray" || a == "--minimized");
    let allow_multiple = args.iter().any(|a| a == "--allow-multiple");
    let initial_deep_link = args
        .windows(3)
        .find_map(|w| (w[0] == "--open-uri" && w[1] == "--").then(|| w[2].clone()))
        .or_else(|| {
            args.windows(2)
                .find_map(|w| (w[0] == "--open-uri" && w[1] != "--").then(|| w[1].clone()))
        })
        .filter(|u| deeplink::parse_osf_join_uri(u).is_some())
        .or_else(|| {
            args.iter()
                .skip(1)
                .find(|a| deeplink::parse_osf_join_uri(a).is_some())
                .cloned()
        });

    if !allow_multiple && tray::try_focus_existing_instance(initial_deep_link.as_deref()) {
        return Ok(());
    }

    let start_hidden = initial_deep_link.is_none() && (cli_tray || read_start_in_tray_pref());
    let icon = egui::IconData {
        rgba: tray::generate_app_icon_rgba_sized(64, false),
        width: 64,
        height: 64,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([920.0, 600.0])
        .with_min_inner_size([680.0, 440.0])
        .with_drag_and_drop(true)
        .with_icon(Arc::new(icon))
        .with_title("OPENSPACEFIX // P2P TRANSPORT UTILITY");
    if start_hidden {
        viewport = viewport.with_visible(false);
    }

    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    #[cfg(target_os = "linux")]
    if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
        && std::env::var_os("OSF_FORCE_WAYLAND").is_none()
    {
        // Native Wayland (winit xdg_shell) ignores `set_visible(false)` and `set_minimized(false)`.
        // Prefer XWayland/X11 when `DISPLAY` is available so Close-to-Tray & Restore work cleanly.
        options.event_loop_builder = Some(Box::new(|builder| {
            use winit::platform::x11::EventLoopBuilderExtX11;
            builder.with_x11();
        }));
    }
    eframe::run_native(
        "openspacefix-gui",
        options,
        Box::new(move |cc| {
            theme::apply_industrial_style(&cc.egui_ctx);
            let main_hwnd = extract_win32_hwnd(cc);
            Ok(Box::new(OsfGuiApp::new_with_tray(
                cc.egui_ctx.clone(),
                main_hwnd,
                start_hidden,
                !allow_multiple,
                initial_deep_link,
            )))
        }),
    )
}
