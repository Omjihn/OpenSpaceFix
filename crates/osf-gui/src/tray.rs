//! System tray icon, context menu, and window wake/hide helpers for `openspacefix-gui`.
//!
//! - **Windows:** Native Win32 `Shell_NotifyIconW` on a dedicated hidden `WS_OVERLAPPED`
//!   message window (receives `TaskbarCreated` broadcasts on Explorer restart) plus
//!   single-instance focus via `FindWindowW`.
//! - **Linux:** Pure-Rust D-Bus StatusNotifierItem via `ksni` (degrades gracefully if the
//!   desktop session has no tray watcher) plus single-instance wake over a per-user Unix
//!   domain socket.

use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    Show,
    Hide,
    #[allow(dead_code)]
    Toggle,
    StopAllVlans,
    OpenDeepLink(String),
    Quit,
}

/// Generates a crisp 32x32 RGBA monochrome industrial OpenSpaceFix icon (4096 bytes).
#[cfg(test)]
pub fn generate_app_icon_rgba() -> Vec<u8> {
    generate_app_icon_rgba_with_badge(false)
}

/// Generates the 32x32 RGBA icon, optionally overlaid with an orange/red alert badge
/// in the top-right corner when unread tray alerts are pending.
pub fn generate_app_icon_rgba_with_badge(has_alert: bool) -> Vec<u8> {
    generate_app_icon_rgba_sized(32, has_alert)
}

/// Generates a square RGBA icon (R2-A P2P Bypass Ring + Slashed Server) at any size,
/// using 4x4 supersampling and optionally overlaying an unread alert badge.
pub fn generate_app_icon_rgba_sized(size: usize, has_alert: bool) -> Vec<u8> {
    let w = size;
    let h = size;
    let scale = 128.0 / size as f32;
    let mut rgba = vec![0u8; w * h * 4];

    // Evaluate R2-A logo in 128x128 design space (scaled 0.86 inside a 128x128 rounded badge)
    let sample_logo = |px: f32, py: f32| -> (f32, f32) {
        // Map [0, size] -> [0, 128]
        let x0 = px * scale;
        let y0 = py * scale;

        // Rounded dark badge (rx = 18 in 128-space)
        let bx = (x0 - 64.0).abs() - 46.0;
        let by = (y0 - 64.0).abs() - 46.0;
        let badge_sdf = bx.max(0.0).hypot(by.max(0.0)) + bx.max(by).min(0.0) - 18.0;
        if badge_sdf > 0.0 {
            return (0.0, 0.0); // transparent outside badge
        }

        // Scale logo slightly inward for clean padding
        let x = (x0 - 64.0) / 0.86 + 64.0;
        let y = (y0 - 64.0) / 0.86 + 64.0;

        // 3 Peer Medallions at (64, 18), (24.2, 87), (103.8, 87)
        let peers = [(64.0_f32, 18.0_f32), (24.2, 87.0), (103.8, 87.0)];
        let mut in_peer_knockout = false;
        for &(cx, cy) in &peers {
            let lx = x - cx;
            let ly = y - cy;
            let d = lx.hypot(ly);
            if d <= 15.5 {
                in_peer_knockout = true;
            }
            if d <= 12.2 {
                // Cut out head + shoulders silhouette inside solid white medallion
                let in_head = lx.hypot(ly + 3.0) <= 3.6;
                let in_shoulders = ly >= 2.0 && ly <= 10.6 && (lx / 7.5).powi(2) + ((ly - 10.6) / 8.6).powi(2) <= 1.0;
                return (if in_head || in_shoulders { 0.0 } else { 1.0 }, 1.0);
            }
        }

        // Bold P2P Bypass Ring (r = 46, half-width = 2.8), broken cleanly at peer knockouts
        let rd = (x - 64.0).hypot(y - 64.0);
        if !in_peer_knockout && (rd - 46.0).abs() <= 2.8 {
            return (1.0, 1.0);
        }

        // Diagonal strike-through white slash line (44, 84) -> (84, 44)
        let diag_dist = ((x + y) - 128.0).abs() * std::f32::consts::FRAC_1_SQRT_2;
        let along = (x - y).abs() * std::f32::consts::FRAC_1_SQRT_2;
        if diag_dist <= 1.5 && along <= 28.5 {
            return (1.0, 1.0);
        }

        // Central 3-blade server (46..82, 44..84) with negative-space slash & blade slots
        if (46.0..=82.0).contains(&x) && (44.0..=84.0).contains(&y) {
            if diag_dist <= 3.6 {
                return (0.0, 1.0);
            }
            let in_blade = (51.0..=77.0).contains(&x)
                && ((51.0..=57.0).contains(&y)
                    || (61.0..=67.0).contains(&y)
                    || (71.0..=77.0).contains(&y));
            if in_blade {
                return (0.0, 1.0);
            }
            return (1.0, 1.0);
        }

        (0.0, 1.0) // dark badge background
    };

    let alert_cx = 24.5_f32 / 32.0 * size as f32;
    let alert_cy = 7.5_f32 / 32.0 * size as f32;
    let alert_r_inner = 4.8_f32 / 32.0 * size as f32;
    let alert_r_outer = 6.2_f32 / 32.0 * size as f32;

    for y in 0..h {
        for x in 0..w {
            let idx = (y * w + x) * 4;

            // 4x4 supersampling for crisp anti-aliased edges
            let mut fg_acc = 0.0_f32;
            let mut alpha_acc = 0.0_f32;
            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let py = y as f32 + (sy as f32 + 0.5) * 0.25;
                    let (fg, a) = sample_logo(px, py);
                    fg_acc += fg;
                    alpha_acc += a;
                }
            }
            let fg_cov = fg_acc / 16.0;
            let a_cov = alpha_acc / 16.0;

            let (mut r, mut g, mut b, mut a) = if a_cov <= 0.01 {
                (0u8, 0u8, 0u8, 0u8)
            } else {
                let c = (16.0 + (245.0 - 16.0) * (fg_cov / a_cov).clamp(0.0, 1.0)).round() as u8;
                (c, c, c, (a_cov * 255.0).round() as u8)
            };

            if has_alert {
                let adx = x as f32 - alert_cx;
                let ady = y as f32 - alert_cy;
                let adist = (adx * adx + ady * ady).sqrt();
                if adist <= alert_r_inner {
                    r = 255;
                    g = 90;
                    b = 38;
                    a = 255;
                } else if adist <= alert_r_outer {
                    r = 12;
                    g = 12;
                    b = 12;
                    a = 255;
                }
            }

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }
    rgba
}

pub fn format_tray_tooltip(status_summary: &str, alert_count: usize) -> String {
    if alert_count > 0 {
        let noun = if alert_count == 1 { "ALERT" } else { "ALERTS" };
        format!("OpenSpaceFix - [{alert_count} {noun}] {status_summary}")
    } else {
        format!("OpenSpaceFix - {status_summary}")
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_linux_ipc_message(msg: &str) -> TrayCommand {
    let line = msg.lines().next().unwrap_or("").trim();
    if let Some(uri) = line.strip_prefix("OPEN ") {
        let uri = uri.trim();
        if !uri.is_empty() {
            return TrayCommand::OpenDeepLink(uri.to_string());
        }
    }
    TrayCommand::Show
}

pub struct TrayHandle {
    active: Arc<AtomicBool>,
    cmd_rx: Receiver<TrayCommand>,
    #[cfg(target_os = "windows")]
    win: Option<win_impl::WinTrayControl>,
    #[cfg(target_os = "linux")]
    linux: Option<linux_impl::LinuxTrayControl>,
    #[cfg(target_os = "linux")]
    instance_guard: Option<linux_impl::SingleInstanceGuard>,
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    _phantom: (),
}

impl TrayHandle {
    pub fn disabled() -> Self {
        let (_tx, cmd_rx) = mpsc::channel();
        Self {
            active: Arc::new(AtomicBool::new(false)),
            cmd_rx,
            #[cfg(target_os = "windows")]
            win: None,
            #[cfg(target_os = "linux")]
            linux: None,
            #[cfg(target_os = "linux")]
            instance_guard: None,
            #[cfg(not(any(target_os = "windows", target_os = "linux")))]
            _phantom: (),
        }
    }

    pub fn start(
        egui_ctx: egui::Context,
        main_hwnd: Option<isize>,
        force_quit: Arc<AtomicBool>,
        single_instance: bool,
    ) -> Self {
        #[cfg(target_os = "windows")]
        {
            let _ = single_instance;
            win_impl::start(egui_ctx, main_hwnd, force_quit)
        }
        #[cfg(target_os = "linux")]
        {
            let _ = main_hwnd;
            linux_impl::start(egui_ctx, force_quit, single_instance)
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = (egui_ctx, main_hwnd, force_quit, single_instance);
            Self::disabled()
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    pub fn try_recv(&self) -> Option<TrayCommand> {
        self.cmd_rx.try_recv().ok()
    }

    pub fn update_status(
        &self,
        window_visible: bool,
        status_summary: &str,
        vlan_active: bool,
        alert_count: usize,
    ) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win {
            w.update_status(window_visible, status_summary, vlan_active, alert_count);
        }
        #[cfg(target_os = "linux")]
        if let Some(ref l) = self.linux {
            l.update_status(window_visible, status_summary, vlan_active, alert_count);
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = (window_visible, status_summary, vlan_active, alert_count);
        }
    }

    pub fn show_notification(&self, title: &str, body: &str) {
        if !self.is_active() {
            return;
        }
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win {
            w.show_notification(title, body);
        }
        #[cfg(target_os = "linux")]
        if let Some(ref l) = self.linux {
            l.show_notification(title, body);
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = (title, body);
        }
    }

    pub fn hide_main_window(&self) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win {
            w.hide_main_window();
        }
    }

    pub fn show_main_window(&self) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win {
            w.show_main_window();
        }
    }

    pub fn shutdown(&self) {
        #[cfg(target_os = "windows")]
        if let Some(ref w) = self.win {
            w.shutdown();
        }
        #[cfg(target_os = "linux")]
        if let Some(ref l) = self.linux {
            l.shutdown();
        }
        #[cfg(target_os = "linux")]
        if let Some(ref g) = self.instance_guard {
            g.shutdown();
        }
        self.active.store(false, Ordering::Relaxed);
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn linux_instance_socket_path(xdg_runtime_dir: Option<&str>, uid: Option<u32>) -> PathBuf {
    if let Some(dir) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(dir).join("openspacefix-gui.sock");
    }
    PathBuf::from(format!(
        "/tmp/osf-gui-uid-{}/openspacefix-gui.sock",
        uid.unwrap_or(0)
    ))
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn sanitize_notification_text(title: &str, body: &str) -> (String, String) {
    let (clean_title, plain_body) = sanitize_plain_notification_text(title, body);
    let clean_body = plain_body
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    (clean_title, clean_body)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn sanitize_plain_notification_text(title: &str, body: &str) -> (String, String) {
    (
        crate::rooms::sanitize_display_text(title),
        crate::rooms::sanitize_display_text(body),
    )
}

pub fn try_focus_existing_instance(deep_link: Option<&str>) -> bool {
    #[cfg(target_os = "windows")]
    {
        win_impl::try_focus_existing_instance(deep_link)
    }
    #[cfg(target_os = "linux")]
    {
        linux_impl::try_focus_existing_instance(deep_link)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = deep_link;
        false
    }
}

// ---------------------------------------------------------------------------
// Windows Shell_NotifyIconW Tray Implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::AtomicIsize;
    use std::sync::Mutex;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS, HBITMAP,
    };
    use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD,
        NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GetCursorPos,
        GetMessageW, GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow,
        TrackPopupMenu, TranslateMessage, CW_USEDEFAULT, GWLP_USERDATA, HICON, ICONINFO,
        MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_NONOTIFY,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_COPYDATA,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
    };

    const TRAY_CLASS_NAME: &str = "OpenSpaceFixGuiTrayClass";
    const TRAY_UID: u32 = 1;
    const OSF_COPYDATA_DEEPLINK: usize = 0x4F53_464C; // "OSFL"
    const NIN_BALLOONUSERCLICK: u32 = 0x0405;

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const WM_OSF_SHOW_WINDOW: u32 = WM_APP + 2;
    const WM_OSF_UPDATE_TIP: u32 = WM_APP + 3;
    const WM_OSF_QUIT_THREAD: u32 = WM_APP + 4;
    const WM_OSF_NOTIFY: u32 = WM_APP + 5;

    const MENU_TOGGLE_SHOW: u32 = 1001;
    const MENU_STATUS_INFO: u32 = 1002;
    const MENU_STOP_VLANS: u32 = 1003;
    const MENU_QUIT: u32 = 1004;

    #[derive(Clone)]
    struct SharedTrayState {
        window_visible: bool,
        status_summary: String,
        vlan_active: bool,
        alert_count: usize,
        pending_notify: Option<(String, String)>,
    }

    pub struct WinTrayControl {
        tray_hwnd: Arc<AtomicIsize>,
        main_hwnd: Option<isize>,
        shared: Arc<Mutex<SharedTrayState>>,
        shutdown_sent: AtomicBool,
    }

    impl WinTrayControl {
        pub fn update_status(
            &self,
            window_visible: bool,
            status_summary: &str,
            vlan_active: bool,
            alert_count: usize,
        ) {
            {
                let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                g.window_visible = window_visible;
                g.status_summary = status_summary.to_string();
                g.vlan_active = vlan_active;
                g.alert_count = alert_count;
            }
            let hwnd = self.tray_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(hwnd as HWND, WM_OSF_UPDATE_TIP, 0, 0);
                }
            }
        }

        pub fn show_notification(&self, title: &str, body: &str) {
            {
                let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                g.pending_notify = Some((title.to_string(), body.to_string()));
            }
            let hwnd = self.tray_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(hwnd as HWND, WM_OSF_NOTIFY, 0, 0);
                }
            }
        }

        pub fn hide_main_window(&self) {
            if let Some(hwnd) = self.main_hwnd {
                unsafe {
                    ShowWindow(hwnd as HWND, SW_HIDE);
                }
            }
        }

        pub fn show_main_window(&self) {
            if let Some(hwnd) = self.main_hwnd {
                show_and_focus_hwnd(hwnd as HWND);
            }
        }

        pub fn shutdown(&self) {
            if self.shutdown_sent.swap(true, Ordering::AcqRel) {
                return;
            }
            let hwnd = self.tray_hwnd.load(Ordering::Acquire);
            if hwnd != 0 {
                unsafe {
                    let _ = PostMessageW(hwnd as HWND, WM_OSF_QUIT_THREAD, 0, 0);
                }
            }
        }
    }

    struct TrayThreadContext {
        cmd_tx: mpsc::Sender<TrayCommand>,
        egui_ctx: egui::Context,
        main_hwnd: Option<isize>,
        force_quit: Arc<AtomicBool>,
        shared: Arc<Mutex<SharedTrayState>>,
        hicon_normal: HICON,
        hicon_alert: HICON,
        taskbar_created_msg: u32,
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn fill_wide_buf<const N: usize>(buf: &mut [u16; N], text: &str) {
        buf.fill(0);
        for (i, u) in text.encode_utf16().take(N.saturating_sub(1)).enumerate() {
            buf[i] = u;
        }
    }

    fn fill_tip(buf: &mut [u16; 128], text: &str) {
        fill_wide_buf(buf, text);
    }

    fn show_and_focus_hwnd(hwnd: HWND) {
        unsafe {
            ShowWindow(hwnd, SW_SHOW);
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }

    pub fn try_focus_existing_instance(deep_link: Option<&str>) -> bool {
        let cls_w = to_wide(TRAY_CLASS_NAME);
        let hwnd = unsafe { FindWindowW(cls_w.as_ptr(), std::ptr::null()) };
        if !hwnd.is_null() {
            if let Some(uri) = deep_link {
                let bytes = uri.as_bytes();
                let cds = COPYDATASTRUCT {
                    dwData: OSF_COPYDATA_DEEPLINK,
                    cbData: bytes.len() as u32,
                    lpData: bytes.as_ptr() as *mut c_void,
                };
                unsafe {
                    let _ = SendMessageW(hwnd, WM_COPYDATA, 0, &cds as *const _ as LPARAM);
                }
            } else {
                unsafe {
                    let _ = PostMessageW(hwnd, WM_OSF_SHOW_WINDOW, 0, 0);
                }
            }
            true
        } else {
            false
        }
    }

    fn create_hicon_from_rgba(rgba: &[u8], width: i32, height: i32) -> HICON {
        unsafe {
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width,
                    biHeight: -height, // top-down
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed(); 1],
            };
            let mut bits: *mut c_void = std::ptr::null_mut();
            let hbm_color: HBITMAP = CreateDIBSection(
                std::ptr::null_mut(),
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if hbm_color.is_null() || bits.is_null() {
                return std::ptr::null_mut();
            }

            let pixel_count = (width * height) as usize;
            let dst = std::slice::from_raw_parts_mut(bits as *mut u8, pixel_count * 4);
            for i in 0..pixel_count {
                let s = i * 4;
                // RGBA -> BGRA
                dst[s] = rgba[s + 2];
                dst[s + 1] = rgba[s + 1];
                dst[s + 2] = rgba[s];
                dst[s + 3] = rgba[s + 3];
            }

            let mask_bytes = vec![0u8; ((width as usize + 31) / 32) * 4 * (height as usize)];
            let hbm_mask: HBITMAP =
                CreateBitmap(width, height, 1, 1, mask_bytes.as_ptr() as *const c_void);

            let ii = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: hbm_mask,
                hbmColor: hbm_color,
            };
            let hicon = CreateIconIndirect(&ii);
            let _ = DeleteObject(hbm_color as _);
            if !hbm_mask.is_null() {
                let _ = DeleteObject(hbm_mask as _);
            }
            hicon
        }
    }

    fn make_nid(hwnd: HWND, hicon: HICON, tip: &str) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_UID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = hicon;
        fill_tip(&mut nid.szTip, tip);
        nid
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ctx_ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayThreadContext;
        if ctx_ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let ctx = &*ctx_ptr;

        if msg == ctx.taskbar_created_msg && ctx.taskbar_created_msg != 0 {
            let (tip, hicon) = {
                let g = ctx.shared.lock().unwrap_or_else(|e| e.into_inner());
                let icon = if g.alert_count > 0 && !ctx.hicon_alert.is_null() {
                    ctx.hicon_alert
                } else {
                    ctx.hicon_normal
                };
                (format_tray_tooltip(&g.status_summary, g.alert_count), icon)
            };
            let nid = make_nid(hwnd, hicon, &tip);
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
            return 0;
        }

        match msg {
            WM_TRAY_ICON => {
                let ev = (lparam as u32) & 0xFFFF;
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK || ev == NIN_BALLOONUSERCLICK {
                    if let Some(mhwnd) = ctx.main_hwnd {
                        show_and_focus_hwnd(mhwnd as HWND);
                    }
                    let _ = ctx.cmd_tx.send(TrayCommand::Show);
                    ctx.egui_ctx.request_repaint();
                } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                    let st = ctx.shared.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let menu = CreatePopupMenu();
                    if !menu.is_null() {
                        let toggle_lbl = if st.window_visible {
                            to_wide("Hide to Tray")
                        } else {
                            to_wide("Show OpenSpaceFix")
                        };
                        let status_lbl = to_wide(&format!("Status: {}", st.status_summary));
                        let stop_vlan_lbl = to_wide("Stop All Virtual LANs");
                        let quit_lbl = to_wide("Quit OpenSpaceFix");

                        AppendMenuW(menu, MF_STRING, MENU_TOGGLE_SHOW as usize, toggle_lbl.as_ptr());
                        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                        AppendMenuW(
                            menu,
                            MF_STRING | MF_GRAYED,
                            MENU_STATUS_INFO as usize,
                            status_lbl.as_ptr(),
                        );
                        if st.vlan_active {
                            AppendMenuW(
                                menu,
                                MF_STRING,
                                MENU_STOP_VLANS as usize,
                                stop_vlan_lbl.as_ptr(),
                            );
                        }
                        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
                        AppendMenuW(menu, MF_STRING, MENU_QUIT as usize, quit_lbl.as_ptr());

                        let mut pt: POINT = std::mem::zeroed();
                        let _ = GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        let chosen = TrackPopupMenu(
                            menu,
                            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            std::ptr::null(),
                        ) as u32;
                        let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
                        let _ = DestroyMenu(menu);

                        match chosen {
                            MENU_TOGGLE_SHOW => {
                                if st.window_visible {
                                    if let Some(mhwnd) = ctx.main_hwnd {
                                        ShowWindow(mhwnd as HWND, SW_HIDE);
                                    }
                                    let _ = ctx.cmd_tx.send(TrayCommand::Hide);
                                } else {
                                    if let Some(mhwnd) = ctx.main_hwnd {
                                        show_and_focus_hwnd(mhwnd as HWND);
                                    }
                                    let _ = ctx.cmd_tx.send(TrayCommand::Show);
                                }
                                ctx.egui_ctx.request_repaint();
                            }
                            MENU_STOP_VLANS => {
                                let _ = ctx.cmd_tx.send(TrayCommand::StopAllVlans);
                                ctx.egui_ctx.request_repaint();
                            }
                            MENU_QUIT => {
                                ctx.force_quit.store(true, Ordering::Release);
                                let _ = ctx.cmd_tx.send(TrayCommand::Quit);
                                if let Some(mhwnd) = ctx.main_hwnd {
                                    let _ = PostMessageW(mhwnd as HWND, WM_CLOSE, 0, 0);
                                }
                                ctx.egui_ctx.request_repaint();
                            }
                            _ => {}
                        }
                    }
                }
                0
            }
            WM_OSF_SHOW_WINDOW => {
                if let Some(mhwnd) = ctx.main_hwnd {
                    show_and_focus_hwnd(mhwnd as HWND);
                }
                let _ = ctx.cmd_tx.send(TrayCommand::Show);
                ctx.egui_ctx.request_repaint();
                0
            }
            WM_COPYDATA => {
                if lparam != 0 {
                    let cds = &*(lparam as *const COPYDATASTRUCT);
                    if cds.dwData == OSF_COPYDATA_DEEPLINK
                        && cds.cbData > 0
                        && cds.cbData <= 1024
                        && !cds.lpData.is_null()
                    {
                        let slice = std::slice::from_raw_parts(
                            cds.lpData as *const u8,
                            cds.cbData as usize,
                        );
                        if let Ok(uri) = std::str::from_utf8(slice) {
                            let uri = uri.trim();
                            if !uri.is_empty() {
                                let _ = ctx.cmd_tx.send(TrayCommand::OpenDeepLink(uri.to_string()));
                            }
                        }
                    }
                }
                if let Some(mhwnd) = ctx.main_hwnd {
                    show_and_focus_hwnd(mhwnd as HWND);
                }
                let _ = ctx.cmd_tx.send(TrayCommand::Show);
                ctx.egui_ctx.request_repaint();
                1
            }
            WM_OSF_UPDATE_TIP => {
                let (tip, hicon) = {
                    let g = ctx.shared.lock().unwrap_or_else(|e| e.into_inner());
                    let icon = if g.alert_count > 0 && !ctx.hicon_alert.is_null() {
                        ctx.hicon_alert
                    } else {
                        ctx.hicon_normal
                    };
                    (format_tray_tooltip(&g.status_summary, g.alert_count), icon)
                };
                let nid = make_nid(hwnd, hicon, &tip);
                let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                0
            }
            WM_OSF_NOTIFY => {
                let (notify_opt, tip, hicon) = {
                    let mut g = ctx.shared.lock().unwrap_or_else(|e| e.into_inner());
                    let n = g.pending_notify.take();
                    let icon = if g.alert_count > 0 && !ctx.hicon_alert.is_null() {
                        ctx.hicon_alert
                    } else {
                        ctx.hicon_normal
                    };
                    (n, format_tray_tooltip(&g.status_summary, g.alert_count), icon)
                };
                if let Some((title, body)) = notify_opt {
                    let (clean_title, clean_body) =
                        sanitize_plain_notification_text(&title, &body);
                    let mut nid = make_nid(hwnd, hicon, &tip);
                    nid.uFlags |= NIF_INFO;
                    nid.dwInfoFlags = NIIF_INFO;
                    fill_wide_buf(&mut nid.szInfoTitle, &clean_title);
                    fill_wide_buf(&mut nid.szInfo, &clean_body);
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
                0
            }
            WM_OSF_QUIT_THREAD => {
                let nid = make_nid(hwnd, std::ptr::null_mut(), "");
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                let _ = DestroyWindow(hwnd);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn start(
        egui_ctx: egui::Context,
        main_hwnd: Option<isize>,
        force_quit: Arc<AtomicBool>,
    ) -> TrayHandle {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let active = Arc::new(AtomicBool::new(false));
        let tray_hwnd = Arc::new(AtomicIsize::new(0));
        let shared = Arc::new(Mutex::new(SharedTrayState {
            window_visible: true,
            status_summary: "Idle".to_string(),
            vlan_active: false,
            alert_count: 0,
            pending_notify: None,
        }));

        let active_t = Arc::clone(&active);
        let hwnd_t = Arc::clone(&tray_hwnd);
        let shared_t = Arc::clone(&shared);
        let force_quit_t = Arc::clone(&force_quit);

        std::thread::spawn(move || unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            let cls_w = to_wide(TRAY_CLASS_NAME);
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(tray_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: cls_w.as_ptr(),
            };
            let _ = RegisterClassW(&wc);

            let title_w = to_wide("OpenSpaceFix Tray");
            let hwnd = CreateWindowExW(
                0,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                WS_OVERLAPPED,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                let _ = ready_tx.send(false);
                return;
            }

            let rgba_normal = generate_app_icon_rgba_with_badge(false);
            let hicon_normal = create_hicon_from_rgba(&rgba_normal, 32, 32);
            let rgba_alert = generate_app_icon_rgba_with_badge(true);
            let hicon_alert = create_hicon_from_rgba(&rgba_alert, 32, 32);
            let tb_w = to_wide("TaskbarCreated");
            let taskbar_created_msg = RegisterWindowMessageW(tb_w.as_ptr());

            let ctx_box = Box::new(TrayThreadContext {
                cmd_tx,
                egui_ctx,
                main_hwnd,
                force_quit: force_quit_t,
                shared: shared_t,
                hicon_normal,
                hicon_alert,
                taskbar_created_msg,
            });
            let ctx_ptr = Box::into_raw(ctx_box);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_ptr as isize);

            let nid = make_nid(hwnd, hicon_normal, "OpenSpaceFix - Idle");
            let added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
            if !added {
                let _ = DestroyWindow(hwnd);
                drop(Box::from_raw(ctx_ptr));
                if !hicon_normal.is_null() {
                    let _ = DestroyIcon(hicon_normal);
                }
                if !hicon_alert.is_null() {
                    let _ = DestroyIcon(hicon_alert);
                }
                let _ = ready_tx.send(false);
                return;
            }

            hwnd_t.store(hwnd as isize, Ordering::Release);
            active_t.store(true, Ordering::Release);
            let _ = ready_tx.send(true);

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            hwnd_t.store(0, Ordering::Release);
            active_t.store(false, Ordering::Release);
            drop(Box::from_raw(ctx_ptr));
            if !hicon_normal.is_null() {
                let _ = DestroyIcon(hicon_normal);
            }
            if !hicon_alert.is_null() {
                let _ = DestroyIcon(hicon_alert);
            }
        });

        let _ = ready_rx.recv_timeout(Duration::from_secs(1));

        TrayHandle {
            active,
            cmd_rx,
            win: Some(WinTrayControl {
                tray_hwnd,
                main_hwnd,
                shared,
                shutdown_sent: AtomicBool::new(false),
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Linux StatusNotifierItem (`ksni`) Tray Implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Duration;

    fn current_euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn current_socket_path() -> PathBuf {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok();
        linux_instance_socket_path(runtime_dir.as_deref(), Some(current_euid()))
    }

    fn ensure_private_socket_dir(parent: &Path) -> bool {
        if !parent.exists() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            if builder.create(parent).is_err() {
                return false;
            }
        }
        let Ok(meta) = std::fs::symlink_metadata(parent) else {
            return false;
        };
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        if meta.uid() != current_euid() {
            return false;
        }
        if (meta.mode() & 0o077) != 0 {
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            let Ok(re_meta) = std::fs::symlink_metadata(parent) else {
                return false;
            };
            if (re_meta.mode() & 0o077) != 0 {
                return false;
            }
        }
        true
    }

    fn stream_peer_matches_self(stream: &UnixStream) -> bool {
        let mut cred = libc::ucred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        rc == 0 && len == std::mem::size_of::<libc::ucred>() as libc::socklen_t && cred.uid == current_euid()
    }

    pub fn try_focus_existing_at(path: &Path, deep_link: Option<&str>) -> bool {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || meta.uid() != current_euid() {
            return false;
        }
        let Ok(mut stream) = UnixStream::connect(path) else {
            return false;
        };
        if !stream_peer_matches_self(&stream) {
            return false;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let msg = match deep_link {
            Some(uri) => format!("OPEN {}\n", uri.trim()),
            None => "SHOW\n".to_string(),
        };
        if stream.write_all(msg.as_bytes()).is_err() || stream.flush().is_err() {
            return false;
        }
        let mut ack = [0u8; 16];
        match stream.read(&mut ack) {
            Ok(n) if n > 0 => true,
            _ => false,
        }
    }

    pub fn try_focus_existing_instance(deep_link: Option<&str>) -> bool {
        let path = current_socket_path();
        try_focus_existing_at(&path, deep_link)
    }

    pub struct SingleInstanceGuard {
        stop: Arc<AtomicBool>,
        socket_path: PathBuf,
    }

    impl SingleInstanceGuard {
        pub fn shutdown(&self) {
            self.stop.store(true, Ordering::Release);
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    pub fn start_single_instance_at(
        path: PathBuf,
        cmd_tx: mpsc::Sender<TrayCommand>,
        egui_ctx: egui::Context,
    ) -> Option<SingleInstanceGuard> {
        if let Some(parent) = path.parent() {
            if !ensure_private_socket_dir(parent) {
                return None;
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() || meta.uid() != current_euid() {
                return None;
            }
            if UnixStream::connect(&path).is_ok() {
                return None;
            }
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path).ok()?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        if listener.set_nonblocking(true).is_err() {
            let _ = std::fs::remove_file(&path);
            return None;
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let path_c = path.clone();

        std::thread::Builder::new()
            .name("osf-single-instance".to_string())
            .spawn(move || {
                while !stop_c.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if !stream_peer_matches_self(&stream) {
                                continue;
                            }
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
                            let mut buf = [0u8; 512];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let raw = String::from_utf8_lossy(&buf[..n]);
                            let cmd = parse_linux_ipc_message(&raw);
                            if !matches!(cmd, TrayCommand::Show) {
                                let _ = cmd_tx.send(TrayCommand::Show);
                            }
                            let _ = cmd_tx.send(cmd);
                            egui_ctx.request_repaint();
                            let _ = stream.write_all(b"OK\n");
                            let _ = stream.flush();
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(200));
                        }
                    }
                }
                let _ = std::fs::remove_file(&path_c);
            })
            .ok()?;

        Some(SingleInstanceGuard {
            stop,
            socket_path: path,
        })
    }

    #[derive(Clone)]
    struct SharedLinuxState {
        window_visible: bool,
        status_summary: String,
        vlan_active: bool,
        alert_count: usize,
    }

    pub struct LinuxTrayControl {
        handle: Mutex<Option<ksni::blocking::Handle<LinuxOsfTray>>>,
        shared: Arc<Mutex<SharedLinuxState>>,
        notify_tx: mpsc::SyncSender<(String, String)>,
    }

    impl LinuxTrayControl {
        pub fn update_status(
            &self,
            window_visible: bool,
            status_summary: &str,
            vlan_active: bool,
            alert_count: usize,
        ) {
            {
                let mut g = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                g.window_visible = window_visible;
                g.status_summary = status_summary.to_string();
                g.vlan_active = vlan_active;
                g.alert_count = alert_count;
            }
            if let Some(ref h) = *self.handle.lock().unwrap() {
                h.update(|_| {});
            }
        }

        pub fn show_notification(&self, title: &str, body: &str) {
            let (title, body) = sanitize_notification_text(title, body);
            let _ = self.notify_tx.try_send((title, body));
        }

        pub fn shutdown(&self) {
            if let Some(h) = self.handle.lock().unwrap().take() {
                let _ = h.shutdown();
            }
        }
    }

    struct LinuxOsfTray {
        cmd_tx: mpsc::Sender<TrayCommand>,
        egui_ctx: egui::Context,
        force_quit: Arc<AtomicBool>,
        shared: Arc<Mutex<SharedLinuxState>>,
        icon_argb_normal: Vec<u8>,
        icon_argb_alert: Vec<u8>,
    }

    impl ksni::Tray for LinuxOsfTray {
        fn id(&self) -> String {
            "openspacefix".to_string()
        }

        fn title(&self) -> String {
            let st = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            format_tray_tooltip(&st.status_summary, st.alert_count)
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let has_alert = self.shared.lock().unwrap_or_else(|e| e.into_inner()).alert_count > 0;
            let data = if has_alert {
                self.icon_argb_alert.clone()
            } else {
                self.icon_argb_normal.clone()
            };
            vec![ksni::Icon {
                width: 32,
                height: 32,
                data,
            }]
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            let _ = self.cmd_tx.send(TrayCommand::Toggle);
            self.egui_ctx.request_repaint();
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::*;
            let st = self.shared.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let toggle_label = if st.window_visible {
                "Hide to Tray".to_string()
            } else {
                "Show OpenSpaceFix".to_string()
            };
            let mut items: Vec<ksni::MenuItem<Self>> = vec![
                StandardItem {
                    label: toggle_label,
                    activate: Box::new(|this: &mut Self| {
                        let visible = this.shared.lock().unwrap_or_else(|e| e.into_inner()).window_visible;
                        let _ = this.cmd_tx.send(if visible {
                            TrayCommand::Hide
                        } else {
                            TrayCommand::Show
                        });
                        this.egui_ctx.request_repaint();
                    }),
                    ..Default::default()
                }
                .into(),
                ksni::MenuItem::Separator,
                StandardItem {
                    label: format!("Status: {}", st.status_summary),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            ];
            if st.vlan_active {
                items.push(
                    StandardItem {
                        label: "Stop All Virtual LANs".to_string(),
                        activate: Box::new(|this: &mut Self| {
                            let _ = this.cmd_tx.send(TrayCommand::StopAllVlans);
                            this.egui_ctx.request_repaint();
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(ksni::MenuItem::Separator);
            items.push(
                StandardItem {
                    label: "Quit OpenSpaceFix".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        this.force_quit.store(true, Ordering::Release);
                        let _ = this.cmd_tx.send(TrayCommand::Quit);
                        this.egui_ctx.request_repaint();
                    }),
                    ..Default::default()
                }
                .into(),
            );
            items
        }
    }

    pub fn start(
        egui_ctx: egui::Context,
        force_quit: Arc<AtomicBool>,
        single_instance: bool,
    ) -> TrayHandle {
        use ksni::blocking::TrayMethods;

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let active = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(SharedLinuxState {
            window_visible: true,
            status_summary: "Idle".to_string(),
            vlan_active: false,
            alert_count: 0,
        }));

        let instance_guard = if single_instance {
            start_single_instance_at(
                current_socket_path(),
                cmd_tx.clone(),
                egui_ctx.clone(),
            )
        } else {
            None
        };

        let rgba_to_argb = |rgba: Vec<u8>| -> Vec<u8> {
            let mut argb = Vec::with_capacity(rgba.len());
            for px in rgba.chunks_exact(4) {
                argb.push(px[3]);
                argb.push(px[0]);
                argb.push(px[1]);
                argb.push(px[2]);
            }
            argb
        };
        let icon_argb_normal = rgba_to_argb(generate_app_icon_rgba_with_badge(false));
        let icon_argb_alert = rgba_to_argb(generate_app_icon_rgba_with_badge(true));

        let tray = LinuxOsfTray {
            cmd_tx,
            egui_ctx,
            force_quit,
            shared: Arc::clone(&shared),
            icon_argb_normal,
            icon_argb_alert,
        };

        let linux = match tray.spawn() {
            Ok(handle) => {
                active.store(true, Ordering::Release);
                let (notify_tx, notify_rx) = mpsc::sync_channel::<(String, String)>(8);
                let _ = std::thread::Builder::new()
                    .name("osf-linux-notify".to_string())
                    .spawn(move || {
                        while let Ok((title, body)) = notify_rx.recv() {
                            let _ = std::process::Command::new("notify-send")
                                .args(["-a", "OpenSpaceFix", "--", &title, &body])
                                .status();
                        }
                    });
                Some(LinuxTrayControl {
                    handle: Mutex::new(Some(handle)),
                    shared,
                    notify_tx,
                })
            }
            Err(_) => None,
        };

        TrayHandle {
            active,
            cmd_rx,
            linux,
            instance_guard,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_icon_is_32x32_rgba_with_non_empty_pixels() {
        let rgba = generate_app_icon_rgba();
        assert_eq!(rgba.len(), 32 * 32 * 4);
        // Corner pixel is transparent
        assert_eq!(rgba[3], 0);
        // Border/center pixels have full alpha
        assert!(rgba.chunks_exact(4).any(|px| px[3] == 255 && px[0] > 200));
        assert!(rgba.chunks_exact(4).any(|px| px[3] == 255 && px[0] < 32));

        let badged = generate_app_icon_rgba_with_badge(true);
        assert_eq!(badged.len(), 32 * 32 * 4);
        assert_ne!(badged, rgba);
        // Top-right badge center pixel (24, 7) is bright alert orange-red (#FF5A26)
        let badge_idx = (7 * 32 + 24) * 4;
        assert_eq!(&badged[badge_idx..badge_idx + 4], &[255, 90, 38, 255]);
    }

    #[test]
    fn parse_linux_ipc_and_tooltip_formatting_work() {
        assert_eq!(parse_linux_ipc_message("SHOW\n"), TrayCommand::Show);
        assert_eq!(
            parse_linux_ipc_message("OPEN osf://join/GRHEJ5\n"),
            TrayCommand::OpenDeepLink("osf://join/GRHEJ5".to_string())
        );
        assert_eq!(format_tray_tooltip("Idle", 0), "OpenSpaceFix - Idle");
        assert_eq!(
            format_tray_tooltip("1 Room(s)", 1),
            "OpenSpaceFix - [1 ALERT] 1 Room(s)"
        );
        assert_eq!(
            format_tray_tooltip("1 Room(s)", 3),
            "OpenSpaceFix - [3 ALERTS] 1 Room(s)"
        );
    }

    #[test]
    fn disabled_tray_handle_reports_inactive_and_drains_cleanly() {
        let tray = TrayHandle::disabled();
        assert!(!tray.is_active());
        assert!(tray.try_recv().is_none());
        tray.update_status(false, "Idle", false, 0);
        tray.show_notification("Test", "Ignored cleanly");
        tray.shutdown();
    }

    #[test]
    fn linux_instance_socket_path_prefers_xdg_runtime_dir_and_uses_uid_dir() {
        assert_eq!(
            linux_instance_socket_path(Some("/run/user/1000"), Some(1000)),
            PathBuf::from("/run/user/1000/openspacefix-gui.sock")
        );
        assert_eq!(
            linux_instance_socket_path(None, Some(1000)),
            PathBuf::from("/tmp/osf-gui-uid-1000/openspacefix-gui.sock")
        );
        assert_eq!(
            linux_instance_socket_path(Some("   "), Some(1001)),
            PathBuf::from("/tmp/osf-gui-uid-1001/openspacefix-gui.sock")
        );
        assert_eq!(
            linux_instance_socket_path(None, None),
            PathBuf::from("/tmp/osf-gui-uid-0/openspacefix-gui.sock")
        );
    }

    #[test]
    fn sanitize_notification_text_strips_bidi_control_and_escapes_pango_markup() {
        let (title, body) = sanitize_notification_text(
            "Alert\u{202E}\nLine2",
            "<b>hi</b> & \u{200B}world\u{202E}",
        );
        assert_eq!(title, "Alert Line2");
        assert_eq!(body, "&lt;b&gt;hi&lt;/b&gt; &amp; world");

        let (plain_title, plain_body) = sanitize_plain_notification_text(
            "Alert\u{202E}\nLine2",
            "Q&A \u{200B}world\u{202E}",
        );
        assert_eq!(plain_title, "Alert Line2");
        assert_eq!(plain_body, "Q&A world");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_single_instance_socket_wakes_existing_and_replaces_stale_socket() {
        let dir = std::env::temp_dir().join(format!("osf_single_inst_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("test.sock");
        // Seed a stale non-listening file first to confirm stale cleanup works.
        std::fs::write(&sock, b"stale").unwrap();

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let guard = linux_impl::start_single_instance_at(
            sock.clone(),
            cmd_tx,
            egui::Context::default(),
        )
        .expect("single-instance listener starts");

        assert!(linux_impl::try_focus_existing_at(&sock, None));
        let cmd = cmd_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("SHOW command received");
        assert_eq!(cmd, TrayCommand::Show);

        assert!(linux_impl::try_focus_existing_at(
            &sock,
            Some("osf://join/GRHEJ5")
        ));
        let cmd1 = cmd_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("SHOW wake received");
        let cmd2 = cmd_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("OpenDeepLink received");
        assert_eq!(cmd1, TrayCommand::Show);
        assert_eq!(
            cmd2,
            TrayCommand::OpenDeepLink("osf://join/GRHEJ5".to_string())
        );

        guard.shutdown();
        for _ in 0..20 {
            if !sock.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(!sock.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
