use crate::app::OsfGuiApp;
use crate::theme;
use eframe::egui::{self, Color32};
use osf_vlan::service::{
    manual_linux_install_command, standalone_removal_command, windows_service_install_dir,
    VlanServiceState, VlanServiceStatus, WINDOWS_SERVICE_NAME,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum VlanModalMode {
    Ready,
    RunningLegacy,
    Stopped,
    Outdated {
        installed_version: String,
        expected_version: String,
    },
    NotInstalled,
}

fn vlan_service_modal_mode(status: &VlanServiceStatus) -> VlanModalMode {
    match &status.state {
        VlanServiceState::ElevatedDirect
        | VlanServiceState::ServiceOnDemandReady
        | VlanServiceState::LinuxCapHelperReady { .. } => VlanModalMode::Ready,
        VlanServiceState::ServiceRunning { .. } => {
            if cfg!(target_os = "windows") && !status.on_demand_enabled {
                VlanModalMode::RunningLegacy
            } else {
                VlanModalMode::Ready
            }
        }
        VlanServiceState::ServiceInstalledStopped => VlanModalMode::Stopped,
        VlanServiceState::ServiceOutdated {
            installed_version,
            expected_version,
        } => VlanModalMode::Outdated {
            installed_version: installed_version.clone(),
            expected_version: expected_version.clone(),
        },
        VlanServiceState::NotInstalled => VlanModalMode::NotInstalled,
    }
}

pub fn render(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if app.vlan_service_modal_open {
        render_install_modal(app, ctx);
    }
    render_reboot_modal(app, ctx);
}

fn render_install_modal(app: &mut OsfGuiApp, ctx: &egui::Context) {

    let mut open = true;
    let mut trigger_install = false;
    let mut trigger_start = false;
    let mut trigger_uninstall = false;
    let mut trigger_download_wintun = false;
    let mut trigger_use_no_tun = false;
    let mut cancel = false;
    let mut copied_cmd: Option<&'static str> = None;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).min(600.0).max(340.0);
    let max_h = (screen.height() - 64.0).max(260.0);

    let mode = vlan_service_modal_mode(&app.vlan_service_status);
    let is_ready = matches!(mode, VlanModalMode::Ready);
    let is_stopped = matches!(mode, VlanModalMode::Stopped);
    let is_outdated = matches!(mode, VlanModalMode::Outdated { .. });
    let is_legacy_running = matches!(mode, VlanModalMode::RunningLegacy);
    let needs_install_box = matches!(
        mode,
        VlanModalMode::NotInstalled | VlanModalMode::Outdated { .. } | VlanModalMode::RunningLegacy
    );
    let is_removable = app.vlan_service_status.is_removable();
    let is_busy = app.vlan_service_busy.is_busy();
    let helper_path = app.vlan_service_status.helper_binary.clone();
    let wintun_ok = app.vlan_service_status.wintun_present;
    let removal_cmd = standalone_removal_command();

    egui::Window::new("OPT-IN VIRTUAL LAN SERVICE")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .max_height(max_h)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("vlan_service_modal_scroll")
                .max_height((max_h - 90.0).max(140.0))
                .show(ui, |ui| {
                    let intro = match mode {
                        VlanModalMode::Ready => {
                            "Virtual LAN privileges are already configured — no setup or admin prompt is needed."
                        }
                        VlanModalMode::Stopped => {
                            "The Virtual LAN service is already installed and is currently stopped."
                        }
                        VlanModalMode::RunningLegacy => {
                            "The Virtual LAN service is already installed and running (legacy always-on mode)."
                        }
                        VlanModalMode::Outdated { .. } => {
                            "An older version of the Virtual LAN service is installed and can be updated below."
                        }
                        VlanModalMode::NotInstalled => {
                            "openspacefix-gui runs unprivileged. Creating a Virtual TUN adapter and configuring firewall rules requires OS permission."
                        }
                    };
                    ui.add(
                        egui::Label::new(egui::RichText::new(intro).color(Color32::WHITE)).wrap(),
                    );
                    ui.add_space(6.0);

                    match &mode {
                        VlanModalMode::Ready => {
                            let heading = match &app.vlan_service_status.state {
                                VlanServiceState::LinuxCapHelperReady { .. } => {
                                    "CAP_NET_ADMIN HELPER INSTALLED & READY"
                                }
                                VlanServiceState::ElevatedDirect => {
                                    "RUNNING ELEVATED (DIRECT TUN ACCESS)"
                                }
                                _ => "VIRTUAL LAN SERVICE INSTALLED & READY",
                            };
                            egui::Frame::none()
                                .fill(theme::PANEL_BG)
                                .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_GREEN))
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(heading)
                                            .color(theme::STATUS_GREEN)
                                            .strong(),
                                    );
                                    if !app.vlan_service_status.detail.trim().is_empty() {
                                        ui.add_space(3.0);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&app.vlan_service_status.detail)
                                                    .color(Color32::WHITE)
                                                    .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                    if let Some(ref p) = helper_path {
                                        ui.add_space(2.0);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(format!(
                                                    "Binary: {}",
                                                    p.display()
                                                ))
                                                .color(theme::TEXT_MUTED)
                                                .small()
                                                .monospace(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                            ui.add_space(6.0);
                        }
                        VlanModalMode::Stopped => {
                            egui::Frame::none()
                                .fill(theme::PANEL_BG)
                                .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("SERVICE INSTALLED (STOPPED)")
                                            .color(theme::STATUS_ORANGE)
                                            .strong(),
                                    );
                                    if !app.vlan_service_status.detail.trim().is_empty() {
                                        ui.add_space(3.0);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&app.vlan_service_status.detail)
                                                    .color(Color32::WHITE)
                                                    .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                            ui.add_space(6.0);
                        }
                        VlanModalMode::RunningLegacy => {
                            egui::Frame::none()
                                .fill(theme::PANEL_BG)
                                .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(
                                            "SERVICE INSTALLED & RUNNING (NON-ON-DEMAND)",
                                        )
                                        .color(theme::STATUS_ORANGE)
                                        .strong(),
                                    );
                                    if !app.vlan_service_status.detail.trim().is_empty() {
                                        ui.add_space(3.0);
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(&app.vlan_service_status.detail)
                                                    .color(Color32::WHITE)
                                                    .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                });
                            ui.add_space(6.0);
                        }
                        VlanModalMode::Outdated {
                            installed_version,
                            expected_version,
                        } => {
                            egui::Frame::none()
                                .fill(theme::PANEL_BG)
                                .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                                .inner_margin(8.0)
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("SERVICE OUTDATED — UPDATE AVAILABLE")
                                            .color(theme::STATUS_ORANGE)
                                            .strong(),
                                    );
                                    ui.add_space(3.0);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Installed: {installed_version}  ->  Expected: {expected_version}"
                                        ))
                                        .color(Color32::WHITE)
                                        .small()
                                        .monospace(),
                                    );
                                });
                            ui.add_space(6.0);
                        }
                        VlanModalMode::NotInstalled => {}
                    }

                    if needs_install_box {
                        egui::Frame::none()
                            .fill(theme::PANEL_BG)
                            .stroke(egui::Stroke::new(1.0_f32, theme::STATUS_ORANGE))
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.label(
                                    egui::RichText::new("WHAT THIS OPT-IN SETUP CHANGES")
                                        .color(theme::STATUS_ORANGE)
                                        .strong(),
                                );
                                ui.add_space(4.0);
                                if cfg!(target_os = "windows") {
                                    let svc_dir = windows_service_install_dir();
                                    for line in [
                                        format!(
                                            "• Installs an on-demand Windows Service ('{}', Manual startup) from admin-owned folder:",
                                            WINDOWS_SERVICE_NAME
                                        ),
                                        format!("  {}", svc_dir.display()),
                                        "• Copies osf-vlan.exe + wintun.dll there so unprivileged apps cannot tamper with the service binary.".to_string(),
                                        "• Exposes a local Named Pipe restricted to logged-on interactive users only (no network listener).".to_string(),
                                        "• Does NOT run at boot or when OSF is idle — wakes silently with zero UAC when you click [START VLAN], and automatically stops itself ~5s after VLAN stops or OSF closes.".to_string(),
                                        "• Requires one Windows UAC prompt now; future launches need zero UAC prompts.".to_string(),
                                    ] {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(line)
                                                    .color(Color32::WHITE)
                                                    .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                } else {
                                    let bin_disp = helper_path
                                        .as_ref()
                                        .map(|p| p.display().to_string())
                                        .unwrap_or_else(|| "osf-vlan".to_string());
                                    for line in [
                                        format!(
                                            "• Grants Linux CAP_NET_ADMIN capability (`setcap cap_net_admin+ep`) to: {bin_disp}"
                                        ),
                                        "• Keeps openspacefix-gui 100% unprivileged (avoids root GUI / Wayland / GTK issues).".to_string(),
                                        "• Runs NO background daemon at boot; helper runs only while a VLAN room is active.".to_string(),
                                        "• Deleting the binary removes the capability automatically.".to_string(),
                                    ] {
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(line)
                                                    .color(Color32::WHITE)
                                                    .small(),
                                            )
                                            .wrap(),
                                        );
                                    }
                                }
                            });
                    }

                    if cfg!(target_os = "windows") && !wintun_ok && needs_install_box {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(
                                    "WARNING: wintun.dll was not found next to osf-vlan.exe. Download it below or place it beside the executable before installing.",
                                )
                                .color(theme::STATUS_RED)
                                .small(),
                            )
                            .wrap(),
                        );
                        ui.add_space(4.0);
                        if ui
                            .add_enabled(!is_busy, egui::Button::new("[DOWNLOAD WINTUN.DLL]"))
                            .on_hover_text(
                                "Download official wintun-0.14.1.zip from wintun.net, verify SHA-256, and extract wintun.dll beside osf-vlan.exe",
                            )
                            .clicked()
                        {
                            trigger_download_wintun = true;
                        }
                    } else if cfg!(target_os = "windows") && wintun_ok && needs_install_box {
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new("wintun.dll detected — ready to install service.")
                                .color(theme::STATUS_GREEN)
                                .small(),
                        );
                    }

                    if let Some(ref err) = app.vlan_service_last_error {
                        ui.add_space(6.0);
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(format!("LAST ERROR: {err}"))
                                    .color(theme::STATUS_RED)
                                    .small(),
                            )
                            .wrap(),
                        );
                    }

                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(
                            "STANDALONE REMOVAL COMMAND (WORKS EVEN IF OPENSPACEFIX IS DELETED):",
                        )
                        .color(theme::TEXT_MUTED)
                        .small(),
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&removal_cmd)
                                    .color(Color32::WHITE)
                                    .small()
                                    .monospace(),
                            )
                            .wrap(),
                        );
                        if ui.small_button("[COPY REMOVAL CMD]").clicked() {
                            ui.ctx().copy_text(removal_cmd.clone());
                            copied_cmd = Some("REMOVAL");
                        }
                    });

                    if cfg!(target_os = "linux") && needs_install_box {
                        let manual_cmd = manual_linux_install_command(helper_path.as_deref());
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("OR RUN MANUALLY IN TERMINAL:")
                                .color(theme::TEXT_MUTED)
                                .small(),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(&manual_cmd)
                                        .color(Color32::WHITE)
                                        .small()
                                        .monospace(),
                                )
                                .wrap(),
                            );
                            if ui.small_button("[COPY INSTALL CMD]").clicked() {
                                ui.ctx().copy_text(manual_cmd);
                                copied_cmd = Some("INSTALL");
                            }
                        });
                    }

                    if app.vlan_service_pending_room_id.is_some() && !is_ready {
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(
                                "Only need E2EE file/folder transfers? Use NO-TUN File Share with zero service/admin setup.",
                            )
                            .color(theme::STATUS_GREEN)
                            .small(),
                        );
                    }
                    if needs_install_box {
                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut app.vlan_service_consent_checked,
                            if cfg!(target_os = "windows") {
                                "I understand and want to install the opt-in OpenSpaceFixVlan Windows Service."
                            } else {
                                "I understand and want to grant CAP_NET_ADMIN to the local osf-vlan helper."
                            },
                        );
                    }
                });

            ui.separator();
            ui.horizontal_wrapped(|ui| {
                if is_ready {
                    if ui.button("[CLOSE]").clicked() {
                        cancel = true;
                    }
                } else if is_stopped {
                    if ui
                        .add_enabled(!is_busy, egui::Button::new("[START SERVICE]"))
                        .clicked()
                    {
                        trigger_start = true;
                    }
                } else {
                    let install_lbl = if is_legacy_running {
                        "[SWITCH TO ON-DEMAND]"
                    } else if is_outdated {
                        if cfg!(target_os = "windows") {
                            "[UPDATE SERVICE]"
                        } else {
                            "[UPDATE HELPER]"
                        }
                    } else if cfg!(target_os = "windows") {
                        "[INSTALL SERVICE]"
                    } else {
                        "[GRANT CAP_NET_ADMIN]"
                    };
                    let can_install = !is_busy
                        && app.vlan_service_consent_checked
                        && (wintun_ok || !cfg!(target_os = "windows"));
                    if ui
                        .add_enabled(can_install, egui::Button::new(install_lbl))
                        .clicked()
                    {
                        trigger_install = true;
                    }
                }
                if is_removable
                    && ui
                        .add_enabled(!is_busy, egui::Button::new("[REMOVE SERVICE]"))
                        .clicked()
                {
                    trigger_uninstall = true;
                }
                if app.vlan_service_pending_room_id.is_some()
                    && !is_ready
                    && ui
                        .add_enabled(!is_busy, egui::Button::new("[USE FILE SHARE (NO TUN)]"))
                        .clicked()
                {
                    trigger_use_no_tun = true;
                }
                if !is_ready && ui.button("[CANCEL]").clicked() {
                    cancel = true;
                }
                if is_busy {
                    ui.label(
                        egui::RichText::new("WORKING...")
                            .color(theme::STATUS_ORANGE)
                            .small(),
                    );
                }
            });
        });

    if let Some(kind) = copied_cmd {
        app.set_status(format!("COPIED {kind} COMMAND TO CLIPBOARD"));
    }
    if trigger_use_no_tun {
        let pending_rid = app.vlan_service_pending_room_id.take();
        app.vlan_service_modal_open = false;
        app.vlan_service_consent_checked = false;
        if let Some(rid) = pending_rid {
            app.start_userspace_file_share_for(&rid);
        }
    } else if trigger_download_wintun {
        app.trigger_download_wintun();
    }
    if trigger_start {
        app.trigger_start_vlan_service();
    } else if trigger_install {
        app.trigger_install_vlan_service();
    } else if trigger_uninstall {
        app.trigger_uninstall_vlan_service();
    } else if cancel || !open {
        app.vlan_service_modal_open = false;
        app.vlan_service_pending_room_id = None;
        app.vlan_service_consent_checked = false;
    }
}

fn render_reboot_modal(app: &mut OsfGuiApp, ctx: &egui::Context) {
    if !app.vlan_service_reboot_modal_open {
        return;
    }

    let mut open = true;
    let mut trigger_restart_now = false;
    let mut restart_later = false;

    let screen = ctx.screen_rect();
    let max_w = (screen.width() - 40.0).clamp(320.0, 540.0);

    egui::Window::new("REBOOT REQUIRED — OSF-VLAN GROUP")
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .constrain(true)
        .default_width(max_w)
        .max_width(max_w)
        .show(ctx, |ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "The osf-vlan helper is installed at /usr/local/lib/openspacefix/osf-vlan with CAP_NET_ADMIN (0750 root:osf-vlan), and your user was added to the osf-vlan group.",
                    )
                    .strong(),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    "On Linux, your running desktop session (systemd --user) keeps its original group list even after logging out and back in. A one-time reboot is required so OpenSpaceFix can access the helper. Future helper updates will not require rebooting.",
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new("Save any open work before clicking Restart Now.")
                        .color(theme::STATUS_ORANGE)
                        .small(),
                )
                .wrap(),
            );
            if let Some(err) = &app.vlan_service_reboot_error {
                ui.add_space(6.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!(
                            "Reboot failed: {err}. Please restart manually from your desktop menu."
                        ))
                        .color(theme::STATUS_RED)
                        .small(),
                    )
                    .wrap(),
                );
            }
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("[RESTART NOW]").clicked() {
                    trigger_restart_now = true;
                }
                if ui.button("[RESTART LATER]").clicked() {
                    restart_later = true;
                }
            });
        });

    if trigger_restart_now {
        app.trigger_linux_system_reboot();
    } else if restart_later || !open {
        app.vlan_service_reboot_modal_open = false;
        app.vlan_service_reboot_error = None;
        app.set_status("REBOOT LATER — RESTART YOUR MACHINE TO ACTIVATE VIRTUAL LAN HELPER");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn status_with(state: VlanServiceState, on_demand_enabled: bool) -> VlanServiceStatus {
        VlanServiceStatus {
            state,
            on_demand_enabled,
            ..VlanServiceStatus::default()
        }
    }

    #[test]
    fn vlan_service_modal_mode_maps_all_states_accurately() {
        assert_eq!(
            vlan_service_modal_mode(&status_with(VlanServiceState::NotInstalled, false)),
            VlanModalMode::NotInstalled
        );
        assert_eq!(
            vlan_service_modal_mode(&status_with(VlanServiceState::ElevatedDirect, false)),
            VlanModalMode::Ready
        );
        assert_eq!(
            vlan_service_modal_mode(&status_with(VlanServiceState::ServiceOnDemandReady, true)),
            VlanModalMode::Ready
        );
        assert_eq!(
            vlan_service_modal_mode(&status_with(
                VlanServiceState::LinuxCapHelperReady {
                    binary_path: PathBuf::from("/usr/local/lib/openspacefix/osf-vlan"),
                },
                false,
            )),
            VlanModalMode::Ready
        );
        assert_eq!(
            vlan_service_modal_mode(&status_with(VlanServiceState::ServiceInstalledStopped, false)),
            VlanModalMode::Stopped
        );
        assert_eq!(
            vlan_service_modal_mode(&status_with(
                VlanServiceState::ServiceOutdated {
                    installed_version: "0.8.0".to_string(),
                    expected_version: "0.9.0".to_string(),
                },
                true,
            )),
            VlanModalMode::Outdated {
                installed_version: "0.8.0".to_string(),
                expected_version: "0.9.0".to_string(),
            }
        );

        let running_on_demand = status_with(
            VlanServiceState::ServiceRunning {
                version: "0.9.0".to_string(),
                protocol_version: 4,
                pid: 1234,
            },
            true,
        );
        assert_eq!(vlan_service_modal_mode(&running_on_demand), VlanModalMode::Ready);

        let running_legacy = status_with(
            VlanServiceState::ServiceRunning {
                version: "0.9.0".to_string(),
                protocol_version: 4,
                pid: 1234,
            },
            false,
        );
        let expected_legacy = if cfg!(target_os = "windows") {
            VlanModalMode::RunningLegacy
        } else {
            VlanModalMode::Ready
        };
        assert_eq!(vlan_service_modal_mode(&running_legacy), expected_legacy);
    }
}
