//! Unprivileged per-user OS login autostart helpers for `openspacefix-gui`.
//!
//! - **Windows:** Writes/removes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OpenSpaceFix`
//!   (no UAC required).
//! - **Linux:** Writes/removes `~/.config/autostart/openspacefix-gui.desktop`.

use std::path::Path;

#[cfg(target_os = "windows")]
const WINDOWS_RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_VALUE: &str = "OpenSpaceFix";

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn format_windows_run_command(exe_path: &Path, start_in_tray: bool) -> String {
    if start_in_tray {
        format!("\"{}\" --tray", exe_path.display())
    } else {
        format!("\"{}\"", exe_path.display())
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn format_linux_desktop_entry(exe_path: &Path, start_in_tray: bool) -> String {
    let escaped = crate::deeplink::escape_xdg_exec_arg(&exe_path.display().to_string())
        .unwrap_or_else(|_| "\"openspacefix-gui\"".to_string());
    let exec = if start_in_tray {
        format!("{escaped} --tray")
    } else {
        escaped
    };
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=OpenSpaceFix\n\
         Comment=OpenSpaceFix P2P & Virtual LAN Utility\n\
         Exec={exec}\n\
         Icon=openspacefix\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

#[cfg(target_os = "linux")]
fn linux_autostart_file() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    Some(
        home.join(".config")
            .join("autostart")
            .join("openspacefix-gui.desktop"),
    )
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(run_key) = hkcu.open_subkey(WINDOWS_RUN_SUBKEY) else {
            return false;
        };
        run_key
            .get_value::<String, _>(WINDOWS_RUN_VALUE)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        linux_autostart_file().is_some_and(|p| p.is_file())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

pub fn set_autostart(enabled: bool, start_in_tray: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to locate executable path: {e}"))?;
            let (run_key, _) = hkcu
                .create_subkey(WINDOWS_RUN_SUBKEY)
                .map_err(|e| format!("failed to open HKCU Run registry key: {e}"))?;
            let cmd = format_windows_run_command(&exe, start_in_tray);
            run_key
                .set_value(WINDOWS_RUN_VALUE, &cmd)
                .map_err(|e| format!("failed to write Run registry value: {e}"))?;
            Ok(())
        } else {
            let Ok(run_key) = hkcu.open_subkey_with_flags(
                WINDOWS_RUN_SUBKEY,
                winreg::enums::KEY_SET_VALUE,
            ) else {
                return Ok(());
            };
            match run_key.delete_value(WINDOWS_RUN_VALUE) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed to remove Run registry value: {e}")),
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let path = linux_autostart_file()
            .ok_or_else(|| "HOME environment variable is not set".to_string())?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to locate executable path: {e}"))?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create autostart directory: {e}"))?;
            }
            let content = format_linux_desktop_entry(&exe, start_in_tray);
            std::fs::write(&path, content)
                .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
            Ok(())
        } else if path.exists() {
            std::fs::remove_file(&path)
                .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
            Ok(())
        } else {
            Ok(())
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = (enabled, start_in_tray);
        Err("Login autostart is only supported on Windows and Linux".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_run_command_formats_with_and_without_tray_flag() {
        let exe = Path::new(r"C:\Games\OSF\openspacefix-gui.exe");
        assert_eq!(
            format_windows_run_command(exe, false),
            r#""C:\Games\OSF\openspacefix-gui.exe""#
        );
        assert_eq!(
            format_windows_run_command(exe, true),
            r#""C:\Games\OSF\openspacefix-gui.exe" --tray"#
        );
    }

    #[test]
    fn linux_desktop_entry_formats_valid_xdg_autostart() {
        let exe = Path::new("/home/user/bin/openspacefix-gui");
        let normal = format_linux_desktop_entry(exe, false);
        assert!(normal.contains("Type=Application"));
        assert!(normal.contains("Exec=\"/home/user/bin/openspacefix-gui\"\n"));
        assert!(normal.contains("X-GNOME-Autostart-enabled=true"));

        let trayed = format_linux_desktop_entry(exe, true);
        assert!(trayed.contains("Exec=\"/home/user/bin/openspacefix-gui\" --tray\n"));
    }
}
