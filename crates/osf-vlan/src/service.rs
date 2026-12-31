//! Opt-in local privilege helper & Windows Service lifecycle manager for `osf-vlan`.
//!
//! Keeps `openspacefix-gui` and `openspacefix` CLI completely unprivileged:
//! - **Windows:** Optional Windows Service (`OpenSpaceFixVlan`) installed into
//!   `%ProgramFiles%\OpenSpaceFix\service\` with protected Named Pipe IPC.
//! - **Linux:** Optional `CAP_NET_ADMIN` capability on the sibling `osf-vlan` helper
//!   binary (`setcap cap_net_admin+ep`), spawned on demand over stdio IPC (or an
//!   optional `systemd` socket/daemon).

use crate::device::has_tun_privileges;
#[cfg(unix)]
use crate::ipc::LINUX_SYSTEM_SOCKET_PATH;
#[cfg(target_os = "windows")]
use crate::ipc::WINDOWS_PIPE_NAME;
use crate::ipc::{ping_ipc_endpoint, VlanIpcEndpoint, IPC_PROTOCOL_VERSION};
use anyhow::{anyhow, bail, Context, Result};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const WINTUN_VERSION: &str = "0.14.1";
pub const WINTUN_DOWNLOAD_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
/// Dedicated root-owned path for the Linux `CAP_NET_ADMIN` helper binary.
/// Keeping the privileged copy separate from the sibling `osf-vlan` means
/// `cargo build` and in-app self-updates do NOT strip `security.capability`
/// or trigger unnecessary `sudo`/`pkexec` prompts when the service fingerprint
/// (`OSF_VLAN_SERVICE_FINGERPRINT`) has not changed.
pub const LINUX_HELPER_INSTALL_DIR: &str = "/usr/local/lib/openspacefix";
pub const LINUX_HELPER_INSTALL_PATH: &str = "/usr/local/lib/openspacefix/osf-vlan";

pub const WINTUN_ZIP_SHA256: &str =
    "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";
pub const WINTUN_DLL_SHA256_AMD64: &str =
    "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
pub const WINTUN_SIGNER_THUMBPRINT: &str = "DF98E075A012ED8C86FBCF14854B8F9555CB3D45";
#[cfg(target_os = "windows")]
pub(crate) const WINDOWS_SERVICE_DIR_SDDL: &str =
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x001200a9;;;BU)";

/// Deterministic 64-bit FNV-1a fingerprint computed at build time by `build.rs`
/// over the `osf-vlan` service/IPC/TUN/security source files (CRLF-normalized).
/// Automatically changes whenever service code changes and stays identical across
/// unrelated `osf-gui`, `osf-core`, `transfer.rs`, `cdc.rs`, or `userspace_net.rs` edits.
pub const SERVICE_PROTOCOL_VERSION: &str = env!("OSF_VLAN_SERVICE_FINGERPRINT");

pub const WINDOWS_SERVICE_NAME: &str = "OpenSpaceFixVlan";
pub const WINDOWS_SERVICE_DISPLAY_NAME: &str = "OpenSpaceFix Virtual LAN Service";
pub const WINDOWS_SERVICE_DESCRIPTION: &str =
    "Opt-in local TUN/TAP helper service for OpenSpaceFix Virtual LAN (keeps openspacefix-gui unprivileged).";
/// Grants SYSTEM & Builtin Admins full control, and Interactive Users (`IU`) Start (`RP`)
/// + query rights (no Stop `WP`) so `openspacefix-gui` can wake the on-demand service without UAC prompts.
pub const WINDOWS_SERVICE_SDDL: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlanServiceState {
    ElevatedDirect,
    ServiceRunning {
        version: String,
        protocol_version: u32,
        pid: u32,
    },
    /// Windows service is installed with `DEMAND_START` + `IU` start rights and is currently stopped
    /// (zero background process/RAM until woken on-demand by `[START VLAN]`).
    ServiceOnDemandReady,
    ServiceOutdated {
        installed_version: String,
        expected_version: String,
    },
    ServiceInstalledStopped,
    LinuxCapHelperReady {
        binary_path: PathBuf,
    },
    NotInstalled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanServiceStatus {
    pub state: VlanServiceState,
    pub helper_binary: Option<PathBuf>,
    pub wintun_present: bool,
    pub on_demand_enabled: bool,
    pub removable: bool,
    pub detail: String,
}

impl Default for VlanServiceStatus {
    fn default() -> Self {
        Self {
            state: VlanServiceState::NotInstalled,
            helper_binary: None,
            wintun_present: !cfg!(target_os = "windows"),
            on_demand_enabled: false,
            removable: false,
            detail: "Checking service status...".to_string(),
        }
    }
}

impl VlanServiceStatus {
    pub fn can_start_vlan(&self) -> bool {
        matches!(
            self.state,
            VlanServiceState::ElevatedDirect
                | VlanServiceState::ServiceRunning { .. }
                | VlanServiceState::ServiceOnDemandReady
                | VlanServiceState::LinuxCapHelperReady { .. }
        )
    }

    pub fn preferred_ipc_endpoint(&self) -> Option<VlanIpcEndpoint> {
        match &self.state {
            #[cfg(target_os = "windows")]
            VlanServiceState::ServiceRunning { .. } | VlanServiceState::ServiceOnDemandReady => {
                Some(VlanIpcEndpoint::NamedPipe(WINDOWS_PIPE_NAME.to_string()))
            }
            #[cfg(unix)]
            VlanServiceState::ServiceRunning { .. } => Some(VlanIpcEndpoint::UnixSocket(
                PathBuf::from(LINUX_SYSTEM_SOCKET_PATH),
            )),
            VlanServiceState::LinuxCapHelperReady { binary_path } => {
                Some(VlanIpcEndpoint::StdioHelper(binary_path.clone()))
            }
            _ => None,
        }
    }

    pub fn is_removable(&self) -> bool {
        self.removable
    }
}

pub fn windows_service_install_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

        let fallback = PathBuf::from(r"C:\Program Files");
        let mut raw_pwstr: windows_sys::core::PWSTR = std::ptr::null_mut();
        let hr = unsafe {
            SHGetKnownFolderPath(
                &FOLDERID_ProgramFiles,
                0,
                std::ptr::null_mut(),
                &mut raw_pwstr,
            )
        };
        let base = if hr == 0 && !raw_pwstr.is_null() {
            let mut len = 0usize;
            let s = unsafe {
                while *raw_pwstr.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(raw_pwstr, len);
                let out = String::from_utf16_lossy(slice);
                CoTaskMemFree(raw_pwstr as *const std::ffi::c_void);
                out
            };
            let p = PathBuf::from(&s);
            let has_parent = p
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
            if p.is_absolute() && !has_parent {
                p
            } else {
                fallback
            }
        } else {
            if !raw_pwstr.is_null() {
                unsafe {
                    CoTaskMemFree(raw_pwstr as *const std::ffi::c_void);
                }
            }
            fallback
        };
        base.join("OpenSpaceFix").join("service")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from(r"C:\Program Files")
            .join("OpenSpaceFix")
            .join("service")
    }
}

/// Locates the `osf-vlan` helper executable next to the running binary or in trusted system install paths.
pub fn locate_osf_vlan_binary() -> Option<PathBuf> {
    let bin_name = if cfg!(target_os = "windows") {
        "osf-vlan.exe"
    } else {
        "osf-vlan"
    };

    if let Ok(exe) = std::env::current_exe() {
        if exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(bin_name))
        {
            return Some(exe);
        }
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let installed = windows_service_install_dir().join(bin_name);
        if installed.is_file() {
            return Some(installed);
        }
    }

    #[cfg(unix)]
    {
        for candidate in [
            LINUX_HELPER_INSTALL_PATH,
            "/usr/bin/osf-vlan",
            "/usr/local/bin/osf-vlan",
        ] {
            let p = Path::new(candidate);
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        }
    }

    None
}

/// Returns the shared per-user persistent Wintun cache directory on Windows
/// (`%APPDATA%\OpenSpaceFix\wintun`) so extracting a new release archive retains `wintun.dll`.
pub fn shared_wintun_cache_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("OpenSpaceFix").join("wintun"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

pub fn locate_wintun_in(
    bin_path: Option<&Path>,
    current_exe: Option<&Path>,
    cache_dir: Option<&Path>,
    service_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = bin_path {
        if let Some(dir) = p.parent() {
            let cand = dir.join("wintun.dll");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            let cand = dir.join("wintun.dll");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(cache) = cache_dir {
        let cand = cache.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(svc) = service_dir {
        let cand = svc.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn locate_wintun_for_execution_in(
    bin_path: Option<&Path>,
    current_exe: Option<&Path>,
    cache_dir: Option<&Path>,
    service_dir: Option<&Path>,
    elevated: bool,
) -> Option<PathBuf> {
    if !elevated {
        return locate_wintun_in(bin_path, current_exe, cache_dir, service_dir);
    }
    if let Some(svc) = service_dir {
        let cand = svc.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    if let Some(p) = bin_path {
        if let Some(dir) = p.parent() {
            let cand = dir.join("wintun.dll");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            let cand = dir.join("wintun.dll");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    if let Some(cache) = cache_dir {
        let cand = cache.join("wintun.dll");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn locate_wintun_for_execution(elevated: bool) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe().ok();
        let cache = shared_wintun_cache_dir();
        let svc = windows_service_install_dir();
        locate_wintun_for_execution_in(
            None,
            exe.as_deref(),
            cache.as_deref(),
            Some(svc.as_path()),
            elevated,
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = elevated;
        None
    }
}

pub fn locate_wintun_next_to(bin_path: Option<&Path>) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe().ok();
        let cache = shared_wintun_cache_dir();
        let svc = windows_service_install_dir();
        locate_wintun_in(
            bin_path,
            exe.as_deref(),
            cache.as_deref(),
            Some(svc.as_path()),
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = bin_path;
        None
    }
}

/// Parses `getcap <path>` output (both `cap_net_admin=ep` and `cap_net_admin+ep` formats).
pub fn parse_getcap_has_net_admin(output: &str) -> bool {
    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        if let Some(idx) = low.find("cap_net_admin") {
            let tail = &low[idx + "cap_net_admin".len()..];
            // Check for `=ep`, `+ep`, `,cap_...=ep`, or `=eip`
            if tail.contains("=ep")
                || tail.contains("+ep")
                || tail.contains("=eip")
                || tail.contains("+eip")
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn resolve_windows_system_exe(program: &str) -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys32 = sys_root.join("System32");
    let candidate = match program.to_ascii_lowercase().as_str() {
        "sc.exe" | "sc" => sys32.join("sc.exe"),
        "schtasks.exe" | "schtasks" => sys32.join("schtasks.exe"),
        "curl.exe" | "curl" => sys32.join("curl.exe"),
        "cmd.exe" | "cmd" => sys32.join("cmd.exe"),
        "powershell.exe" | "powershell" => sys32
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe"),
        _ => return PathBuf::from(program),
    };
    if candidate.is_file() {
        candidate
    } else {
        PathBuf::from(program)
    }
}

#[cfg(target_os = "windows")]
fn run_hidden_command(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let resolved = resolve_windows_system_exe(program);
    std::process::Command::new(resolved)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

#[cfg(target_os = "windows")]
fn windows_service_installed_via_sc() -> bool {
    run_hidden_command("sc.exe", &["query", WINDOWS_SERVICE_NAME])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn parse_sc_qc_is_demand_start(qc_output: &str) -> bool {
    qc_output.contains("DEMAND_START")
}

pub fn parse_sc_sdshow_allows_iu_start(sdshow_output: &str) -> bool {
    for part in sdshow_output.split('(') {
        if let Some(ace) = part.split(')').next() {
            let fields: Vec<&str> = ace.split(';').collect();
            if fields.len() == 6
                && fields[0].eq_ignore_ascii_case("A")
                && fields[5].eq_ignore_ascii_case("IU")
                && fields[2].contains("RP")
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn windows_service_is_on_demand() -> bool {
    let qc_ok = run_hidden_command("sc.exe", &["qc", WINDOWS_SERVICE_NAME])
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| parse_sc_qc_is_demand_start(&String::from_utf8_lossy(&o.stdout)));
    if !qc_ok {
        return false;
    }
    run_hidden_command("sc.exe", &["sdshow", WINDOWS_SERVICE_NAME])
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| parse_sc_sdshow_allows_iu_start(&String::from_utf8_lossy(&o.stdout)))
}

#[cfg(target_os = "windows")]
pub fn wake_windows_service_unprivileged() -> Result<()> {
    let out = run_hidden_command("sc.exe", &["start", WINDOWS_SERVICE_NAME])?;
    if !out.status.success() {
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !combined.contains("1056") && !combined.contains("already running") {
            bail!(
                "failed to wake service '{}': {}",
                WINDOWS_SERVICE_NAME,
                combined.trim()
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn find_linux_cap_tool(name: &str) -> PathBuf {
    for candidate in [
        format!("/usr/sbin/{name}"),
        format!("/sbin/{name}"),
        format!("/usr/bin/{name}"),
        format!("/bin/{name}"),
    ] {
        let p = PathBuf::from(&candidate);
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(name)
}

#[cfg(target_os = "linux")]
fn linux_binary_has_cap_net_admin(bin_path: &Path) -> bool {
    let getcap = find_linux_cap_tool("getcap");
    std::process::Command::new(getcap)
        .arg(bin_path)
        .output()
        .ok()
        .is_some_and(|out| {
            out.status.success() && parse_getcap_has_net_admin(&String::from_utf8_lossy(&out.stdout))
        })
}

fn ping_blocking(endpoint: &VlanIpcEndpoint, timeout: Duration) -> Result<crate::ipc::IpcPongInfo> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| {
                handle.block_on(ping_ipc_endpoint(endpoint, timeout))
            });
        }
    }
    // Always use a short-lived `current_thread` runtime (0 background worker threads) that drops
    // before returning. On Windows, `mio`'s `NamedPipe` keeps an in-flight read-ahead overlapped
    // `Op` holding `Arc<Inner>` (and the OS pipe `HANDLE`) until IOCP drains its cancellation
    // completion. A long-lived parked `static` runtime never turns IOCP between `block_on` calls,
    // which would keep `\\.\pipe\OpenSpaceFix-VLAN-v1` open forever and prevent the on-demand
    // service from auto-stopping. Dropping the runtime invokes `SelectorInner::drop`, draining
    // IOCP and closing the pipe handle synchronously.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build VLAN IPC ping runtime")?;
    rt.block_on(ping_ipc_endpoint(endpoint, timeout))
}

/// Non-invasive check of the local Virtual LAN privilege & service state.
pub fn detect_service_status() -> VlanServiceStatus {
    let helper_binary = locate_osf_vlan_binary();
    let wintun_present = if cfg!(target_os = "windows") {
        locate_wintun_next_to(helper_binary.as_deref()).is_some()
    } else {
        true
    };

    #[cfg(target_os = "windows")]
    {
        let pipe_ep = VlanIpcEndpoint::NamedPipe(WINDOWS_PIPE_NAME.to_string());
        if let Ok(pong) = ping_blocking(&pipe_ep, Duration::from_millis(450)) {
            if pong.protocol_version != IPC_PROTOCOL_VERSION {
                return VlanServiceStatus {
                    state: VlanServiceState::ServiceOutdated {
                        installed_version: pong.app_version,
                        expected_version: env!("CARGO_PKG_VERSION").to_string(),
                    },
                    helper_binary,
                    wintun_present,
                    on_demand_enabled: false,
                    removable: true,
                    detail: format!(
                        "Service IPC v{} differs from client v{} (update recommended)",
                        pong.protocol_version, IPC_PROTOCOL_VERSION
                    ),
                };
            }
            let on_demand = windows_service_is_on_demand();
            let detail = if on_demand {
                format!(
                    "Service '{}' active (PID {}, auto-stops when idle)",
                    WINDOWS_SERVICE_NAME, pong.pid
                )
            } else {
                format!(
                    "Service '{}' running (PID {}, always-on — switch to on-demand in Config)",
                    WINDOWS_SERVICE_NAME, pong.pid
                )
            };
            return VlanServiceStatus {
                state: VlanServiceState::ServiceRunning {
                    version: pong.app_version,
                    protocol_version: pong.protocol_version,
                    pid: pong.pid,
                },
                helper_binary,
                wintun_present,
                on_demand_enabled: on_demand,
                removable: true,
                detail,
            };
        }

        if windows_service_installed_via_sc() {
            let installed_exe = windows_service_install_dir().join("osf-vlan.exe");
            if installed_service_binary_differs(helper_binary.as_deref(), &installed_exe) {
                return VlanServiceStatus {
                    state: VlanServiceState::ServiceOutdated {
                        installed_version: "installed".to_string(),
                        expected_version: env!("CARGO_PKG_VERSION").to_string(),
                    },
                    helper_binary,
                    wintun_present,
                    on_demand_enabled: windows_service_is_on_demand(),
                    removable: true,
                    detail: "Installed service binary differs from local osf-vlan.exe (update required)"
                        .to_string(),
                };
            }
            if windows_service_is_on_demand() {
                return VlanServiceStatus {
                    state: VlanServiceState::ServiceOnDemandReady,
                    helper_binary,
                    wintun_present,
                    on_demand_enabled: true,
                    removable: true,
                    detail: format!(
                        "On-demand service '{}' ready (idle/stopped until VLAN starts)",
                        WINDOWS_SERVICE_NAME
                    ),
                };
            }
            return VlanServiceStatus {
                state: VlanServiceState::ServiceInstalledStopped,
                helper_binary,
                wintun_present,
                on_demand_enabled: false,
                removable: true,
                detail: format!("Service '{}' is installed but stopped", WINDOWS_SERVICE_NAME),
            };
        }

        let dir_exists = windows_service_install_dir().exists();
        if has_tun_privileges() {
            return VlanServiceStatus {
                state: VlanServiceState::ElevatedDirect,
                helper_binary,
                wintun_present,
                on_demand_enabled: false,
                removable: dir_exists,
                detail: "Running as Administrator (direct TUN access)".to_string(),
            };
        }

        return VlanServiceStatus {
            state: VlanServiceState::NotInstalled,
            helper_binary,
            wintun_present,
            on_demand_enabled: false,
            removable: dir_exists,
            detail: "Unprivileged mode; opt-in service not installed".to_string(),
        };
    }

    #[cfg(target_os = "linux")]
    {
        let sock_path = PathBuf::from(LINUX_SYSTEM_SOCKET_PATH);
        if sock_path.exists() {
            let ep = VlanIpcEndpoint::UnixSocket(sock_path);
            if let Ok(pong) = ping_blocking(&ep, Duration::from_millis(450)) {
                if pong.protocol_version != IPC_PROTOCOL_VERSION {
                    return VlanServiceStatus {
                        state: VlanServiceState::ServiceOutdated {
                            installed_version: pong.app_version,
                            expected_version: env!("CARGO_PKG_VERSION").to_string(),
                        },
                        helper_binary,
                        wintun_present,
                        on_demand_enabled: false,
                        removable: true,
                        detail: format!(
                            "Daemon IPC v{} differs from client v{}",
                            pong.protocol_version, IPC_PROTOCOL_VERSION
                        ),
                    };
                }
                return VlanServiceStatus {
                    state: VlanServiceState::ServiceRunning {
                        version: pong.app_version,
                        protocol_version: pong.protocol_version,
                        pid: pong.pid,
                    },
                    helper_binary,
                    wintun_present,
                    on_demand_enabled: false,
                    removable: true,
                    detail: format!("Daemon socket ready (PID {})", pong.pid),
                };
            }
        }

        let systemd_exists = Path::new("/etc/systemd/system/osf-vlan.service").exists();
        if has_tun_privileges() {
            return VlanServiceStatus {
                state: VlanServiceState::ElevatedDirect,
                helper_binary,
                wintun_present,
                on_demand_enabled: false,
                removable: systemd_exists,
                detail: "Running with root / CAP_NET_ADMIN".to_string(),
            };
        }

        let installed_helper = PathBuf::from(LINUX_HELPER_INSTALL_PATH);
        if installed_helper.is_file() && linux_binary_has_cap_net_admin(&installed_helper) {
            if installed_service_binary_differs(helper_binary.as_deref(), &installed_helper) {
                let installed_version = query_service_version(&installed_helper)
                    .unwrap_or_else(|| "legacy".to_string());
                return VlanServiceStatus {
                    state: VlanServiceState::ServiceOutdated {
                        installed_version,
                        expected_version: SERVICE_PROTOCOL_VERSION.to_string(),
                    },
                    helper_binary,
                    wintun_present,
                    on_demand_enabled: true,
                    removable: true,
                    detail: format!(
                        "CAP_NET_ADMIN helper outdated ({}) — click Update to match this build",
                        installed_helper.display()
                    ),
                };
            }
            return VlanServiceStatus {
                state: VlanServiceState::LinuxCapHelperReady {
                    binary_path: installed_helper.clone(),
                },
                helper_binary: Some(installed_helper.clone()),
                wintun_present,
                on_demand_enabled: true,
                removable: true,
                detail: format!("CAP_NET_ADMIN helper ready ({})", installed_helper.display()),
            };
        }

        if let Some(ref bin) = helper_binary {
            if linux_binary_has_cap_net_admin(bin) {
                return VlanServiceStatus {
                    state: VlanServiceState::LinuxCapHelperReady {
                        binary_path: bin.clone(),
                    },
                    helper_binary: Some(bin.clone()),
                    wintun_present,
                    on_demand_enabled: true,
                    removable: true,
                    detail: format!("CAP_NET_ADMIN helper ready ({})", bin.display()),
                };
            }
        }

        return VlanServiceStatus {
            state: VlanServiceState::NotInstalled,
            helper_binary,
            wintun_present,
            on_demand_enabled: false,
            removable: systemd_exists,
            detail: "Unprivileged mode; CAP_NET_ADMIN helper not configured".to_string(),
        };
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        if has_tun_privileges() {
            VlanServiceStatus {
                state: VlanServiceState::ElevatedDirect,
                helper_binary,
                wintun_present,
                on_demand_enabled: false,
                removable: false,
                detail: "Elevated direct access".to_string(),
            }
        } else {
            VlanServiceStatus {
                state: VlanServiceState::NotInstalled,
                helper_binary,
                wintun_present,
                on_demand_enabled: false,
                removable: false,
                detail: "Unprivileged".to_string(),
            }
        }
    }
}

fn posix_shell_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn standalone_removal_command() -> String {
    #[cfg(target_os = "windows")]
    {
        "sc.exe stop OpenSpaceFixVlan; sc.exe delete OpenSpaceFixVlan; schtasks /Delete /TN OpenSpaceFix-VLAN /F 2>$null; Remove-NetFirewallRule -Group 'OpenSpaceFix' -ErrorAction SilentlyContinue; Remove-Item -Recurse -Force \"$env:ProgramFiles\\OpenSpaceFix\" -ErrorAction SilentlyContinue".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let target = locate_osf_vlan_binary()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "/usr/local/bin/osf-vlan".to_string());
        let target_q = posix_shell_quote(&target);
        let dir_q = posix_shell_quote(LINUX_HELPER_INSTALL_DIR);
        format!(
            "sudo setcap -r {target_q} 2>/dev/null || true; sudo rm -rf {dir_q} 2>/dev/null || true; sudo systemctl disable --now osf-vlan 2>/dev/null || true; sudo rm -f /etc/systemd/system/osf-vlan.service /run/openspacefix/vlan.sock"
        )
    }
}

pub fn manual_linux_install_command(bin: Option<&Path>) -> String {
    let target = bin
        .map(|p| p.display().to_string())
        .or_else(|| locate_osf_vlan_binary().map(|p| p.display().to_string()))
        .unwrap_or_else(|| "./osf-vlan".to_string());
    let target_q = posix_shell_quote(&target);
    let dir_q = posix_shell_quote(LINUX_HELPER_INSTALL_DIR);
    let install_q = posix_shell_quote(LINUX_HELPER_INSTALL_PATH);
    format!(
        "sudo groupadd --system osf-vlan 2>/dev/null || true; sudo usermod -aG osf-vlan \"$USER\"; sudo install -d -m 0750 -o root -g osf-vlan {dir_q} && sudo install -m 0750 -o root -g osf-vlan {target_q} {install_q} && sudo setcap cap_net_admin+ep {install_q}"
    )
}

// ---------------------------------------------------------------------------
// Windows Service Runtime (SCM) & Install/Uninstall
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HeadlessServiceConfig {
    pub config_files: Vec<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub allow_insecure_signaling: bool,
    pub allow_ipc_split_tunnel: bool,
}

#[cfg(target_os = "windows")]
static SCM_STATUS_HANDLE: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
#[cfg(target_os = "windows")]
static SCM_SHUTDOWN: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();
#[cfg(target_os = "windows")]
static SCM_HEADLESS_CONFIG: std::sync::OnceLock<Option<HeadlessServiceConfig>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
fn report_scm_status(current_state: u32, win32_exit_code: u32, wait_hint_ms: u32) {
    use windows_sys::Win32::System::Services::{
        SetServiceStatus, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_WIN32_OWN_PROCESS,
    };
    let handle = SCM_STATUS_HANDLE.load(std::sync::atomic::Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    if handle.is_null() {
        return;
    }
    let controls_accepted = if current_state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let check_point = if current_state == SERVICE_START_PENDING {
        1
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: check_point,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn scm_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut std::ffi::c_void,
    _context: *mut std::ffi::c_void,
) -> u32 {
    use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, NO_ERROR};
    use windows_sys::Win32::System::Services::{
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
        SERVICE_STOP_PENDING,
    };

    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report_scm_status(SERVICE_STOP_PENDING, 0, 5000);
            if let Some(sd) = SCM_SHUTDOWN.get() {
                sd.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn scm_service_main(_argc: u32, _argv: *mut *mut u16) {
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
        SERVICE_STOP_PENDING,
    };

    let svc_name: Vec<u16> = WINDOWS_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = RegisterServiceCtrlHandlerExW(svc_name.as_ptr(), Some(scm_ctrl_handler), std::ptr::null_mut());
    if handle.is_null() {
        return;
    }
    SCM_STATUS_HANDLE.store(handle as isize, std::sync::atomic::Ordering::SeqCst);
    report_scm_status(SERVICE_START_PENDING, 0, 3000);

    let shutdown = SCM_SHUTDOWN
        .get_or_init(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)))
        .clone();
    shutdown.store(false, std::sync::atomic::Ordering::Relaxed);

    let exit_code = match tokio::runtime::Runtime::new() {
        Ok(rt) => {
            report_scm_status(SERVICE_RUNNING, 0, 0);
            let run_res = if let Some(Some(hcfg)) = SCM_HEADLESS_CONFIG.get() {
                if !hcfg.config_files.is_empty() || hcfg.config_dir.is_some() {
                    let source = crate::daemon::DaemonConfigSource::Paths {
                        config_files: hcfg.config_files.clone(),
                        config_dir: hcfg.config_dir.clone(),
                    };
                    rt.block_on(crate::daemon::run_headless_daemon(
                        source,
                        hcfg.allow_insecure_signaling,
                        shutdown,
                        None,
                    ))
                } else {
                    let idle_cfg = crate::ipc::IdleShutdownConfig {
                        startup_grace: Duration::from_secs(15),
                        post_activity_idle: Duration::from_secs(5),
                    };
                    let policy = crate::ipc::IpcServerPolicy {
                        allow_split_tunnel_routes: hcfg.allow_ipc_split_tunnel,
                    };
                    rt.block_on(crate::ipc::run_windows_named_pipe_server_with_policy(
                        WINDOWS_PIPE_NAME,
                        shutdown,
                        Some(idle_cfg),
                        policy,
                    ))
                }
            } else {
                let idle_cfg = crate::ipc::IdleShutdownConfig {
                    startup_grace: Duration::from_secs(15),
                    post_activity_idle: Duration::from_secs(5),
                };
                rt.block_on(crate::ipc::run_windows_named_pipe_server_with_policy(
                    WINDOWS_PIPE_NAME,
                    shutdown,
                    Some(idle_cfg),
                    crate::ipc::IpcServerPolicy::default(),
                ))
            };
            match run_res {
                Ok(()) => 0,
                Err(_) => 1,
            }
        }
        Err(_) => 1,
    };

    report_scm_status(SERVICE_STOP_PENDING, 0, 2000);
    report_scm_status(SERVICE_STOPPED, exit_code, 0);
}

#[cfg(target_os = "windows")]
pub fn run_windows_service_with_headless(headless: Option<HeadlessServiceConfig>) -> Result<()> {
    let _ = SCM_HEADLESS_CONFIG.set(headless);
    use windows_sys::Win32::System::Services::{StartServiceCtrlDispatcherW, SERVICE_TABLE_ENTRYW};
    let mut svc_name: Vec<u16> = WINDOWS_SERVICE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: svc_name.as_mut_ptr(),
            lpServiceProc: Some(scm_service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(anyhow!(
            "StartServiceCtrlDispatcherW failed ({}); `--service` must be started by Windows SCM. Use `--daemon` to run interactively.",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn run_windows_service() -> Result<()> {
    run_windows_service_with_headless(None)
}

#[cfg(not(target_os = "windows"))]
pub fn run_windows_service_with_headless(_headless: Option<HeadlessServiceConfig>) -> Result<()> {
    bail!("`--service` is only supported on Windows (use `--daemon` or `systemd` on Linux)")
}

#[cfg(not(target_os = "windows"))]
pub fn run_windows_service() -> Result<()> {
    run_windows_service_with_headless(None)
}

#[cfg(target_os = "windows")]
fn wait_for_service_stopped(timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        if let Ok(out) = run_hidden_command("sc.exe", &["query", WINDOWS_SERVICE_NAME]) {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if !out.status.success() || stdout.contains("STOPPED") {
                return;
            }
        } else {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

pub fn build_sc_service_args(verb: &str, exe_path: &Path) -> Vec<String> {
    vec![
        verb.to_string(),
        WINDOWS_SERVICE_NAME.to_string(),
        "binPath=".to_string(),
        format!("\"{}\" --service", exe_path.display()),
        "start=".to_string(),
        "demand".to_string(),
        "DisplayName=".to_string(),
        WINDOWS_SERVICE_DISPLAY_NAME.to_string(),
    ]
}

#[cfg(target_os = "windows")]
fn read_non_symlink_file_bytes(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to read symlinked file {}", path.display());
    }
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len().min(64 * 1024 * 1024) as usize);
    f.read_to_end(&mut buf)
        .with_context(|| format!("failed to read {}", path.display()))?;
    Ok(buf)
}

#[cfg(target_os = "windows")]
fn lock_down_windows_service_dir_dacl(path: &Path) -> Result<()> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        ACL, PSECURITY_DESCRIPTOR,
    };

    let sddl_w: Vec<u16> = WINDOWS_SERVICE_DIR_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        bail!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed for service dir SDDL: {}",
            std::io::Error::last_os_error()
        );
    }
    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let mut dacl_present: i32 = 0;
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted: i32 = 0;
    let got_dacl = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
    };
    if got_dacl == 0 || dacl_present == 0 || p_dacl.is_null() {
        bail!("failed to extract DACL from WINDOWS_SERVICE_DIR_SDDL");
    }

    let mut path_w: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_dacl,
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        bail!(
            "SetNamedSecurityInfoW failed locking down {} (win32 error {rc})",
            path.display()
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn verify_authenticode_windows(path: &Path, expected_thumbprint: Option<&str>) -> Result<bool> {
    let mut cmd = std::process::Command::new(resolve_windows_system_exe("powershell.exe"));
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = cmd
        .env("OSF_VERIFY_PATH", path)
        .env("OSF_EXPECT_THUMBPRINT", expected_thumbprint.unwrap_or(""))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "$sig = Get-AuthenticodeSignature -LiteralPath $env:OSF_VERIFY_PATH; if ($sig.Status -ne 'Valid') { exit 2 }; if ($env:OSF_EXPECT_THUMBPRINT -and ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $env:OSF_EXPECT_THUMBPRINT)) { exit 3 }; exit 0",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("failed to run Authenticode verification")?;
    Ok(out.status.success())
}

#[cfg(target_os = "windows")]
pub(crate) fn verify_wintun_authenticode_strict(path: &Path) -> bool {
    verify_authenticode_windows(path, Some(WINTUN_SIGNER_THUMBPRINT)).unwrap_or(false)
}

#[cfg(target_os = "windows")]
pub fn install_windows_service_elevated_self(
    source_dir: Option<&Path>,
    wintun_path: Option<&Path>,
    expected_sha256: Option<&str>,
    allow_unsigned: bool,
) -> Result<()> {
    if !has_tun_privileges() {
        bail!("Administrator privileges are required to install the Windows service");
    }

    let src_exe = if let Some(dir) = source_dir {
        let p = dir.join("osf-vlan.exe");
        if !p.is_file() {
            bail!("osf-vlan.exe not found in {}", dir.display());
        }
        p
    } else {
        locate_osf_vlan_binary()
            .ok_or_else(|| anyhow!("could not locate osf-vlan.exe next to executable"))?
    };

    let src_wintun = wintun_path
        .filter(|p| p.is_file())
        .map(Path::to_path_buf)
        .or_else(|| locate_wintun_next_to(Some(&src_exe)))
        .ok_or_else(|| {
            anyhow!(
                "wintun.dll not found next to {} or in shared cache (required for Windows TUN adapter)",
                src_exe.display()
            )
        })?;

    if windows_service_installed_via_sc() {
        let _ = run_hidden_command("sc.exe", &["stop", WINDOWS_SERVICE_NAME]);
        wait_for_service_stopped(Duration::from_secs(6));
    }

    let dst_dir = windows_service_install_dir();
    std::fs::create_dir_all(&dst_dir)
        .with_context(|| format!("failed to create {}", dst_dir.display()))?;
    if let Some(parent) = dst_dir.parent() {
        if std::fs::symlink_metadata(parent)?.file_type().is_symlink() {
            bail!(
                "refusing to install service under symlinked directory {}",
                parent.display()
            );
        }
        lock_down_windows_service_dir_dacl(parent)?;
    }
    if std::fs::symlink_metadata(&dst_dir)?.file_type().is_symlink() {
        bail!(
            "refusing to install service into symlinked directory {}",
            dst_dir.display()
        );
    }
    lock_down_windows_service_dir_dacl(&dst_dir)?;
    let dst_exe = dst_dir.join("osf-vlan.exe");
    let dst_wintun = dst_dir.join("wintun.dll");

    let same_exe = std::fs::canonicalize(&src_exe).ok() == std::fs::canonicalize(&dst_exe).ok();
    if !same_exe {
        // Read bytes once from an open non-symlink handle to eliminate TOCTOU swap risk.
        let exe_bytes = read_non_symlink_file_bytes(&src_exe)?;
        let stage_exe = dst_dir.join("osf-vlan.exe.staging");
        std::fs::write(&stage_exe, &exe_bytes).with_context(|| {
            format!("failed to stage {} -> {}", src_exe.display(), stage_exe.display())
        })?;
        let hash_ok = expected_sha256.is_some_and(|exp| verify_sha256_bytes(&exe_bytes, exp).is_ok());
        let sig_ok = if hash_ok {
            true
        } else {
            verify_authenticode_windows(&stage_exe, None).unwrap_or(false)
        };
        if !hash_ok && !sig_ok && !allow_unsigned {
            let _ = std::fs::remove_file(&stage_exe);
            bail!(
                "refusing to install unverified osf-vlan.exe (not Authenticode-signed and no matching --expected-sha256); pass --allow-unsigned for unsigned dev builds"
            );
        }
        if dst_exe.exists() {
            let _ = std::fs::remove_file(&dst_exe);
        }
        std::fs::rename(&stage_exe, &dst_exe).map_err(|e| {
            let _ = std::fs::remove_file(&stage_exe);
            anyhow!("failed to finalize {}: {e}", dst_exe.display())
        })?;
    }

    let same_wintun =
        std::fs::canonicalize(&src_wintun).ok() == std::fs::canonicalize(&dst_wintun).ok();
    if !same_wintun {
        let wt_bytes = read_non_symlink_file_bytes(&src_wintun)?;
        let stage_wt = dst_dir.join("wintun.dll.staging");
        std::fs::write(&stage_wt, &wt_bytes).with_context(|| {
            format!("failed to stage {} -> {}", src_wintun.display(), stage_wt.display())
        })?;
        #[cfg(target_arch = "x86_64")]
        if let Err(e) = verify_sha256_bytes(&wt_bytes, WINTUN_DLL_SHA256_AMD64) {
            let _ = std::fs::remove_file(&stage_wt);
            bail!("refusing to install wintun.dll: pinned amd64 SHA-256 mismatch ({e})");
        }
        let wt_sig_ok =
            verify_authenticode_windows(&stage_wt, Some(WINTUN_SIGNER_THUMBPRINT)).unwrap_or(false);
        if !wt_sig_ok {
            let _ = std::fs::remove_file(&stage_wt);
            bail!("refusing to install wintun.dll: invalid or untrusted Authenticode signer thumbprint");
        }
        if dst_wintun.exists() {
            let _ = std::fs::remove_file(&dst_wintun);
        }
        std::fs::rename(&stage_wt, &dst_wintun).map_err(|e| {
            let _ = std::fs::remove_file(&stage_wt);
            anyhow!("failed to finalize {}: {e}", dst_wintun.display())
        })?;
    }

    let already_exists = windows_service_installed_via_sc();
    let sc_args = build_sc_service_args(if already_exists { "config" } else { "create" }, &dst_exe);
    let sc_arg_refs: Vec<&str> = sc_args.iter().map(String::as_str).collect();
    let sc_res = run_hidden_command("sc.exe", &sc_arg_refs)?;
    if !sc_res.status.success() {
        let stderr = String::from_utf8_lossy(&sc_res.stderr);
        let stdout = String::from_utf8_lossy(&sc_res.stdout);
        bail!("sc.exe failed: {} {}", stdout.trim(), stderr.trim());
    }

    let _ = run_hidden_command(
        "sc.exe",
        &[
            "description",
            WINDOWS_SERVICE_NAME,
            WINDOWS_SERVICE_DESCRIPTION,
        ],
    );

    let sd_res = run_hidden_command(
        "sc.exe",
        &["sdset", WINDOWS_SERVICE_NAME, WINDOWS_SERVICE_SDDL],
    )?;
    if !sd_res.status.success() {
        let stderr = String::from_utf8_lossy(&sd_res.stderr);
        let stdout = String::from_utf8_lossy(&sd_res.stdout);
        bail!(
            "sc.exe sdset failed: {} {}",
            stdout.trim(),
            stderr.trim()
        );
    }

    // Smoke-test startup & Named Pipe health, then stop cleanly so nothing stays running idle.
    start_windows_service_elevated_self()?;
    let _ = run_hidden_command("sc.exe", &["stop", WINDOWS_SERVICE_NAME]);
    wait_for_service_stopped(Duration::from_secs(6));
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn start_windows_service_elevated_self() -> Result<()> {
    if !has_tun_privileges() {
        bail!("Administrator privileges are required to start the Windows service");
    }
    let out = run_hidden_command("sc.exe", &["start", WINDOWS_SERVICE_NAME])?;
    if !out.status.success() {
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        // 1056 = service is already running
        if !combined.contains("1056") && !combined.contains("already running") {
            bail!("failed to start {}: {}", WINDOWS_SERVICE_NAME, combined.trim());
        }
    }

    let ep = VlanIpcEndpoint::NamedPipe(WINDOWS_PIPE_NAME.to_string());
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        if ping_blocking(&ep, Duration::from_millis(400)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    bail!("Windows service started but Named Pipe did not respond within 6s")
}

#[cfg(target_os = "windows")]
pub fn uninstall_windows_service_elevated_self() -> Result<()> {
    if !has_tun_privileges() {
        bail!("Administrator privileges are required to uninstall the Windows service");
    }

    if windows_service_installed_via_sc() {
        let _ = run_hidden_command("sc.exe", &["stop", WINDOWS_SERVICE_NAME]);
        wait_for_service_stopped(Duration::from_secs(6));
        let del = run_hidden_command("sc.exe", &["delete", WINDOWS_SERVICE_NAME])?;
        if !del.status.success() {
            let combined = format!(
                "{} {}",
                String::from_utf8_lossy(&del.stdout),
                String::from_utf8_lossy(&del.stderr)
            );
            if !combined.contains("1060") {
                bail!("sc.exe delete failed: {}", combined.trim());
            }
        }
    }

    let _ = run_hidden_command("schtasks", &["/Delete", "/TN", "OpenSpaceFix-VLAN", "/F"]);
    let _ = run_hidden_command(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            "Remove-NetFirewallRule -Group 'OpenSpaceFix' -ErrorAction SilentlyContinue",
        ],
    );

    let svc_dir = windows_service_install_dir();
    if svc_dir.exists() {
        let running_from_svc_dir = std::env::current_exe()
            .ok()
            .and_then(|e| std::fs::canonicalize(e).ok())
            .zip(std::fs::canonicalize(&svc_dir).ok())
            .is_some_and(|(exe, dir)| exe.starts_with(dir));
        if running_from_svc_dir || std::fs::remove_dir_all(&svc_dir).is_err() {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let ps_exe = resolve_windows_system_exe("powershell.exe");
            let _ = std::process::Command::new(ps_exe)
                .env("OSF_CLEANUP_DIR", &svc_dir)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    "Start-Sleep -Seconds 2; if ($env:OSF_CLEANUP_DIR) { Remove-Item -LiteralPath $env:OSF_CLEANUP_DIR -Recurse -Force -ErrorAction SilentlyContinue }",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        } else if let Some(parent) = svc_dir.parent() {
            let _ = std::fs::remove_dir(parent);
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn invoke_elevated_osf_vlan(args: &[&str]) -> Result<()> {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let bin = locate_osf_vlan_binary()
        .ok_or_else(|| anyhow!("osf-vlan.exe not found next to executable"))?;
    let mut quoted_args: Vec<String> = args
        .iter()
        .map(|a| {
            if a.contains(' ') || a.contains('"') {
                format!("\"{}\"", a.replace('"', "\\\""))
            } else {
                (*a).to_string()
            }
        })
        .collect();
    if args.contains(&"--install-service") {
        if let Some(dir) = bin.parent() {
            let trimmed_dir = dir.to_string_lossy().trim_end_matches('\\').to_string();
            quoted_args.push("--source-dir".to_string());
            quoted_args.push(format!("\"{trimmed_dir}\""));
        }
        if let Some(wt) = locate_wintun_next_to(Some(&bin)) {
            let wt_str = wt.to_string_lossy().trim_end_matches('\\').to_string();
            quoted_args.push("--wintun-path".to_string());
            quoted_args.push(format!("\"{wt_str}\""));
        }
        if let Some(digest) = file_sha256_bytes(&bin) {
            quoted_args.push("--expected-sha256".to_string());
            quoted_args.push(hex::encode(digest));
        }
    }
    let params = quoted_args.join(" ");

    let verb_w: Vec<u16> = "runas\0".encode_utf16().collect();
    let file_w: Vec<u16> = format!("{}\0", bin.display()).encode_utf16().collect();
    let params_w: Vec<u16> = format!("{params}\0").encode_utf16().collect();

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb_w.as_ptr();
    sei.lpFile = file_w.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = SW_HIDE as i32;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("UAC elevation was cancelled by user");
        }
        return Err(anyhow!("failed to launch elevated osf-vlan.exe: {err}"));
    }

    if !sei.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
            let mut exit_code: u32 = 1;
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            let _ = CloseHandle(sei.hProcess);
            if exit_code != 0 {
                bail!("elevated osf-vlan.exe exited with code {exit_code}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Linux CAP_NET_ADMIN Helper & Systemd Cleanup
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub fn install_linux_cap_helper(use_pkexec: bool) -> Result<PathBuf> {
    let src = locate_osf_vlan_binary()
        .ok_or_else(|| anyhow!("osf-vlan binary not found next to executable or in trusted system paths"))?;
    let setcap = find_linux_cap_tool("setcap");
    let getcap = find_linux_cap_tool("getcap");
    let src_str = src.to_string_lossy().into_owned();
    let setcap_str = setcap.to_string_lossy().into_owned();
    let getcap_str = getcap.to_string_lossy().into_owned();
    let dst = PathBuf::from(LINUX_HELPER_INSTALL_PATH);

    // Run getcap verification INSIDE the elevated script because the directory and binary
    // are intentionally restricted to 0750 root:osf-vlan; newly added group membership via
    // `usermod -aG osf-vlan` does not apply to the already-running unprivileged parent process
    // until re-login (or `newgrp osf-vlan`).
    const INSTALL_SCRIPT: &str = r#"set -e
src="$1"
dst="$2"
setcap_bin="$3"
getcap_bin="$4"
dst_dir="$(dirname "$dst")"
groupadd --system osf-vlan 2>/dev/null || getent group osf-vlan >/dev/null
install -d -m 0750 -o root -g osf-vlan "$dst_dir"
install -m 0750 -o root -g osf-vlan "$src" "$dst"
"$setcap_bin" cap_net_admin+ep "$dst"
"$setcap_bin" -r "$src" 2>/dev/null || true
cap_out="$("$getcap_bin" "$dst")"
case "$cap_out" in
    *cap_net_admin=ep*|*cap_net_admin+ep*|*cap_net_admin=eip*|*cap_net_admin+eip*) ;;
    *) echo "getcap did not report cap_net_admin on $dst: $cap_out" >&2; exit 1 ;;
esac
invoking_user="${SUDO_USER:-}"
if [ -z "$invoking_user" ] && [ -n "${PKEXEC_UID:-}" ] && [ "$PKEXEC_UID" != "0" ]; then
    invoking_user="$(id -nu "$PKEXEC_UID" 2>/dev/null || true)"
fi
if [ -n "$invoking_user" ] && [ "$invoking_user" != "root" ]; then
    usermod -aG osf-vlan "$invoking_user" 2>/dev/null || true
fi"#;

    let sh_args = [
        "-c",
        INSTALL_SCRIPT,
        "_",
        &src_str,
        LINUX_HELPER_INSTALL_PATH,
        &setcap_str,
        &getcap_str,
    ];

    let out = if unsafe { libc_geteuid() == 0 } {
        std::process::Command::new("sh")
            .args(sh_args)
            .output()
            .context("failed to install Linux CAP_NET_ADMIN helper")?
    } else if use_pkexec {
        std::process::Command::new("pkexec")
            .arg("sh")
            .args(sh_args)
            .output()
            .with_context(|| {
                format!(
                    "failed to invoke pkexec (run `{}` manually)",
                    manual_linux_install_command(Some(&src))
                )
            })?
    } else {
        let status = std::process::Command::new("sudo")
            .arg("sh")
            .args(sh_args)
            .status()
            .context("failed to invoke sudo")?;
        if !status.success() {
            bail!("sudo helper install failed with status {status}");
        }
        if !linux_binary_has_cap_net_admin(&dst) {
            eprintln!(
                "Note: helper installed at {} with cap_net_admin+ep (0750 root:osf-vlan). Reboot your machine (or run `sudo loginctl terminate-user \"$USER\"` / `newgrp osf-vlan` in a terminal) so your session picks up the osf-vlan group.",
                dst.display()
            );
        }
        return Ok(dst);
    };

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("failed to install CAP_NET_ADMIN helper: {}", stderr.trim());
    }
    Ok(dst)
}

#[cfg(target_os = "linux")]
pub fn uninstall_linux_helper(use_pkexec: bool) -> Result<()> {
    let setcap = find_linux_cap_tool("setcap");
    let setcap_str = setcap.to_string_lossy().into_owned();

    let mut targets: Vec<PathBuf> = Vec::new();
    if let Some(bin) = locate_osf_vlan_binary() {
        targets.push(bin);
    }
    let usr_local = PathBuf::from("/usr/local/bin/osf-vlan");
    if usr_local.is_file() && !targets.contains(&usr_local) {
        targets.push(usr_local);
    }

    let has_systemd = Path::new("/etc/systemd/system/osf-vlan.service").exists();
    let has_helper_dir = Path::new(LINUX_HELPER_INSTALL_DIR).exists();
    if targets.is_empty() && !has_systemd && !has_helper_dir {
        return Ok(());
    }
    const UNINSTALL_SCRIPT: &str = r#"setcap_bin="$1"
has_systemd="$2"
helper_dir="$3"
shift 3
for target in "$@"; do
    "$setcap_bin" -r "$target" 2>/dev/null || true
done
rm -rf "$helper_dir" 2>/dev/null || true
if [ "$has_systemd" = "1" ]; then
    systemctl disable --now osf-vlan 2>/dev/null || true
    rm -f /etc/systemd/system/osf-vlan.service /run/openspacefix/vlan.sock
    systemctl daemon-reload 2>/dev/null || true
fi"#;
    let has_systemd_flag = if has_systemd { "1" } else { "0" };
    let mut sh_args: Vec<String> = Vec::with_capacity(5 + targets.len());
    sh_args.push("-c".to_string());
    sh_args.push(UNINSTALL_SCRIPT.to_string());
    sh_args.push("_".to_string());
    sh_args.push(setcap_str);
    sh_args.push(has_systemd_flag.to_string());
    sh_args.push(LINUX_HELPER_INSTALL_DIR.to_string());
    for t in &targets {
        sh_args.push(t.to_string_lossy().into_owned());
    }

    if unsafe { libc_geteuid() == 0 } {
        let status = std::process::Command::new("sh")
            .args(&sh_args)
            .status()?;
        if !status.success() {
            bail!("cleanup command exited with {status}");
        }
    } else if use_pkexec {
        let out = std::process::Command::new("pkexec")
            .arg("sh")
            .args(&sh_args)
            .output()
            .context("failed to invoke pkexec for cleanup")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            bail!("cleanup cancelled or failed: {}", stderr.trim());
        }
    } else {
        let status = std::process::Command::new("sudo")
            .arg("sh")
            .args(&sh_args)
            .status()
            .context("failed to invoke sudo for cleanup")?;
        if !status.success() {
            bail!("sudo cleanup exited with {status}");
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
unsafe fn libc_geteuid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    geteuid()
}

pub fn install_service_interactive(use_gui_elevation: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let _ = use_gui_elevation;
        if has_tun_privileges() {
            install_windows_service_elevated_self(None, None, None, true)
        } else {
            invoke_elevated_osf_vlan(&["--install-service"])
        }
    }
    #[cfg(target_os = "linux")]
    {
        install_linux_cap_helper(use_gui_elevation).map(|_| ())
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = use_gui_elevation;
        bail!("Service helper installation is only supported on Windows and Linux")
    }
}

pub fn start_service_interactive(use_gui_elevation: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let _ = use_gui_elevation;
        if wake_windows_service_unprivileged().is_ok() {
            let ep = VlanIpcEndpoint::NamedPipe(WINDOWS_PIPE_NAME.to_string());
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if ping_blocking(&ep, Duration::from_millis(400)).is_ok() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(120));
            }
        }
        if has_tun_privileges() {
            start_windows_service_elevated_self()
        } else {
            invoke_elevated_osf_vlan(&["--start-service"])
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = use_gui_elevation;
        Ok(())
    }
}

pub fn uninstall_service_interactive(use_gui_elevation: bool) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        let _ = use_gui_elevation;
        if has_tun_privileges() {
            uninstall_windows_service_elevated_self()
        } else {
            invoke_elevated_osf_vlan(&["--uninstall-service"])
        }
    }
    #[cfg(target_os = "linux")]
    {
        uninstall_linux_helper(use_gui_elevation)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = use_gui_elevation;
        Ok(())
    }
}

pub fn wintun_arch_subdir() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "amd64"
    } else if cfg!(target_arch = "aarch64") {
        "arm64"
    } else if cfg!(target_arch = "x86") {
        "x86"
    } else {
        "amd64"
    }
}

#[cfg(any(target_os = "windows", target_os = "linux", test))]
fn file_sha256_bytes(path: &Path) -> Option<[u8; 32]> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hasher.finalize().into())
}

#[cfg(any(target_os = "windows", target_os = "linux", test))]
fn query_service_version(exe: &Path) -> Option<String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--service-version");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() || text.len() > 64 {
        return None;
    }
    Some(text)
}

#[cfg(any(target_os = "windows", target_os = "linux", test))]
fn installed_service_binary_differs(helper_binary: Option<&Path>, installed_exe: &Path) -> bool {
    let Some(helper) = helper_binary else {
        return false;
    };
    if !helper.is_file() || !installed_exe.is_file() {
        return false;
    }
    let same_path = match (std::fs::canonicalize(helper), std::fs::canonicalize(installed_exe)) {
        (Ok(a), Ok(b)) => a == b,
        _ => helper == installed_exe,
    };
    if same_path {
        return false;
    }
    match (query_service_version(helper), query_service_version(installed_exe)) {
        (Some(helper_ver), Some(installed_ver)) => helper_ver != installed_ver,
        (Some(_), None) => true,
        _ => match (file_sha256_bytes(helper), file_sha256_bytes(installed_exe)) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        },
    }
}

pub fn verify_sha256_bytes(data: &[u8], expected_hex: &str) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        bail!(
            "SHA-256 mismatch: expected {}, got {}",
            expected_hex.trim(),
            actual
        );
    }
    Ok(actual)
}

pub fn preferred_wintun_download_dir_with_cache(
    helper_binary: Option<&Path>,
    current_exe: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<PathBuf> {
    if let Some(cache) = cache_dir {
        if !cache.as_os_str().is_empty() {
            return Ok(cache.to_path_buf());
        }
    }
    let service_dir = windows_service_install_dir();
    if let Some(helper) = helper_binary {
        if let Some(parent) = helper.parent() {
            let is_service_dir = parent
                .to_string_lossy()
                .eq_ignore_ascii_case(&service_dir.to_string_lossy());
            if !is_service_dir && !parent.as_os_str().is_empty() {
                return Ok(parent.to_path_buf());
            }
        }
    }
    if let Some(exe) = current_exe {
        if let Some(parent) = exe.parent() {
            if !parent.as_os_str().is_empty() {
                return Ok(parent.to_path_buf());
            }
        }
    }
    bail!("could not determine destination folder for wintun.dll")
}

pub fn preferred_wintun_download_dir(
    helper_binary: Option<&Path>,
    current_exe: Option<&Path>,
) -> Result<PathBuf> {
    let cache = shared_wintun_cache_dir();
    preferred_wintun_download_dir_with_cache(helper_binary, current_exe, cache.as_deref())
}

/// Downloads the official Wintun zip archive, verifies its SHA-256 checksum,
/// extracts the architecture-matched `wintun.dll`, and writes it beside
/// `osf-vlan.exe` / `openspacefix-gui.exe`.
pub fn download_wintun_dll() -> Result<PathBuf> {
    #[cfg(not(target_os = "windows"))]
    {
        bail!("wintun.dll is only required on Windows")
    }
    #[cfg(target_os = "windows")]
    {
        let helper = locate_osf_vlan_binary();
        let exe = std::env::current_exe().ok();
        let dest_dir = preferred_wintun_download_dir(helper.as_deref(), exe.as_deref())?;

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_dir = std::env::temp_dir().join(format!(
            "osf_wintun_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("create temp directory {}", tmp_dir.display()))?;

        let res = (|| -> Result<PathBuf> {
            let zip_path = tmp_dir.join("wintun.zip");
            let zip_str = zip_path.to_string_lossy().to_string();

            let curl_ok = run_hidden_command(
                "curl.exe",
                &[
                    "-q",
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "60",
                    "-o",
                    &zip_str,
                    WINTUN_DOWNLOAD_URL,
                ],
            )
            .map(|out| out.status.success())
            .unwrap_or(false);

            if !curl_ok {
                let ps_dl = format!(
                    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -UseBasicParsing -Uri '{}' -OutFile '{}'",
                    WINTUN_DOWNLOAD_URL.replace('\'', "''"),
                    zip_str.replace('\'', "''"),
                );
                let out = run_hidden_command(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", &ps_dl],
                )
                .context("failed to download wintun archive via curl.exe or powershell")?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    bail!(
                        "failed to download {}: {}",
                        WINTUN_DOWNLOAD_URL,
                        stderr.trim()
                    );
                }
            }

            let zip_bytes = std::fs::read(&zip_path)
                .with_context(|| format!("read downloaded {}", zip_path.display()))?;
            verify_sha256_bytes(&zip_bytes, WINTUN_ZIP_SHA256)
                .context("wintun archive verification failed")?;

            let extract_dir = tmp_dir.join("extracted");
            std::fs::create_dir_all(&extract_dir)?;
            let ps_extract = format!(
                "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                zip_str.replace('\'', "''"),
                extract_dir.to_string_lossy().replace('\'', "''"),
            );
            let out = run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", &ps_extract],
            )
            .context("failed to extract wintun archive")?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                bail!("Expand-Archive failed: {}", stderr.trim());
            }

            let arch = wintun_arch_subdir();
            let src_dll = extract_dir
                .join("wintun")
                .join("bin")
                .join(arch)
                .join("wintun.dll");
            if !src_dll.is_file() {
                bail!(
                    "expected wintun.dll for arch '{arch}' missing in archive at {}",
                    src_dll.display()
                );
            }
            if std::fs::symlink_metadata(&src_dll)?.file_type().is_symlink() {
                bail!(
                    "refusing to copy symlinked wintun.dll from {}",
                    src_dll.display()
                );
            }

            std::fs::create_dir_all(&dest_dir)
                .with_context(|| format!("create destination directory {}", dest_dir.display()))?;
            if std::fs::symlink_metadata(&dest_dir)?.file_type().is_symlink() {
                bail!(
                    "refusing to write wintun.dll into symlinked directory {}",
                    dest_dir.display()
                );
            }
            let tmp_dll = dest_dir.join("wintun.dll.osf_tmp");
            let dest_dll = dest_dir.join("wintun.dll");
            std::fs::copy(&src_dll, &tmp_dll).with_context(|| {
                format!(
                    "failed to write {} into {} (folder may require write permission)",
                    tmp_dll.display(),
                    dest_dir.display()
                )
            })?;
            if dest_dll.exists() {
                let _ = std::fs::remove_file(&dest_dll);
            }
            if let Err(e) = std::fs::rename(&tmp_dll, &dest_dll) {
                let _ = std::fs::remove_file(&tmp_dll);
                return Err(e).with_context(|| format!("finalize {}", dest_dll.display()));
            }
            Ok(dest_dll)
        })();

        let _ = std::fs::remove_dir_all(&tmp_dir);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn getcap_parser_handles_both_setcap_formats() {
        assert!(parse_getcap_has_net_admin(
            "/usr/local/bin/osf-vlan cap_net_admin=ep"
        ));
        assert!(parse_getcap_has_net_admin(
            "./osf-vlan = cap_net_admin+ep"
        ));
        assert!(parse_getcap_has_net_admin(
            "/home/user/osf-vlan cap_net_bind_service,cap_net_admin=ep"
        ));
        assert!(!parse_getcap_has_net_admin(
            "/usr/local/bin/osf-vlan cap_net_raw=ep"
        ));
        assert!(!parse_getcap_has_net_admin(""));
    }

    #[test]
    fn standalone_removal_command_contains_expected_cleanup() {
        let cmd = standalone_removal_command();
        #[cfg(target_os = "windows")]
        {
            assert!(cmd.contains("OpenSpaceFixVlan"));
            assert!(cmd.contains("Remove-NetFirewallRule"));
            assert!(!cmd.starts_with("powershell -Command"));
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert!(cmd.contains("setcap -r"));
            assert!(cmd.contains("osf-vlan"));
        }
    }

    #[test]
    fn build_sc_service_args_splits_key_value_tokens() {
        let exe = Path::new(r"C:\Program Files\OpenSpaceFix\service\osf-vlan.exe");
        let args = build_sc_service_args("create", exe);
        assert_eq!(args[0], "create");
        assert_eq!(args[1], WINDOWS_SERVICE_NAME);
        assert_eq!(args[2], "binPath=");
        assert_eq!(
            args[3],
            r#""C:\Program Files\OpenSpaceFix\service\osf-vlan.exe" --service"#
        );
        assert_eq!(args[4], "start=");
        assert_eq!(args[5], "demand");
        assert_eq!(args[6], "DisplayName=");
        assert_eq!(args[7], WINDOWS_SERVICE_DISPLAY_NAME);
    }

    #[test]
    fn sc_qc_and_sdshow_parsers_distinguish_legacy_and_on_demand() {
        let legacy_qc = "        TYPE               : 10  WIN32_OWN_PROCESS\n        START_TYPE         : 2   AUTO_START\n";
        let demand_qc = "        TYPE               : 10  WIN32_OWN_PROCESS\n        START_TYPE         : 3   DEMAND_START\n";
        assert!(!parse_sc_qc_is_demand_start(legacy_qc));
        assert!(parse_sc_qc_is_demand_start(demand_qc));

        let legacy_sd = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";
        assert!(!parse_sc_sdshow_allows_iu_start(legacy_sd));
        assert!(parse_sc_sdshow_allows_iu_start(WINDOWS_SERVICE_SDDL));
        let iu_ace = WINDOWS_SERVICE_SDDL
            .split('(')
            .find(|part| part.contains(";;;IU)"))
            .expect("IU ACE present");
        assert!(iu_ace.contains("RP"), "IU ACE must grant SERVICE_START (RP)");
        assert!(
            !iu_ace.contains("WP"),
            "IU ACE must not grant SERVICE_STOP (WP)"
        );
    }

    #[test]
    fn verify_sha256_bytes_accepts_match_and_rejects_mismatch() {
        let data = b"openspacefix-wintun-check";
        let expected = hex::encode(Sha256::digest(data));
        let ok = verify_sha256_bytes(data, &expected.to_ascii_uppercase())
            .expect("case-insensitive hex match should succeed");
        assert_eq!(ok, expected);

        let err = verify_sha256_bytes(b"tampered", &expected).unwrap_err();
        assert!(err.to_string().contains("SHA-256 mismatch"));
    }

    #[test]
    fn preferred_wintun_download_dir_prefers_shared_cache_then_writable_helper_dir() {
        let cache = Path::new("/appdata/OpenSpaceFix/wintun");
        let helper = Path::new("/opt/osf/osf-vlan");
        let gui = Path::new("/home/user/osf/openspacefix-gui");
        assert_eq!(
            preferred_wintun_download_dir_with_cache(Some(helper), Some(gui), Some(cache)).unwrap(),
            PathBuf::from("/appdata/OpenSpaceFix/wintun")
        );
        assert_eq!(
            preferred_wintun_download_dir_with_cache(Some(helper), Some(gui), None).unwrap(),
            PathBuf::from("/opt/osf")
        );

        let svc_helper = windows_service_install_dir().join("osf-vlan.exe");
        assert_eq!(
            preferred_wintun_download_dir_with_cache(Some(&svc_helper), Some(gui), None).unwrap(),
            PathBuf::from("/home/user/osf")
        );

        assert!(preferred_wintun_download_dir_with_cache(None, None, None).is_err());
    }

    #[test]
    fn locate_wintun_in_checks_bin_exe_cache_and_service_in_order() {
        let dir = std::env::temp_dir().join(format!(
            "osf_wintun_loc_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let bin_dir = dir.join("bin");
        let exe_dir = dir.join("exe");
        let cache_dir = dir.join("cache");
        let svc_dir = dir.join("svc");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&svc_dir).unwrap();

        let bin_exe = bin_dir.join("osf-vlan.exe");
        let cur_exe = exe_dir.join("openspacefix-gui.exe");

        std::fs::write(svc_dir.join("wintun.dll"), b"svc").unwrap();
        assert_eq!(
            locate_wintun_in(Some(&bin_exe), Some(&cur_exe), Some(&cache_dir), Some(&svc_dir)),
            Some(svc_dir.join("wintun.dll"))
        );

        std::fs::write(cache_dir.join("wintun.dll"), b"cache").unwrap();
        assert_eq!(
            locate_wintun_in(Some(&bin_exe), Some(&cur_exe), Some(&cache_dir), Some(&svc_dir)),
            Some(cache_dir.join("wintun.dll"))
        );

        std::fs::write(exe_dir.join("wintun.dll"), b"exe").unwrap();
        assert_eq!(
            locate_wintun_in(Some(&bin_exe), Some(&cur_exe), Some(&cache_dir), Some(&svc_dir)),
            Some(exe_dir.join("wintun.dll"))
        );

        std::fs::write(bin_dir.join("wintun.dll"), b"bin").unwrap();
        assert_eq!(
            locate_wintun_in(Some(&bin_exe), Some(&cur_exe), Some(&cache_dir), Some(&svc_dir)),
            Some(bin_dir.join("wintun.dll"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn installed_service_binary_differs_detects_stale_copy() {
        let dir = std::env::temp_dir().join(format!(
            "osf_svc_hash_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let local = dir.join("local_osf_vlan.exe");
        let installed = dir.join("installed_osf_vlan.exe");

        std::fs::write(&local, b"binary-v2").unwrap();
        std::fs::write(&installed, b"binary-v2").unwrap();
        assert!(!installed_service_binary_differs(Some(&local), &local));
        assert!(!installed_service_binary_differs(Some(&local), &installed));

        std::fs::write(&installed, b"binary-v1").unwrap();
        assert!(installed_service_binary_differs(Some(&local), &installed));
        assert!(!installed_service_binary_differs(None, &installed));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locate_wintun_for_execution_prioritizes_service_dir_when_elevated() {
        let dir = std::env::temp_dir().join(format!(
            "osf_wintun_exec_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        let bin_dir = dir.join("bin");
        let exe_dir = dir.join("exe");
        let cache_dir = dir.join("cache");
        let svc_dir = dir.join("svc");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::create_dir_all(&svc_dir).unwrap();

        let bin_exe = bin_dir.join("osf-vlan.exe");
        let cur_exe = exe_dir.join("openspacefix-gui.exe");
        std::fs::write(cache_dir.join("wintun.dll"), b"cache").unwrap();
        std::fs::write(bin_dir.join("wintun.dll"), b"bin").unwrap();
        std::fs::write(exe_dir.join("wintun.dll"), b"exe").unwrap();
        std::fs::write(svc_dir.join("wintun.dll"), b"svc").unwrap();

        assert_eq!(
            locate_wintun_for_execution_in(
                Some(&bin_exe),
                Some(&cur_exe),
                Some(&cache_dir),
                Some(&svc_dir),
                true,
            ),
            Some(svc_dir.join("wintun.dll"))
        );
        assert_eq!(
            locate_wintun_for_execution_in(
                Some(&bin_exe),
                Some(&cur_exe),
                Some(&cache_dir),
                Some(&svc_dir),
                false,
            ),
            Some(bin_dir.join("wintun.dll"))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_service_install_dir_ignores_untrusted_programfiles_env_and_sddl_is_valid() {
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;

        let prev = std::env::var_os("ProgramFiles");
        std::env::set_var("ProgramFiles", r"C:\Temp\EvilProgramFiles");
        let dir = windows_service_install_dir();
        match prev {
            Some(v) => std::env::set_var("ProgramFiles", v),
            None => std::env::remove_var("ProgramFiles"),
        }
        assert!(
            !dir.to_string_lossy()
                .to_ascii_lowercase()
                .contains("evilprogramfiles"),
            "windows_service_install_dir must ignore ProgramFiles env var, got: {}",
            dir.display()
        );
        assert!(dir.ends_with(Path::new("OpenSpaceFix").join("service")));

        let sddl_w: Vec<u16> = WINDOWS_SERVICE_DIR_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        assert!(ok != 0 && !sd.is_null(), "WINDOWS_SERVICE_DIR_SDDL must be valid");
        unsafe {
            LocalFree(sd);
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn ping_blocking_releases_named_pipe_handle_so_server_idle_auto_stops() {
        let pipe_name = format!(
            r"\\.\pipe\OpenSpaceFix-VLAN-ping-idle-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        );
        let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let srv_pipe = pipe_name.clone();
        let srv_sd = std::sync::Arc::clone(&shutdown);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<Result<()>>();
        let srv_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let res = rt.block_on(crate::ipc::run_windows_named_pipe_server_with_sddl(
                &srv_pipe,
                srv_sd,
                Some(crate::ipc::IdleShutdownConfig {
                    startup_grace: Duration::from_secs(10),
                    post_activity_idle: Duration::from_millis(300),
                }),
                crate::ipc::IpcServerPolicy::default(),
                None,
            ));
            let _ = done_tx.send(res);
        });

        std::thread::sleep(Duration::from_millis(100));

        // Simulate `openspacefix-gui`'s non-tokio status worker thread calling `ping_blocking`
        // and remaining alive afterward.
        let ep = VlanIpcEndpoint::NamedPipe(pipe_name);
        let pong = ping_blocking(&ep, Duration::from_secs(2))
            .expect("ping_blocking should receive Pong");
        assert_eq!(pong.protocol_version, IPC_PROTOCOL_VERSION);

        // If `ping_blocking` left a cancelled overlapped ReadFile `Op` holding the Windows pipe
        // HANDLE in a parked runtime's IOCP queue, the server will stay stuck forever.
        match done_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => panic!("named pipe server returned error: {e:#}"),
            Err(_) => {
                shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = srv_thread.join();
                panic!(
                    "named pipe server failed to auto-stop within 2s after ping_blocking returned (leaked/unreaped NamedPipeClient handle)"
                );
            }
        }
        let _ = srv_thread.join();
    }
}
