//! Cross-platform TUN adapter creation and privilege helpers.

use anyhow::{Context, Result};
use std::net::Ipv4Addr;
use std::sync::Arc;
#[cfg(any(target_os = "windows", target_os = "linux"))]
use tracing::{info, warn};
use tun_rs::{AsyncDevice, DeviceBuilder, SyncDevice};

#[derive(Debug, Clone)]
pub struct TunConfig {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "OSF-VLAN".to_string(),
            address: Ipv4Addr::new(10, 66, 0, 2),
            netmask: Ipv4Addr::new(255, 255, 255, 0),
            mtu: 1380,
        }
    }
}

/// Ensures a TUN interface name fits within Linux's 15-character `IFNAMSIZ - 1` limit.
pub fn clamp_unix_tun_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return "OSF-VLAN".to_string();
    }
    let clean: String = trimmed.chars().take(15).collect();
    clean
}

#[cfg(target_os = "windows")]
pub(crate) fn verify_and_lock_wintun_file_with_expected(
    path: &std::path::Path,
    expected_amd64_sha256: Option<&str>,
) -> std::io::Result<std::fs::File> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_SHARE_READ: u32 = 0x0000_0001;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("refusing non-regular or symlinked wintun.dll at {}", path.display()),
        ));
    }

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = hex::encode(hasher.finalize());

    if let Some(expected) = expected_amd64_sha256 {
        if !actual_hex.eq_ignore_ascii_case(expected.trim()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "wintun.dll SHA-256 mismatch at {} (expected {}, got {})",
                    path.display(),
                    expected.trim(),
                    actual_hex
                ),
            ));
        }
    } else if !crate::service::verify_wintun_authenticode_strict(path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "wintun.dll failed strict Authenticode thumbprint verification at {}",
                path.display()
            ),
        ));
    }

    Ok(file)
}

#[cfg(target_os = "windows")]
fn open_and_lock_verified_wintun() -> std::io::Result<(std::path::PathBuf, std::fs::File)> {
    let path = crate::service::locate_wintun_for_execution(has_tun_privileges()).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "verified wintun.dll not found in service dir, binary dir, or cache",
        )
    })?;
    let expected = if cfg!(target_arch = "x86_64") {
        Some(crate::service::WINTUN_DLL_SHA256_AMD64)
    } else {
        None
    };
    let lock = verify_and_lock_wintun_file_with_expected(&path, expected)?;
    Ok((path, lock))
}

fn configure_tun_builder(
    cfg: &TunConfig,
    #[cfg(target_os = "windows")] wintun_path: &std::path::Path,
) -> DeviceBuilder {
    #[cfg(unix)]
    let effective_name = clamp_unix_tun_name(&cfg.name);
    #[cfg(not(unix))]
    let effective_name = cfg.name.clone();

    let builder = DeviceBuilder::new()
        .name(&effective_name)
        .ipv4(cfg.address, cfg.netmask, None)
        .mtu(cfg.mtu);

    #[cfg(target_os = "windows")]
    let builder = builder
        .description("OpenSpaceFix Virtual LAN Adapter")
        .ring_capacity(0x80_0000) // 8 MB Wintun ring buffer for high-throughput TCP bursts
        .wintun_file(wintun_path.to_string_lossy().into_owned());

    builder
}

fn tun_open_context() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Failed to open Virtual TUN adapter (ensure Administrator privileges and wintun.dll next to the binary)"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "Failed to open Virtual TUN adapter (ensure root or CAP_NET_ADMIN and /dev/net/tun)"
    }
}

#[cfg(target_os = "windows")]
static WINTUN_INIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(target_os = "windows")]
fn is_wintun_already_initialized(err: &std::io::Error) -> bool {
    // Windows ERROR_ALREADY_INITIALIZED (1247) during rapid Wintun close/re-open churn.
    err.raw_os_error() == Some(1247)
}

#[cfg(target_os = "windows")]
fn build_tun_with_retry<T>(
    mut build: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let _guard = WINTUN_INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attempt = 0u32;
    loop {
        match build() {
            Ok(dev) => return Ok(dev),
            Err(err) if is_wintun_already_initialized(&err) && attempt < 5 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Opens and configures an asynchronous TUN device for the virtual LAN.
///
/// On Windows, requires `wintun.dll` next to the executable (or in PATH) and
/// Administrator privileges. On Linux, requires `/dev/net/tun` and `CAP_NET_ADMIN` / root.
pub fn open_async_tun(cfg: &TunConfig) -> Result<Arc<AsyncDevice>> {
    #[cfg(target_os = "windows")]
    let dev = {
        let (wintun_path, _wintun_lock) =
            open_and_lock_verified_wintun().with_context(tun_open_context)?;
        build_tun_with_retry(|| configure_tun_builder(cfg, &wintun_path).build_async())
            .with_context(tun_open_context)?
    };
    #[cfg(not(target_os = "windows"))]
    let dev = configure_tun_builder(cfg)
        .build_async()
        .with_context(tun_open_context)?;
    Ok(Arc::new(dev))
}

/// Opens and configures a synchronous TUN device for dedicated OS-thread data-plane I/O.
pub fn open_sync_tun(cfg: &TunConfig) -> Result<Arc<SyncDevice>> {
    #[cfg(target_os = "windows")]
    let dev = {
        let (wintun_path, _wintun_lock) =
            open_and_lock_verified_wintun().with_context(tun_open_context)?;
        build_tun_with_retry(|| configure_tun_builder(cfg, &wintun_path).build_sync())
            .with_context(tun_open_context)?
    };
    #[cfg(not(target_os = "windows"))]
    let dev = configure_tun_builder(cfg)
        .build_sync()
        .with_context(tun_open_context)?;
    #[cfg(unix)]
    dev.set_nonblocking(true)
        .context("Failed to set Virtual TUN adapter non-blocking")?;
    Ok(Arc::new(dev))
}

/// Parses `/proc/self/status` contents and returns true if `CapEff` includes `CAP_NET_ADMIN` (bit 12).
pub fn parse_proc_status_has_cap_net_admin(status: &str) -> bool {
    const CAP_NET_ADMIN_BIT: u64 = 12;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let hex_str = rest.trim().trim_start_matches("0x");
            if let Ok(mask) = u64::from_str_radix(hex_str, 16) {
                return (mask & (1u64 << CAP_NET_ADMIN_BIT)) != 0;
            }
        }
    }
    false
}

/// Best-effort check if the current process has privileges to create a TUN adapter.
pub fn has_tun_privileges() -> bool {
    #[cfg(target_os = "windows")]
    {
        // On Windows, `net session` or Win32 TokenElevation checks elevation.
        // Using `fltmc` or `open` avoids spawning heavy shells; here we check via `Advapi32` FFI
        // or return true if `IsUserAnAdmin` succeeds via `shell32`.
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { geteuid() == 0 } {
            return true;
        }
        std::fs::read_to_string("/proc/self/status")
            .map(|s| parse_proc_status_has_cap_net_admin(&s))
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

/// Validates that a virtual LAN subnet is a `/24` RFC1918 private network (prevents overriding loopback or public routes).
pub fn is_valid_private_vlan_subnet(base: Ipv4Addr, mask: Ipv4Addr) -> bool {
    mask == Ipv4Addr::new(255, 255, 255, 0) && base.octets()[3] == 0 && base.is_private()
}

/// Restricts privileged IPC virtual LAN subnets strictly to OpenSpaceFix's dedicated
/// space: `10.66.0.0/24` or the room's deterministic subnet in `10.67-126.x.0/24`
/// (allowing up to 16 third-octet collision offsets used by multi-room allocation).
pub fn is_allowed_ipc_vlan_subnet(base: Ipv4Addr, mask: Ipv4Addr, room_code: &str) -> bool {
    if mask != Ipv4Addr::new(255, 255, 255, 0) || base.octets()[3] != 0 {
        return false;
    }
    if base == crate::transport::DEFAULT_SUBNET_BASE {
        return true;
    }
    let expected = crate::transport::deterministic_subnet_for_room(room_code).octets();
    let got = base.octets();
    if got[0] == expected[0] && got[1] == expected[1] {
        let diff = got[2].wrapping_sub(expected[2]);
        return diff <= 16;
    }
    false
}

#[cfg(target_os = "windows")]
#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> i32;
}

#[cfg(target_os = "linux")]
extern "C" {
    fn geteuid() -> u32;
}

/// Validates that an adapter name only contains safe ASCII characters for Windows firewall rules
/// and stays within a safe length bound.
pub fn is_safe_adapter_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Formats an IPv4 network base and netmask as CIDR (e.g. `10.66.0.0/24`).
pub fn format_subnet_cidr(subnet_base: Ipv4Addr, subnet_mask: Ipv4Addr) -> String {
    format!("{subnet_base}/{}", u32::from(subnet_mask).count_ones())
}

/// Returns the deterministic Windows Defender Firewall rule name for a virtual LAN adapter.
pub fn windows_firewall_rule_name(adapter_name: &str) -> String {
    format!("OpenSpaceFix-VLAN-{adapter_name}")
}

/// Builds a PowerShell script that installs a scoped Windows Defender Firewall inbound allow rule
/// for the given virtual LAN interface and subnet, or returns `None` if `adapter_name` is unsafe.
pub fn build_windows_firewall_add_script(
    adapter_name: &str,
    subnet_base: Ipv4Addr,
    subnet_mask: Ipv4Addr,
) -> Option<String> {
    if !is_safe_adapter_name(adapter_name) {
        return None;
    }
    let rule_name = windows_firewall_rule_name(adapter_name);
    let cidr = format_subnet_cidr(subnet_base, subnet_mask);
    Some(format!(
        "Remove-NetFirewallRule -Name '{rule_name}' -ErrorAction SilentlyContinue; \
         New-NetFirewallRule -Name '{rule_name}' \
         -DisplayName 'OpenSpaceFix Virtual LAN ({adapter_name})' \
         -Group 'OpenSpaceFix' \
         -Direction Inbound \
         -Action Allow \
         -InterfaceAlias '{adapter_name}' \
         -RemoteAddress '{cidr}' \
         -Profile Any \
         -Protocol Any \
         -Enabled True | Out-Null"
    ))
}

/// Builds a PowerShell script that removes the scoped Windows Defender Firewall rule
/// for `adapter_name`, or returns `None` if `adapter_name` is unsafe.
pub fn build_windows_firewall_remove_script(adapter_name: &str) -> Option<String> {
    if !is_safe_adapter_name(adapter_name) {
        return None;
    }
    let rule_name = windows_firewall_rule_name(adapter_name);
    Some(format!(
        "Remove-NetFirewallRule -Name '{rule_name}' -ErrorAction SilentlyContinue"
    ))
}

/// RAII guard that removes the scoped Windows Defender Firewall rule when the VLAN session stops.
#[derive(Debug)]
pub struct WindowsFirewallGuard {
    #[cfg(target_os = "windows")]
    adapter_name: String,
}

#[cfg(target_os = "windows")]
fn run_hidden_powershell(script: &str) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let ps_candidate = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let ps_exe = if ps_candidate.is_file() {
        ps_candidate
    } else {
        std::path::PathBuf::from("powershell.exe")
    };
    std::process::Command::new(ps_exe)
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

/// Best-effort installation of a scoped Windows Defender Firewall inbound rule for `adapter_name`.
pub fn install_windows_firewall_rule(
    adapter_name: &str,
    subnet_base: Ipv4Addr,
    subnet_mask: Ipv4Addr,
) -> Option<WindowsFirewallGuard> {
    #[cfg(target_os = "windows")]
    {
        let script = build_windows_firewall_add_script(adapter_name, subnet_base, subnet_mask)?;
        let rule_name = windows_firewall_rule_name(adapter_name);
        match run_hidden_powershell(&script) {
            Ok(out) if out.status.success() => {
                info!(
                    "Installed scoped Windows Firewall inbound rule '{rule_name}' ({} on {adapter_name})",
                    format_subnet_cidr(subnet_base, subnet_mask)
                );
                Some(WindowsFirewallGuard {
                    adapter_name: adapter_name.to_string(),
                })
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                warn!(
                    "Failed to install Windows Firewall rule '{rule_name}': {}",
                    stderr.trim()
                );
                None
            }
            Err(err) => {
                warn!("Failed to invoke powershell.exe for Windows Firewall rule '{rule_name}': {err}");
                None
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (adapter_name, subnet_base, subnet_mask);
        None
    }
}

impl Drop for WindowsFirewallGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            if let Some(script) = build_windows_firewall_remove_script(&self.adapter_name) {
                let _ = run_hidden_powershell(&script);
            }
        }
    }
}

/// Builds a PowerShell script installing a volatile (`ActiveStore`) split-tunnel route
/// for an explicitly accepted RFC1918 CIDR via `adapter_name`.
pub fn build_windows_route_add_script(
    adapter_name: &str,
    cidr: crate::bridge::Ipv4Cidr,
) -> Option<String> {
    if !is_safe_adapter_name(adapter_name)
        || !cidr.is_rfc1918_range()
        || cidr.prefix_len < crate::bridge::MIN_BRIDGE_PREFIX_LEN
    {
        return None;
    }
    let prefix = cidr.format_cidr();
    let net_u32 = u32::from(cidr.network);
    let mask_u32 = u32::from(cidr.netmask());
    Some(format!(
        "$tNet = [uint32]{net_u32}; $tMask = [uint32]{mask_u32}; \
         function Test-Overlap([string]$ip, [int]$plen) {{ \
           $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes(); [Array]::Reverse($b); \
           $n = [BitConverter]::ToUInt32($b, 0); \
           $m = if ($plen -le 0) {{ [uint32]0 }} else {{ [uint32](([uint64]0xFFFFFFFF -shl (32 - $plen)) -band 0xFFFFFFFF) }}; \
           $c = $tMask -band $m; \
           return (($tNet -band $c) -eq ($n -band $c)) \
         }}; \
         foreach ($a in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {{ \
           if ($a.InterfaceAlias -ne '{adapter_name}' -and (Test-Overlap $a.IPAddress $a.PrefixLength)) {{ \
             Write-Error \"split-tunnel route {prefix} conflicts with local interface $($a.InterfaceAlias)\"; exit 1 \
           }} \
         }}; \
         foreach ($r in (Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {{ \
           if ($r.InterfaceAlias -ne '{adapter_name}' -and $r.NextHop -and $r.NextHop -ne '0.0.0.0' -and (Test-Overlap $r.NextHop 32)) {{ \
             Write-Error \"split-tunnel route {prefix} conflicts with gateway $($r.NextHop)\"; exit 1 \
           }} \
         }}; \
         Remove-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias '{adapter_name}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
         New-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias '{adapter_name}' -NextHop '0.0.0.0' -RouteMetric 5 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Out-Null"
    ))
}

/// Builds a PowerShell script removing a volatile split-tunnel route.
pub fn build_windows_route_remove_script(
    adapter_name: &str,
    cidr: crate::bridge::Ipv4Cidr,
) -> Option<String> {
    if !is_safe_adapter_name(adapter_name)
        || !cidr.is_rfc1918_range()
        || cidr.prefix_len < crate::bridge::MIN_BRIDGE_PREFIX_LEN
    {
        return None;
    }
    let prefix = cidr.format_cidr();
    Some(format!(
        "Remove-NetRoute -DestinationPrefix '{prefix}' -InterfaceAlias '{adapter_name}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue"
    ))
}

/// Builds Linux `ip` CLI arguments for adding/removing an explicitly accepted RFC1918 split-tunnel route.
pub fn build_linux_route_args(
    add: bool,
    tun_name: &str,
    cidr: crate::bridge::Ipv4Cidr,
) -> Option<Vec<String>> {
    if !is_safe_adapter_name(tun_name)
        || !cidr.is_rfc1918_range()
        || cidr.prefix_len < crate::bridge::MIN_BRIDGE_PREFIX_LEN
    {
        return None;
    }
    let clean = clamp_unix_tun_name(tun_name);
    let prefix = cidr.format_cidr();
    if add {
        Some(vec![
            "route".to_string(),
            "replace".to_string(),
            prefix,
            "dev".to_string(),
            clean,
            "metric".to_string(),
            "50".to_string(),
        ])
    } else {
        Some(vec![
            "route".to_string(),
            "del".to_string(),
            prefix,
            "dev".to_string(),
            clean,
        ])
    }
}

/// Parses Linux `/proc/net/route` and returns `true` if `cidr` overlaps any active
/// non-`own_iface` interface subnet or contains a non-zero gateway IP.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn proc_net_route_conflicts_with_cidr(
    route_table: &str,
    cidr: crate::bridge::Ipv4Cidr,
    own_iface: &str,
) -> bool {
    let parse_le_hex_ipv4 = |hex_str: &str| -> Option<Ipv4Addr> {
        let raw = u32::from_str_radix(hex_str.trim(), 16).ok()?;
        Some(Ipv4Addr::from(raw.to_le_bytes()))
    };
    for line in route_table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if iface == own_iface {
            continue;
        }
        let (Some(dst), Some(gw), Some(mask)) = (
            parse_le_hex_ipv4(cols[1]),
            parse_le_hex_ipv4(cols[2]),
            parse_le_hex_ipv4(cols[7]),
        ) else {
            continue;
        };
        if !gw.is_unspecified() && cidr.contains(gw) {
            return true;
        }
        if !mask.is_unspecified() && cidr.overlaps_subnet(dst, mask) {
            return true;
        }
    }
    false
}

#[cfg(target_os = "linux")]
fn cidr_overlaps_local_non_osf_network(cidr: crate::bridge::Ipv4Cidr, adapter_name: &str) -> bool {
    let own = clamp_unix_tun_name(adapter_name);
    match std::fs::read_to_string("/proc/net/route") {
        Ok(table) => proc_net_route_conflicts_with_cidr(&table, cidr, &own),
        Err(_) => false,
    }
}

/// Installs or removes an IPv4 RFC1918 split-tunnel route directly via `ioctl(SIOCADDRT / SIOCDELRT)`
/// so non-root binaries granted `cap_net_admin=ep` (no `sudo`) succeed in-process without losing
/// `CAP_NET_ADMIN` across `execve("ip")`.
#[cfg(target_os = "linux")]
fn linux_modify_ipv4_route(
    add: bool,
    tun_name: &str,
    cidr: crate::bridge::Ipv4Cidr,
) -> std::io::Result<()> {
    use std::ffi::CString;
    if !is_safe_adapter_name(tun_name)
        || !cidr.is_rfc1918_range()
        || cidr.prefix_len < crate::bridge::MIN_BRIDGE_PREFIX_LEN
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid adapter name or non-RFC1918 split-tunnel CIDR",
        ));
    }
    let clean = clamp_unix_tun_name(tun_name);
    let c_dev = CString::new(clean).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL byte in adapter name")
    })?;

    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = FdGuard(raw_fd);

    fn sockaddr_in_from_ipv4(ip: Ipv4Addr) -> libc::sockaddr {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as libc::sa_family_t;
        sin.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
        let mut out: libc::sockaddr = unsafe { std::mem::zeroed() };
        unsafe {
            std::ptr::copy_nonoverlapping(
                &sin as *const libc::sockaddr_in as *const u8,
                &mut out as *mut libc::sockaddr as *mut u8,
                std::mem::size_of::<libc::sockaddr_in>(),
            );
        }
        out
    }

    let mut rt: libc::rtentry = unsafe { std::mem::zeroed() };
    rt.rt_dst = sockaddr_in_from_ipv4(cidr.network);
    rt.rt_genmask = sockaddr_in_from_ipv4(cidr.netmask());
    rt.rt_gateway = sockaddr_in_from_ipv4(Ipv4Addr::UNSPECIFIED);
    let host_flag = if cidr.prefix_len == 32 {
        libc::RTF_HOST as libc::c_ushort
    } else {
        0
    };
    rt.rt_flags = (libc::RTF_UP as libc::c_ushort) | host_flag;
    // Linux kernel subtracts 1 from rt_metric (51 -> metric 50).
    rt.rt_metric = 51 as libc::c_short;
    rt.rt_dev = c_dev.as_ptr() as *mut libc::c_char;

    if add {
        let rc = unsafe { libc::ioctl(fd.0, libc::SIOCADDRT as _, &rt) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                // Replace semantics: remove existing route and re-add.
                let _ = unsafe { libc::ioctl(fd.0, libc::SIOCDELRT as _, &rt) };
                let rc2 = unsafe { libc::ioctl(fd.0, libc::SIOCADDRT as _, &rt) };
                if rc2 < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            } else {
                return Err(err);
            }
        }
    } else {
        let rc = unsafe { libc::ioctl(fd.0, libc::SIOCDELRT as _, &rt) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::ESRCH | libc::ENODEV)) {
                return Err(err);
            }
        }
    }
    Ok(())
}

/// RAII manager for client-side opt-in split-tunnel OS routes.
/// Removes every installed route automatically on drop.
#[derive(Debug)]
pub struct SplitTunnelRouteManager {
    adapter_name: String,
    installed: std::collections::HashSet<crate::bridge::Ipv4Cidr>,
}

impl SplitTunnelRouteManager {
    pub fn new(adapter_name: impl Into<String>) -> Self {
        Self {
            adapter_name: adapter_name.into(),
            installed: std::collections::HashSet::new(),
        }
    }

    pub fn installed_count(&self) -> usize {
        self.installed.len()
    }

    pub fn sync_routes(&mut self, desired: &[crate::bridge::Ipv4Cidr]) {
        let desired_set: std::collections::HashSet<_> = desired.iter().copied().collect();
        let to_remove: Vec<_> = self.installed.difference(&desired_set).copied().collect();
        for cidr in to_remove {
            self.remove_one(cidr);
            self.installed.remove(&cidr);
        }
        let to_add: Vec<_> = desired_set.difference(&self.installed).copied().collect();
        for cidr in to_add {
            if self.add_one(cidr) {
                self.installed.insert(cidr);
            }
        }
    }

    fn add_one(&self, cidr: crate::bridge::Ipv4Cidr) -> bool {
        #[cfg(target_os = "windows")]
        {
            if let Some(script) = build_windows_route_add_script(&self.adapter_name, cidr) {
                return run_hidden_powershell(&script).is_ok_and(|o| o.status.success());
            }
            false
        }
        #[cfg(target_os = "linux")]
        {
            if cidr_overlaps_local_non_osf_network(cidr, &self.adapter_name) {
                warn!(
                    "Refusing split-tunnel route {}: conflicts with local non-OSF interface subnet or gateway",
                    cidr.format_cidr()
                );
                return false;
            }
            match linux_modify_ipv4_route(true, &self.adapter_name, cidr) {
                Ok(()) => {
                    info!(
                        "Installed split-tunnel route {} dev {} (metric 50)",
                        cidr.format_cidr(),
                        clamp_unix_tun_name(&self.adapter_name)
                    );
                    true
                }
                Err(err) => {
                    warn!(
                        "Failed to install split-tunnel route {} dev {}: {err}",
                        cidr.format_cidr(),
                        clamp_unix_tun_name(&self.adapter_name)
                    );
                    false
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = cidr;
            false
        }
    }

    fn remove_one(&self, cidr: crate::bridge::Ipv4Cidr) {
        #[cfg(target_os = "windows")]
        {
            if let Some(script) = build_windows_route_remove_script(&self.adapter_name, cidr) {
                let _ = run_hidden_powershell(&script);
            }
        }
        #[cfg(target_os = "linux")]
        {
            match linux_modify_ipv4_route(false, &self.adapter_name, cidr) {
                Ok(()) => {
                    info!(
                        "Removed split-tunnel route {} dev {}",
                        cidr.format_cidr(),
                        clamp_unix_tun_name(&self.adapter_name)
                    );
                }
                Err(err) => {
                    warn!(
                        "Failed to remove split-tunnel route {} dev {}: {err}",
                        cidr.format_cidr(),
                        clamp_unix_tun_name(&self.adapter_name)
                    );
                }
            }
        }
        #[cfg(not(any(target_os = "windows", target_os = "linux")))]
        {
            let _ = cidr;
        }
    }
}

impl Drop for SplitTunnelRouteManager {
    fn drop(&mut self) {
        let all: Vec<_> = self.installed.drain().collect();
        for cidr in all {
            self.remove_one(cidr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_tun_name_and_unix_clamp_respect_ifnamsiz() {
        assert!(TunConfig::default().name.len() <= 15);
        assert_eq!(clamp_unix_tun_name("OpenSpaceFix-VLAN").len(), 15);
        assert_eq!(clamp_unix_tun_name("  "), "OSF-VLAN");
        assert_eq!(clamp_unix_tun_name("OSF-TEST01"), "OSF-TEST01");
    }

    #[test]
    fn windows_firewall_scripts_validate_adapter_name_and_format_cidr() {
        assert!(is_safe_adapter_name("OSF-VLAN"));
        assert!(is_safe_adapter_name("OSF_TEST01"));
        assert!(!is_safe_adapter_name(""));
        assert!(!is_safe_adapter_name("OSF-VLAN';calc"));
        assert!(!is_safe_adapter_name("OSF VLAN"));

        assert_eq!(
            format_subnet_cidr(Ipv4Addr::new(10, 66, 0, 0), Ipv4Addr::new(255, 255, 255, 0)),
            "10.66.0.0/24"
        );

        assert!(build_windows_firewall_add_script(
            "OSF';rm",
            Ipv4Addr::new(10, 66, 0, 0),
            Ipv4Addr::new(255, 255, 255, 0)
        )
        .is_none());
        assert!(build_windows_firewall_remove_script("OSF';rm").is_none());

        let add = build_windows_firewall_add_script(
            "OSF-VLAN",
            Ipv4Addr::new(10, 66, 0, 0),
            Ipv4Addr::new(255, 255, 255, 0),
        )
        .expect("builds add script");
        assert!(add.contains("OpenSpaceFix-VLAN-OSF-VLAN"));
        assert!(add.contains("-InterfaceAlias 'OSF-VLAN'"));
        assert!(add.contains("-RemoteAddress '10.66.0.0/24'"));

        let rem = build_windows_firewall_remove_script("OSF-VLAN").expect("builds remove script");
        assert!(rem.contains("Remove-NetFirewallRule -Name 'OpenSpaceFix-VLAN-OSF-VLAN'"));
    }

    #[test]
    fn proc_status_cap_net_admin_and_private_subnet_validation() {
        let status_with_cap = "Name:\tosf-vlan\nCapPrm:\t0000000000001000\nCapEff:\t0000000000001000\n";
        assert!(parse_proc_status_has_cap_net_admin(status_with_cap));

        let status_without_cap = "Name:\tosf-gui\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
        assert!(!parse_proc_status_has_cap_net_admin(status_without_cap));

        let status_other_cap = "CapEff:\t0000000000000400\n";
        assert!(!parse_proc_status_has_cap_net_admin(status_other_cap));

        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        assert!(is_valid_private_vlan_subnet(Ipv4Addr::new(10, 66, 0, 0), mask24));
        assert!(is_valid_private_vlan_subnet(Ipv4Addr::new(172, 16, 5, 0), mask24));
        assert!(is_valid_private_vlan_subnet(Ipv4Addr::new(192, 168, 42, 0), mask24));
        assert!(!is_valid_private_vlan_subnet(Ipv4Addr::new(127, 0, 0, 0), mask24));
        assert!(!is_valid_private_vlan_subnet(Ipv4Addr::new(8, 8, 8, 0), mask24));
        assert!(!is_valid_private_vlan_subnet(Ipv4Addr::new(10, 66, 0, 1), mask24));
        assert!(!is_valid_private_vlan_subnet(
            Ipv4Addr::new(10, 66, 0, 0),
            Ipv4Addr::new(255, 255, 0, 0)
        ));
    }

    #[test]
    fn split_tunnel_route_scripts_validate_adapter_and_rfc1918_cidr() {
        use crate::bridge::Ipv4Cidr;
        let nas = Ipv4Cidr::parse_str("192.168.1.50").unwrap();
        let sub = Ipv4Cidr::parse_str("192.168.2.0/24").unwrap();
        let lo = Ipv4Cidr::host(Ipv4Addr::LOCALHOST);
        let pub_ip = Ipv4Cidr::parse_str("8.8.8.8").unwrap();
        let big = Ipv4Cidr::parse_str("10.0.0.0/16").unwrap();

        let win_add = build_windows_route_add_script("OSF-VLAN", nas).unwrap();
        assert!(win_add.contains("New-NetRoute -DestinationPrefix '192.168.1.50/32'"));
        assert!(win_add.contains("-PolicyStore ActiveStore"));
        let win_rem = build_windows_route_remove_script("OSF-VLAN", sub).unwrap();
        assert!(win_rem.contains("Remove-NetRoute -DestinationPrefix '192.168.2.0/24'"));

        assert!(build_windows_route_add_script("OSF';calc", nas).is_none());
        assert!(build_windows_route_add_script("OSF-VLAN", lo).is_none());
        assert!(build_windows_route_add_script("OSF-VLAN", pub_ip).is_none());
        assert!(build_windows_route_add_script("OSF-VLAN", big).is_none());

        let linux_add = build_linux_route_args(true, "OSF-VLAN", nas).unwrap();
        assert_eq!(
            linux_add,
            vec!["route", "replace", "192.168.1.50/32", "dev", "OSF-VLAN", "metric", "50"]
        );
        let linux_del = build_linux_route_args(false, "OSF-VLAN", sub).unwrap();
        assert_eq!(
            linux_del,
            vec!["route", "del", "192.168.2.0/24", "dev", "OSF-VLAN"]
        );
        assert!(build_linux_route_args(true, "OSF-VLAN", lo).is_none());
    }

    #[test]
    fn split_tunnel_route_overlap_detection_blocks_local_subnets_and_gateways() {
        use crate::bridge::Ipv4Cidr;
        // Little-endian hex: 192.168.1.0 -> 0001A8C0, 255.255.255.0 -> 00FFFFFF, gw 192.168.1.1 -> 0101A8C0
        let sample = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
OSF-VLAN\t0002A8C0\t00000000\t0001\t0\t0\t50\t00FFFFFF\t0\t0\t0
";
        assert!(proc_net_route_conflicts_with_cidr(
            sample,
            Ipv4Cidr::parse_str("192.168.1.50/32").unwrap(),
            "OSF-VLAN"
        ));
        assert!(proc_net_route_conflicts_with_cidr(
            sample,
            Ipv4Cidr::parse_str("192.168.1.1/32").unwrap(),
            "OSF-VLAN"
        ));
        // Own TUN subnet and unrelated RFC1918 subnet are allowed.
        assert!(!proc_net_route_conflicts_with_cidr(
            sample,
            Ipv4Cidr::parse_str("192.168.2.0/24").unwrap(),
            "OSF-VLAN"
        ));
        assert!(!proc_net_route_conflicts_with_cidr(
            sample,
            Ipv4Cidr::parse_str("10.77.0.0/24").unwrap(),
            "OSF-VLAN"
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn verify_and_lock_wintun_rejects_missing_tampered_and_blocks_concurrent_writes() {
        use sha2::{Digest, Sha256};

        let dir = std::env::temp_dir().join(format!(
            "osf_wintun_lock_test_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let dll = dir.join("wintun.dll");

        let missing = verify_and_lock_wintun_file_with_expected(&dll, Some("00"));
        assert_eq!(missing.unwrap_err().kind(), std::io::ErrorKind::NotFound);

        let payload = b"fake-wintun-bytes-for-lock-test";
        let expected_sha = hex::encode(Sha256::digest(payload));
        std::fs::write(&dll, payload).unwrap();

        let bad_sha = verify_and_lock_wintun_file_with_expected(
            &dll,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
        );
        assert_eq!(bad_sha.unwrap_err().kind(), std::io::ErrorKind::InvalidData);

        let lock = verify_and_lock_wintun_file_with_expected(&dll, Some(&expected_sha))
            .expect("matching SHA-256 locks wintun.dll");
        let write_attempt = std::fs::OpenOptions::new().write(true).open(&dll);
        assert!(
            write_attempt.is_err(),
            "concurrent write must fail while FILE_SHARE_READ lock is held"
        );
        drop(lock);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
