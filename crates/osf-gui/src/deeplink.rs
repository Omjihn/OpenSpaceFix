//! Clipboard room-code/invite extraction, `osf://join/<CODE>?...` deep-link parsing,
//! and per-user OS URI protocol handler registration (zero admin/root).

use osf_core::mqtt_crypto::{is_loopback_host, parse_relay_signaling_endpoint};
use osf_core::rendezvous::{is_valid_room_code, normalize_room_code};
use osf_vlan::parse_pubkey_hex;
use std::path::Path;

pub const DEFAULT_PUBLIC_SIGNAL: &str = "mqtts://broker.emqx.io:8883";
const MAX_INVITE_NAME_CHARS: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsfInviteLink {
    pub room_code: String,
    pub owner_pubkey: Option<String>,
    pub name: Option<String>,
    pub signal_server: Option<String>,
    pub relay_server: Option<String>,
    pub requires_passphrase: bool,
}

impl OsfInviteLink {
    pub fn code_only(room_code: String) -> Self {
        Self {
            room_code,
            owner_pubkey: None,
            name: None,
            signal_server: None,
            relay_server: None,
            requires_passphrase: false,
        }
    }

    pub fn has_custom_servers(&self) -> bool {
        self.signal_server.is_some() || self.relay_server.is_some()
    }
}

pub fn is_generic_room_name(name: &str) -> bool {
    let t = name.trim();
    t.is_empty() || t.starts_with("Quick #") || t.starts_with("Room ")
}

pub fn is_default_signal_server(server: &str) -> bool {
    let t = server.trim();
    t.is_empty()
        || t.eq_ignore_ascii_case("public")
        || t.eq_ignore_ascii_case("auto")
        || t.eq_ignore_ascii_case(DEFAULT_PUBLIC_SIGNAL)
}

pub fn is_default_relay_server(server: &str) -> bool {
    let t = server.trim();
    t.is_empty() || t.eq_ignore_ascii_case("auto") || t.eq_ignore_ascii_case("none")
}

/// Validates a Permanent Room `SIGNAL_SERVER` override before saving/reconnecting.
/// Allows blank (use global), `"public"`, `"auto"`, TLS endpoints (`tls://`, `mqtts://`,
/// bare `host:port`), and loopback plaintext (`127.0.0.1` / `::1`).
/// Rejects non-loopback plaintext (including `?insecure=1`) and malformed endpoints.
pub fn validate_room_signal_override(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("signal server cannot contain whitespace or control characters".to_string());
    }
    if is_default_signal_server(trimmed) {
        return Ok(Some(trimmed.to_string()));
    }
    let ep = parse_relay_signaling_endpoint(trimmed, 39660, false)
        .map_err(|e| format!("invalid signal server: {e}"))?;
    if !ep.use_tls && !is_loopback_host(&ep.host) {
        return Err(
            "non-loopback plaintext signaling is blocked; use tls:// or mqtts://".to_string(),
        );
    }
    Ok(Some(trimmed.to_string()))
}

/// Validates a Permanent Room `RELAY_SERVER` override before saving/reconnecting.
/// Allows blank (use global), `"auto"`, `"none"`, or a valid `host`, `host:port`, or `[ipv6]:port`.
pub fn validate_room_relay_override(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if is_default_relay_server(trimmed) {
        return Ok(Some(trimmed.to_string()));
    }
    validate_invite_relay(trimmed).map(Some).ok_or_else(|| {
        "invalid relay server (expected host, host:port, [ipv6]:port, auto, or none)".to_string()
    })
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

pub fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                let val = ((hi << 4) | lo) as u8;
                out.push(val);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(decoded)
}

fn sanitize_invite_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(MAX_INVITE_NAME_CHARS)
        .collect();
    let trimmed = cleaned.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn validate_invite_signal(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    if is_default_signal_server(trimmed) {
        return None;
    }
    let ep = parse_relay_signaling_endpoint(trimmed, 39660, false).ok()?;
    // Explicitly reject non-loopback plaintext even if `?insecure=1` was smuggled in the URI.
    if !ep.use_tls && !is_loopback_host(&ep.host) {
        return None;
    }
    Some(trimmed.to_string())
}

fn validate_invite_relay(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
    {
        return None;
    }
    if is_default_relay_server(trimmed) {
        return None;
    }
    if trimmed.starts_with('[') {
        let close = trimmed.find(']')?;
        let host = &trimmed[1..close];
        if host.is_empty() {
            return None;
        }
        let tail = &trimmed[close + 1..];
        if let Some(port_s) = tail.strip_prefix(':') {
            let port = port_s.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
        } else if !tail.is_empty() {
            return None;
        }
    } else if let Some((host, port_s)) = trimmed.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = port_s.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
    }
    Some(trimmed.to_string())
}

pub fn format_osf_join_uri(code: &str) -> String {
    format!("osf://join/{}", code.trim().to_ascii_uppercase())
}

/// Formats a rich `osf://join/<CODE>` invite URI embedding canonical `owner` and optional
/// non-default `name`, `signal`, and `relay` metadata. Never embeds passphrases or room keys.
pub fn format_osf_join_link(link: &OsfInviteLink) -> String {
    let mut uri = format_osf_join_uri(&link.room_code);
    let mut params: Vec<String> = Vec::new();
    if let Some(ref owner) = link.owner_pubkey {
        if let Ok(pk) = parse_pubkey_hex(owner) {
            params.push(format!("owner={}", hex::encode(pk)));
        }
    }
    if let Some(ref name) = link.name {
        if !is_generic_room_name(name) {
            if let Some(clean) = sanitize_invite_name(name) {
                params.push(format!("name={}", percent_encode(&clean)));
            }
        }
    }
    if let Some(ref signal) = link.signal_server {
        if let Some(valid) = validate_invite_signal(signal) {
            params.push(format!("signal={}", percent_encode(&valid)));
        }
    }
    if let Some(ref relay) = link.relay_server {
        if let Some(valid) = validate_invite_relay(relay) {
            params.push(format!("relay={}", percent_encode(&valid)));
        }
    }
    if link.requires_passphrase {
        params.push("pw=1".to_string());
    }
    if !params.is_empty() {
        uri.push('?');
        uri.push_str(&params.join("&"));
    }
    uri
}

/// Strips query parameters and fragments from a URI string before logging/displaying
/// it in status messages so accidentally embedded secrets are never echoed.
pub fn redact_uri_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    match trimmed.find(|c| matches!(c, '?' | '#')) {
        Some(idx) => format!("{}?...", &trimmed[..idx]),
        None => trimmed.to_string(),
    }
}

/// Parses an `osf://join/<CODE>[?...]` (or `osf://room/<CODE>[?...]`) deep-link URI and returns
/// the validated invite payload. Unknown query parameters are ignored for forward compatibility,
/// while malformed `owner`, `signal`, or `relay` parameters reject the link.
pub fn parse_osf_join_link(raw: &str) -> Option<OsfInviteLink> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']'));
    let lower = trimmed.to_ascii_lowercase();
    let rest = if lower.starts_with("osf://join/") {
        &trimmed["osf://join/".len()..]
    } else if lower.starts_with("osf://room/") {
        &trimmed["osf://room/".len()..]
    } else {
        return None;
    };

    let without_frag = rest.split('#').next().unwrap_or("");
    let (path_part, query_part) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let code_part = path_part
        .split(|c| matches!(c, '/' | ' ' | '\t' | '\r' | '\n'))
        .next()
        .unwrap_or("")
        .trim();
    let room_code = normalize_room_code(code_part).ok()?;

    let mut owner_pubkey = None;
    let mut name = None;
    let mut signal_server = None;
    let mut relay_server = None;
    let mut requires_passphrase = false;

    if let Some(query) = query_part {
        let query_clean = query
            .split(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        for pair in query_clean.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            match key.as_str() {
                "owner" => {
                    let decoded = percent_decode(v)?;
                    let pk = parse_pubkey_hex(&decoded).ok()?;
                    owner_pubkey = Some(hex::encode(pk));
                }
                "name" => {
                    let decoded = percent_decode(v)?;
                    name = sanitize_invite_name(&decoded);
                }
                "signal" => {
                    let decoded = percent_decode(v)?;
                    let trimmed_sig = decoded.trim();
                    if !trimmed_sig.is_empty() && !is_default_signal_server(trimmed_sig) {
                        signal_server = Some(validate_invite_signal(trimmed_sig)?);
                    }
                }
                "relay" => {
                    let decoded = percent_decode(v)?;
                    let trimmed_rel = decoded.trim();
                    if !trimmed_rel.is_empty() && !is_default_relay_server(trimmed_rel) {
                        relay_server = Some(validate_invite_relay(trimmed_rel)?);
                    }
                }
                "pw" => {
                    let decoded = percent_decode(v)?;
                    match decoded.trim().to_ascii_lowercase().as_str() {
                        "1" | "true" => requires_passphrase = true,
                        "0" | "false" => requires_passphrase = false,
                        _ => return None,
                    }
                }
                // Fail closed if someone attempts to embed secret material in an osf:// URI.
                "pass" | "password" | "passphrase" | "psk" | "key" | "room_key" | "secret"
                | "token" => {
                    return None;
                }
                // Ignore other unknown params for forward compatibility.
                _ => {}
            }
        }
    }

    Some(OsfInviteLink {
        room_code,
        owner_pubkey,
        name,
        signal_server,
        relay_server,
        requires_passphrase,
    })
}

/// Parses an `osf://join/<CODE>` (or `osf://room/<CODE>`) deep-link URI and returns
/// the normalized room code if valid.
pub fn parse_osf_join_uri(raw: &str) -> Option<String> {
    parse_osf_join_link(raw).map(|l| l.room_code)
}

/// Extracts a full `OsfInviteLink` from clipboard or pasted text, falling back to a bare
/// room code when no valid `osf://` URI is present.
pub fn extract_invite_from_text(raw: &str) -> Option<OsfInviteLink> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    let mut search_start = 0usize;
    while let Some(rel_idx) = lower[search_start..].find("osf://") {
        let start = search_start + rel_idx;
        let slice = &trimmed[start..];
        let token = slice
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
            })
            .next()
            .unwrap_or("")
            .trim_end_matches(|c: char| matches!(c, '!' | '.' | ',' | ';' | ':'));
        if let Some(invite) = parse_osf_join_link(token) {
            return Some(invite);
        }
        // Also retry stripping trailing `?` only for bare links like `osf://join/CODE?`
        let token_no_q = token.trim_end_matches('?');
        if let Some(invite) = parse_osf_join_link(token_no_q) {
            return Some(invite);
        }
        search_start = start + "osf://".len();
    }

    extract_room_code_from_text(trimmed).map(OsfInviteLink::code_only)
}

/// Extracts a valid room code from clipboard text:
/// 1. Full or embedded `osf://join/<CODE>` links
/// 2. Raw 6..=32 character room code strings
/// 3. Invite messages like `"Join my OpenSpaceFix room: GRHEJ5!"`
pub fn extract_room_code_from_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Scan for an embedded `osf://...` URI anywhere in the pasted text.
    let lower = trimmed.to_ascii_lowercase();
    let mut search_start = 0usize;
    while let Some(rel_idx) = lower[search_start..].find("osf://") {
        let start = search_start + rel_idx;
        let slice = &trimmed[start..];
        let token = slice
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
            })
            .next()
            .unwrap_or("")
            .trim_end_matches(|c: char| matches!(c, '!' | '.' | ',' | ';' | ':' | '?'));
        if let Some(code) = parse_osf_join_uri(token) {
            return Some(code);
        }
        search_start = start + "osf://".len();
    }

    // 2. Direct single code string.
    if let Ok(code) = normalize_room_code(trimmed) {
        return Some(code);
    }

    // 3. Scan whitespace-delimited tokens in invite text.
    const NOISE_WORDS: &[&str] = &[
        "OPENSPACEFIX",
        "INVITE",
        "JOINED",
        "SERVER",
        "PASSPHRASE",
        "PERMANENT",
        "EPHEMERAL",
        "PLEASE",
        "ONLINE",
        "DIRECT",
    ];
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let mut expect_next_code = false;
    for tok in &tokens {
        let clean = tok.trim_matches(|c: char| {
            matches!(
                c,
                ':' | ',' | '.' | '!' | '?' | ';' | '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | '/' | '\\'
            )
        });
        if clean.is_empty() {
            continue;
        }
        let low = clean.to_ascii_lowercase();
        if let Some(after) = low
            .strip_prefix("code:")
            .or_else(|| low.strip_prefix("room:"))
            .or_else(|| low.strip_prefix("join:"))
        {
            if is_valid_room_code(after) {
                return normalize_room_code(after).ok();
            }
            expect_next_code = true;
            continue;
        }
        if low == "code" || low == "room" {
            expect_next_code = true;
            continue;
        }
        if expect_next_code {
            expect_next_code = false;
            if is_valid_room_code(clean) {
                return normalize_room_code(clean).ok();
            }
        }
        if NOISE_WORDS
            .iter()
            .any(|w| clean.eq_ignore_ascii_case(w))
        {
            continue;
        }
        let has_digit = clean.chars().any(|c| c.is_ascii_digit());
        let all_upper_alnum = clean
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
        if (has_digit || all_upper_alnum) && is_valid_room_code(clean) {
            return normalize_room_code(clean).ok();
        }
    }

    None
}

/// Reads plain Unicode/UTF-8 text from the OS clipboard without requiring an interactive shortcut.
pub fn read_clipboard_text() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::DataExchange::{
            CloseClipboard, GetClipboardData, OpenClipboard,
        };
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if OpenClipboard(std::ptr::null_mut()) == 0 {
                return None;
            }
            let mut result: Option<String> = None;
            let handle = GetClipboardData(CF_UNICODETEXT);
            if !handle.is_null() {
                let ptr = GlobalLock(handle) as *const u16;
                if !ptr.is_null() {
                    let max_u16s = (GlobalSize(handle) / std::mem::size_of::<u16>()).min(4096);
                    let mut len = 0usize;
                    while len < max_u16s && *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(ptr, len);
                    let text = String::from_utf16_lossy(slice);
                    if !text.trim().is_empty() {
                        result = Some(text);
                    }
                    let _ = GlobalUnlock(handle);
                }
            }
            let _ = CloseClipboard();
            result
        }
    }
    #[cfg(target_os = "linux")]
    {
        let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
        let mut attempts: Vec<(&str, &[&str])> = Vec::new();
        if wayland {
            attempts.push(("wl-paste", &["--no-newline"]));
        }
        attempts.push(("xclip", &["-o", "-selection", "clipboard"]));
        attempts.push(("xsel", &["--clipboard", "--output"]));
        if !wayland {
            attempts.push(("wl-paste", &["--no-newline"]));
        }
        for (prog, args) in attempts {
            if let Ok(out) = std::process::Command::new(prog).args(args).output() {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout).to_string();
                    if !text.trim().is_empty() {
                        return Some(text);
                    }
                }
            }
        }
        None
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        None
    }
}

pub fn escape_xdg_exec_arg(raw: &str) -> Result<String, String> {
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        return Err("XDG Exec path cannot contain newline or NUL characters".to_string());
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' | '"' | '`' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    Ok(out)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn format_windows_uri_command(exe_path: &Path) -> String {
    format!("\"{}\" --open-uri -- \"%1\"", exe_path.display())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn format_linux_uri_desktop_entry(exe_path: &Path) -> String {
    let escaped = escape_xdg_exec_arg(&exe_path.display().to_string())
        .unwrap_or_else(|_| "\"openspacefix-gui\"".to_string());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name=OpenSpaceFix URL Handler\n\
         Comment=Open osf:// room invite links in OpenSpaceFix\n\
         Exec={escaped} --open-uri %u\n\
         Terminal=false\n\
         NoDisplay=true\n\
         MimeType=x-scheme-handler/osf;\n"
    )
}

#[cfg(target_os = "linux")]
fn linux_uri_desktop_file() -> Option<std::path::PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local").join("share"))
        })?;
    Some(base.join("applications").join("openspacefix-url.desktop"))
}

pub fn is_uri_scheme_registered() -> bool {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(key) = hkcu.open_subkey(r"Software\Classes\osf\shell\open\command") else {
            return false;
        };
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let exe_low = exe.to_string_lossy().to_ascii_lowercase();
        key.get_value::<String, _>("")
            .map(|v| {
                let v_low = v.trim().to_ascii_lowercase();
                !v_low.is_empty() && v_low.contains(&exe_low)
            })
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        let Some(path) = linux_uri_desktop_file() else {
            return false;
        };
        let Ok(content) = std::fs::read_to_string(&path) else {
            return false;
        };
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let Ok(escaped) = escape_xdg_exec_arg(&exe.display().to_string()) else {
            return false;
        };
        let expected = format!("Exec={escaped} --open-uri %u");
        content.lines().any(|line| line.trim() == expected)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

pub fn set_uri_scheme_registered(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to locate executable path: {e}"))?;
            let (scheme_key, _) = hkcu
                .create_subkey(r"Software\Classes\osf")
                .map_err(|e| format!("failed to open HKCU\\Software\\Classes\\osf: {e}"))?;
            scheme_key
                .set_value("", &"URL:OpenSpaceFix Protocol")
                .map_err(|e| format!("failed to write protocol label: {e}"))?;
            scheme_key
                .set_value("URL Protocol", &"")
                .map_err(|e| format!("failed to write URL Protocol marker: {e}"))?;

            let (cmd_key, _) = hkcu
                .create_subkey(r"Software\Classes\osf\shell\open\command")
                .map_err(|e| format!("failed to open URI command registry key: {e}"))?;
            let cmd = format_windows_uri_command(&exe);
            cmd_key
                .set_value("", &cmd)
                .map_err(|e| format!("failed to write URI command: {e}"))?;
            Ok(())
        } else {
            match hkcu.delete_subkey_all(r"Software\Classes\osf") {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed to remove HKCU\\Software\\Classes\\osf: {e}")),
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let path = linux_uri_desktop_file()
            .ok_or_else(|| "HOME / XDG_DATA_HOME is not set".to_string())?;
        if enabled {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to locate executable path: {e}"))?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create applications dir: {e}"))?;
            }
            let content = format_linux_uri_desktop_entry(&exe);
            std::fs::write(&path, content)
                .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
            let _ = std::process::Command::new("xdg-mime")
                .args(["default", "openspacefix-url.desktop", "x-scheme-handler/osf"])
                .status();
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
        let _ = enabled;
        Err("osf:// URI handler registration is only supported on Windows and Linux".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_osf_join_uri_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_osf_join_uri("osf://join/grhej5"), Some("GRHEJ5".to_string()));
        assert_eq!(
            parse_osf_join_uri("  \"OSF://JOIN/32AADT/?from=invite#top\"  "),
            Some("32AADT".to_string())
        );
        assert_eq!(
            parse_osf_join_uri("<osf://room/LONGPERMCODE2026/>"),
            Some("LONGPERMCODE2026".to_string())
        );
        assert_eq!(parse_osf_join_uri("osf://join/short"), None);
        assert_eq!(parse_osf_join_uri("https://example.com/grhej5"), None);
        assert_eq!(parse_osf_join_uri("osf://join/bad!code"), None);
    }

    #[test]
    fn extract_room_code_from_text_parses_uris_raw_codes_and_invite_messages() {
        assert_eq!(
            extract_room_code_from_text("GRHEJ5"),
            Some("GRHEJ5".to_string())
        );
        assert_eq!(
            extract_room_code_from_text("  32aadt \n"),
            Some("32AADT".to_string())
        );
        assert_eq!(
            extract_room_code_from_text("Join my OpenSpaceFix room: osf://join/ab12cd34!"),
            Some("AB12CD34".to_string())
        );
        assert_eq!(
            extract_room_code_from_text("Come play tonight — Room code: GRHEJ5"),
            Some("GRHEJ5".to_string())
        );
        assert_eq!(
            extract_room_code_from_text("code:mypermroom99"),
            Some("MYPERMROOM99".to_string())
        );
        assert_eq!(extract_room_code_from_text("hello world just chatting"), None);
        assert_eq!(extract_room_code_from_text(""), None);
    }

    #[test]
    fn format_uri_registration_commands() {
        assert_eq!(
            format_osf_join_uri("grhej5"),
            "osf://join/GRHEJ5"
        );
        assert_eq!(
            format_windows_uri_command(Path::new(r"C:\Tools\openspacefix-gui.exe")),
            r#""C:\Tools\openspacefix-gui.exe" --open-uri -- "%1""#
        );
        let desktop = format_linux_uri_desktop_entry(Path::new("/usr/local/bin/openspacefix-gui"));
        assert!(desktop.contains("Exec=\"/usr/local/bin/openspacefix-gui\" --open-uri %u"));
        assert!(desktop.contains("MimeType=x-scheme-handler/osf;"));
    }

    #[test]
    fn escape_xdg_exec_arg_escapes_special_chars_and_rejects_control_newlines() {
        assert_eq!(
            escape_xdg_exec_arg(r#"/opt/a$b`c"d\e%f"#).unwrap(),
            r#""/opt/a\$b\`c\"d\\e%%f""#
        );
        assert!(escape_xdg_exec_arg("/opt/bad\nline").is_err());
        assert!(escape_xdg_exec_arg("/opt/bad\rline").is_err());
        assert!(escape_xdg_exec_arg("/opt/bad\0nul").is_err());
    }

    #[test]
    fn format_and_parse_rich_osf_join_link_roundtrip() {
        let owner = "11".repeat(32);
        let sig = "tls://relay.example.com:39660?pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let link = OsfInviteLink {
            room_code: "ab12cd34".to_string(),
            owner_pubkey: Some(owner.clone()),
            name: Some("Friday Co-op & Mods!".to_string()),
            signal_server: Some(sig.to_string()),
            relay_server: Some("relay.example.com:39661".to_string()),
            requires_passphrase: true,
        };
        let uri = format_osf_join_link(&link);
        assert!(uri.starts_with("osf://join/AB12CD34?owner="));
        assert!(uri.contains("&name=Friday%20Co-op%20%26%20Mods%21"));
        assert!(uri.contains("&signal="));
        assert!(uri.contains("&relay=relay.example.com%3A39661"));
        assert!(uri.ends_with("&pw=1"));

        let parsed = parse_osf_join_link(&uri).expect("valid rich link should parse");
        assert_eq!(parsed.room_code, "AB12CD34");
        assert_eq!(parsed.owner_pubkey.as_deref(), Some(owner.as_str()));
        assert_eq!(parsed.name.as_deref(), Some("Friday Co-op & Mods!"));
        assert_eq!(parsed.signal_server.as_deref(), Some(sig));
        assert_eq!(
            parsed.relay_server.as_deref(),
            Some("relay.example.com:39661")
        );
        assert!(parsed.requires_passphrase);
    }

    #[test]
    fn format_osf_join_link_omits_generic_names_and_defaults() {
        let owner = "22".repeat(32);
        let link = OsfInviteLink {
            room_code: "GRHEJ5".to_string(),
            owner_pubkey: Some(owner.clone()),
            name: Some("Quick #1".to_string()),
            signal_server: Some(DEFAULT_PUBLIC_SIGNAL.to_string()),
            relay_server: Some("auto".to_string()),
            requires_passphrase: false,
        };
        let uri = format_osf_join_link(&link);
        assert_eq!(uri, format!("osf://join/GRHEJ5?owner={owner}"));
        assert!(!uri.contains("pw="));
    }

    #[test]
    fn parse_osf_join_link_rejects_bad_owner_and_non_loopback_plaintext_signal() {
        assert!(parse_osf_join_link("osf://join/GRHEJ5?owner=nothex").is_none());
        assert!(parse_osf_join_link("osf://join/GRHEJ5?owner=abcd").is_none());
        assert!(
            parse_osf_join_link(&format!(
                "osf://join/GRHEJ5?signal={}",
                percent_encode("mqtt://evil.example.com:1883")
            ))
            .is_none()
        );
        assert!(
            parse_osf_join_link(&format!(
                "osf://join/GRHEJ5?signal={}",
                percent_encode("tcp://evil.example.com:39660?insecure=1")
            ))
            .is_none()
        );
        let loopback = parse_osf_join_link(&format!(
            "osf://join/GRHEJ5?signal={}",
            percent_encode("mqtt://127.0.0.1:1883")
        ))
        .expect("loopback plaintext should be allowed");
        assert_eq!(
            loopback.signal_server.as_deref(),
            Some("mqtt://127.0.0.1:1883")
        );
        assert!(
            parse_osf_join_link(&format!(
                "osf://join/GRHEJ5?relay={}",
                percent_encode("http://evil.example.com:80")
            ))
            .is_none()
        );
    }

    #[test]
    fn parse_osf_join_link_handles_pw_bool_and_rejects_secret_params() {
        assert!(parse_osf_join_link("osf://join/GRHEJ5?pw=1").unwrap().requires_passphrase);
        assert!(parse_osf_join_link("osf://join/GRHEJ5?pw=true").unwrap().requires_passphrase);
        assert!(parse_osf_join_link("osf://join/GRHEJ5?pw=TRUE").unwrap().requires_passphrase);
        assert!(!parse_osf_join_link("osf://join/GRHEJ5?pw=0").unwrap().requires_passphrase);
        assert!(!parse_osf_join_link("osf://join/GRHEJ5?pw=false").unwrap().requires_passphrase);
        assert!(!parse_osf_join_link("osf://join/GRHEJ5").unwrap().requires_passphrase);

        // Reject non-boolean pw values and reserved secret-bearing keys.
        assert!(parse_osf_join_link("osf://join/GRHEJ5?pw=mysecret").is_none());
        for key in [
            "pass",
            "password",
            "passphrase",
            "psk",
            "key",
            "room_key",
            "secret",
            "token",
        ] {
            assert!(
                parse_osf_join_link(&format!("osf://join/GRHEJ5?{key}=hunter2")).is_none(),
                "reserved secret key '{key}' must be rejected"
            );
        }
    }

    #[test]
    fn redact_uri_for_display_strips_query_and_fragment() {
        assert_eq!(
            redact_uri_for_display("osf://join/GRHEJ5?pw=leakedsecret&owner=1234"),
            "osf://join/GRHEJ5?..."
        );
        assert_eq!(
            redact_uri_for_display("osf://join/GRHEJ5#secretfrag"),
            "osf://join/GRHEJ5?..."
        );
        assert_eq!(
            redact_uri_for_display("  osf://join/BADCODE  "),
            "osf://join/BADCODE"
        );
    }

    #[test]
    fn validate_room_signal_and_relay_overrides() {
        // Signal server overrides
        assert_eq!(validate_room_signal_override("").unwrap(), None);
        assert_eq!(
            validate_room_signal_override("public").unwrap().as_deref(),
            Some("public")
        );
        assert_eq!(
            validate_room_signal_override("auto").unwrap().as_deref(),
            Some("auto")
        );
        assert_eq!(
            validate_room_signal_override(DEFAULT_PUBLIC_SIGNAL)
                .unwrap()
                .as_deref(),
            Some(DEFAULT_PUBLIC_SIGNAL)
        );
        assert!(validate_room_signal_override("tls://relay.example.com:39660").is_ok());
        assert!(validate_room_signal_override("mqtts://broker.example.com:8883").is_ok());
        assert!(validate_room_signal_override("tcp://127.0.0.1:39660").is_ok());
        assert!(validate_room_signal_override("mqtt://127.0.0.1:1883").is_ok());
        assert!(validate_room_signal_override("mqtt://evil.com:1883").is_err());
        assert!(validate_room_signal_override("tcp://evil.com:39660?insecure=1").is_err());
        assert!(validate_room_signal_override("tls://bad host:39660").is_err());

        // Relay server overrides
        assert_eq!(validate_room_relay_override("").unwrap(), None);
        assert_eq!(
            validate_room_relay_override("auto").unwrap().as_deref(),
            Some("auto")
        );
        assert_eq!(
            validate_room_relay_override("none").unwrap().as_deref(),
            Some("none")
        );
        assert_eq!(
            validate_room_relay_override("relay.example.com:39661")
                .unwrap()
                .as_deref(),
            Some("relay.example.com:39661")
        );
        assert_eq!(
            validate_room_relay_override("[::1]:39661")
                .unwrap()
                .as_deref(),
            Some("[::1]:39661")
        );
        assert!(validate_room_relay_override("http://evil.com:80").is_err());
        assert!(validate_room_relay_override("relay.example.com:0").is_err());
        assert!(validate_room_relay_override("bad host").is_err());
    }

    #[test]
    fn extract_invite_from_text_preserves_metadata_and_falls_back() {
        let owner = "33".repeat(32);
        let msg = format!(
            "Join tonight: osf://join/GRHEJ5?owner={owner}&name=Lethal%20Crew&pw=1!"
        );
        let invite = extract_invite_from_text(&msg).expect("should extract invite");
        assert_eq!(invite.room_code, "GRHEJ5");
        assert_eq!(invite.owner_pubkey.as_deref(), Some(owner.as_str()));
        assert_eq!(invite.name.as_deref(), Some("Lethal Crew"));
        assert!(invite.requires_passphrase);

        let bare = extract_invite_from_text("Come play — Room code: GRHEJ5")
            .expect("should fall back to raw code");
        assert_eq!(bare.room_code, "GRHEJ5");
        assert_eq!(bare.owner_pubkey, None);
        assert!(!bare.requires_passphrase);
    }
}
