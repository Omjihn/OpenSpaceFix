//! Local secret-at-rest protection:
//! - **Windows:** DPAPI (`CryptProtectData` / `CryptUnprotectData`, zero registry keys or extra
//!   files) plus user-only protected NTFS DACLs (`D:P` granting full control only to the current
//!   user SID, `SYSTEM`, and Builtin Administrators).
//! - **Unix:** Restrictive `0o600` file permissions (portable across every Linux distribution).

use std::path::Path;

pub const DPAPI_PREFIX: &str = "dpapi:";

/// Encrypts `plain` with Windows DPAPI (returning `dpapi:<hex>`).
/// Empty strings and already-protected values are returned unchanged.
/// On non-Windows platforms returns `plain` unchanged (protected by `0o600` file permissions).
pub fn protect_secret_string(plain: &str) -> Result<String, String> {
    if plain.is_empty() || plain.starts_with(DPAPI_PREFIX) {
        return Ok(plain.to_string());
    }
    #[cfg(target_os = "windows")]
    {
        let cipher = dpapi_protect_bytes(plain.as_bytes())?;
        Ok(format!("{DPAPI_PREFIX}{}", hex::encode(cipher)))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(plain.to_string())
    }
}

/// Decrypts a `dpapi:<hex>` string produced by [`protect_secret_string`].
/// Plaintext strings without the prefix are returned as-is for seamless migration.
pub fn unprotect_secret_string(stored: &str) -> Result<String, String> {
    let Some(hex_part) = stored.strip_prefix(DPAPI_PREFIX) else {
        return Ok(stored.to_string());
    };
    #[cfg(target_os = "windows")]
    {
        let cipher = hex::decode(hex_part.trim())
            .map_err(|e| format!("invalid DPAPI hex payload: {e}"))?;
        let plain = dpapi_unprotect_bytes(&cipher)?;
        String::from_utf8(plain).map_err(|e| format!("DPAPI payload is not valid UTF-8: {e}"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = hex_part;
        Err("secret is protected with Windows DPAPI and cannot be decrypted on this OS".to_string())
    }
}

/// Restricts `path` so only the current OS user (plus `SYSTEM` and Administrators on Windows)
/// can access it.
pub fn restrict_file_to_current_user(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        windows_set_current_user_only_dacl(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 {}: {e}", path.display()))
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect_bytes(input: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len() as u32,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!(
            "CryptProtectData failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect_bytes(cipher: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: cipher.len() as u32,
        pbData: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        return Err(format!(
            "CryptUnprotectData failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(out_blob.pbData as _);
    }
    Ok(out)
}

#[cfg(target_os = "windows")]
fn current_user_sid_string() -> Result<String, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 || token.is_null() {
        return Err(format!(
            "OpenProcessToken failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe {
            CloseHandle(token);
        }
        return Err("GetTokenInformation(TokenUser) returned size 0".to_string());
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return Err(format!(
            "GetTokenInformation(TokenUser) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_w: *mut u16 = std::ptr::null_mut();
    let conv_ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_w) };
    if conv_ok == 0 || sid_w.is_null() {
        return Err(format!(
            "ConvertSidToStringSidW failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut len = 0usize;
    unsafe {
        while *sid_w.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(sid_w, len));
        LocalFree(sid_w as _);
        Ok(s)
    }
}

#[cfg(target_os = "windows")]
fn windows_set_current_user_only_dacl(path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    let sid = current_user_sid_string()?;
    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})");
    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let mut dacl_present = 0;
    let mut dacl_defaulted = 0;
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let dacl_ok =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if dacl_ok == 0 || dacl_present == 0 || dacl.is_null() {
        unsafe {
            LocalFree(sd as _);
        }
        return Err("failed to extract DACL from security descriptor".to_string());
    }

    let path_w: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null(),
        )
    };
    unsafe {
        LocalFree(sd as _);
    }
    if err != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW({}) failed with code {err}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_roundtrips_and_passes_through_plaintext() {
        assert_eq!(protect_secret_string("").unwrap(), "");
        assert_eq!(unprotect_secret_string("").unwrap(), "");
        assert_eq!(unprotect_secret_string("legacy-plain").unwrap(), "legacy-plain");

        let protected = protect_secret_string("super-secret-passphrase").unwrap();
        #[cfg(target_os = "windows")]
        {
            assert!(protected.starts_with(DPAPI_PREFIX));
            assert!(!protected.contains("super-secret-passphrase"));
            // Double-protect is idempotent.
            assert_eq!(protect_secret_string(&protected).unwrap(), protected);
        }
        assert_eq!(
            unprotect_secret_string(&protected).unwrap(),
            "super-secret-passphrase"
        );
    }

    #[test]
    fn restrict_file_to_current_user_succeeds_on_temp_file() {
        let path = std::env::temp_dir().join(format!(
            "osf_secret_acl_{}_{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, b"secret").unwrap();
        restrict_file_to_current_user(&path).expect("restrict DACL/mode must succeed");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        let _ = std::fs::remove_file(&path);
    }
}
