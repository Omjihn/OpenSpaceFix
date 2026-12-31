use crate::patcher::find_steam_api_libraries;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_WRAPPER_REPO: &str = "Omjihn/OpenSpaceFix";
pub const WRAPPER_MANIFEST_NAME: &str = "wrappers.sha256";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapperAsset {
    pub asset_name: &'static str,
    pub local_path: PathBuf,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub updated: Vec<String>,
    pub up_to_date: Vec<String>,
    pub skipped: Vec<String>,
    pub errors: Vec<String>,
    pub used_manifest: bool,
}

pub fn release_base_url(repo: &str, tag: &str) -> String {
    if tag == "latest" {
        format!("https://github.com/{repo}/releases/latest/download")
    } else {
        format!("https://github.com/{repo}/releases/download/{tag}")
    }
}

pub fn wrapper_assets(dest_dir: &Path) -> Vec<WrapperAsset> {
    let exp_dir = dest_dir.join("experimental");
    #[cfg(target_os = "windows")]
    {
        vec![
            WrapperAsset {
                asset_name: "steam_api64.dll",
                local_path: dest_dir.join("steam_api64.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api64-experimental.dll",
                local_path: exp_dir.join("steam_api64.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api.dll",
                local_path: dest_dir.join("steam_api.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api-experimental.dll",
                local_path: exp_dir.join("steam_api.dll"),
            },
        ]
    }
    #[cfg(not(target_os = "windows"))]
    {
        vec![
            WrapperAsset {
                asset_name: "libsteam_api.so",
                local_path: dest_dir.join("libsteam_api.so"),
            },
            WrapperAsset {
                asset_name: "steam_api64.dll",
                local_path: dest_dir.join("steam_api64.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api64-experimental.dll",
                local_path: exp_dir.join("steam_api64.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api.dll",
                local_path: dest_dir.join("steam_api.dll"),
            },
            WrapperAsset {
                asset_name: "steam_api-experimental.dll",
                local_path: exp_dir.join("steam_api.dll"),
            },
        ]
    }
}

pub fn all_wrapper_assets(dest_dir: &Path) -> Vec<WrapperAsset> {
    let exp_dir = dest_dir.join("experimental");
    vec![
        WrapperAsset {
            asset_name: "steam_api64.dll",
            local_path: dest_dir.join("steam_api64.dll"),
        },
        WrapperAsset {
            asset_name: "steam_api64-experimental.dll",
            local_path: exp_dir.join("steam_api64.dll"),
        },
        WrapperAsset {
            asset_name: "steam_api.dll",
            local_path: dest_dir.join("steam_api.dll"),
        },
        WrapperAsset {
            asset_name: "steam_api-experimental.dll",
            local_path: exp_dir.join("steam_api.dll"),
        },
        WrapperAsset {
            asset_name: "libsteam_api.so",
            local_path: dest_dir.join("libsteam_api.so"),
        },
    ]
}

pub fn asset_name_for_wrapper(dll_name: &str, experimental: bool) -> Option<&'static str> {
    match (dll_name, experimental) {
        ("steam_api64.dll", false) => Some("steam_api64.dll"),
        ("steam_api64.dll", true) => Some("steam_api64-experimental.dll"),
        ("steam_api.dll", false) => Some("steam_api.dll"),
        ("steam_api.dll", true) => Some("steam_api-experimental.dll"),
        ("libsteam_api.so", _) => Some("libsteam_api.so"),
        _ => None,
    }
}

/// Returns the primary Steamworks library filename expected by `game_dir`.
pub fn expected_wrapper_dll_name(game_dir: &Path) -> String {
    let libs = find_steam_api_libraries(game_dir);
    libs.first()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or(if cfg!(target_os = "windows") {
            "steam_api64.dll"
        } else {
            "libsteam_api.so"
        })
        .to_string()
}

/// Returns the shared per-user persistent OpenSpaceFix application data directory:
/// - Windows: `%APPDATA%\OpenSpaceFix`
/// - Linux/Unix: `$XDG_DATA_HOME/openspacefix` or `$HOME/.local/share/openspacefix`
/// - macOS: `$HOME/Library/Application Support/OpenSpaceFix`
pub fn shared_app_data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("APPDATA")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("OpenSpaceFix"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("OpenSpaceFix")
            })
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg).join("openspacefix"));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".local").join("share").join("openspacefix"))
    }
}

/// Returns the shared persistent wrapper cache directory (`%APPDATA%\OpenSpaceFix\wrappers`
/// on Windows, `~/.local/share/openspacefix/wrappers` on Linux).
pub fn shared_wrapper_cache_dir() -> Option<PathBuf> {
    shared_app_data_dir().map(|d| d.join("wrappers"))
}

/// Discovers a matching wrapper library for `game_dir` next to the current binary,
/// in the shared per-user wrapper cache, or in standard workspace build output directories.
pub fn discover_wrapper(game_dir: &Path, experimental: bool) -> Option<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let cache_dir = shared_wrapper_cache_dir();
    discover_wrapper_with_cache(None, exe_dir.as_deref(), cache_dir.as_deref(), game_dir, experimental)
}

/// Discovers a matching wrapper library using explicit `base_dir` and `exe_dir` roots.
pub fn discover_wrapper_in(
    base_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    game_dir: &Path,
    experimental: bool,
) -> Option<PathBuf> {
    discover_wrapper_with_cache(base_dir, exe_dir, None, game_dir, experimental)
}

/// Discovers a matching wrapper library using explicit `base_dir`, `exe_dir`, and `cache_dir` roots.
pub fn discover_wrapper_with_cache(
    base_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    game_dir: &Path,
    experimental: bool,
) -> Option<PathBuf> {
    let target_libs = find_steam_api_libraries(game_dir);
    if target_libs.is_empty() {
        return None;
    }
    let has_lib = |target: &str| {
        target_libs
            .iter()
            .any(|p| p.file_name().and_then(|n| n.to_str()) == Some(target))
    };

    let mut names: Vec<&'static str> = Vec::new();
    if has_lib("libsteam_api.so") {
        names.push("libsteam_api.so");
    }
    if has_lib("steam_api64.dll") {
        names.push("steam_api64.dll");
    }
    if has_lib("steam_api.dll") {
        names.push("steam_api.dll");
    }
    if names.is_empty() {
        return None;
    }

    let variant = if experimental { "experimental" } else { "regular" };
    let mut candidates = Vec::new();
    for name in &names {
        if let Some(dir) = exe_dir {
            if experimental {
                candidates.push(dir.join("experimental").join(name));
            } else {
                candidates.push(dir.join(name));
            }
        }
        if let Some(cache) = cache_dir {
            if experimental {
                candidates.push(cache.join("experimental").join(name));
            } else {
                candidates.push(cache.join(name));
            }
        }
        // Only probe dev build directories relative to an explicit `base_dir`
        // (never relative to an arbitrary caller CWD).
        if let Some(base) = base_dir {
            if experimental {
                candidates.push(base.join("target/release/experimental").join(name));
                candidates.push(base.join("build/native/Release/experimental").join(name));
            } else {
                candidates.push(base.join("target/release").join(name));
                candidates.push(base.join("build/native/Release").join(name));
            }
            match *name {
                "libsteam_api.so" => {
                    candidates.push(base.join(format!(
                        "native/third_party/gbe_fork/build/linux/gmake/release/{variant}/x64/libsteam_api.so"
                    )));
                }
                "steam_api.dll" => {
                    candidates.push(base.join(format!(
                        "native/third_party/gbe_fork/build/win/vs2022/release/{variant}/Win32/steam_api.dll"
                    )));
                    candidates.push(base.join(format!(
                        "native/third_party/gbe_fork/build/win/vs2022/release/{variant}/x86/steam_api.dll"
                    )));
                }
                _ => {
                    candidates.push(base.join(format!(
                        "native/third_party/gbe_fork/build/win/vs2022/release/{variant}/x64/steam_api64.dll"
                    )));
                }
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Returns `true` if at least one Steamworks wrapper binary for this platform is present
/// in the executable directory or shared wrapper cache (never checks caller CWD).
pub fn any_wrapper_available_for(experimental: bool) -> bool {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf));
    let cache_dir = shared_wrapper_cache_dir();
    any_wrapper_available_in(exe_dir.as_deref(), cache_dir.as_deref(), experimental)
}

pub(crate) fn any_wrapper_available_in(
    exe_dir: Option<&Path>,
    cache_dir: Option<&Path>,
    experimental: bool,
) -> bool {
    let names: &[&str] = if cfg!(target_os = "windows") {
        &["steam_api64.dll", "steam_api.dll"]
    } else {
        &["libsteam_api.so", "steam_api64.dll", "steam_api.dll"]
    };
    for name in names {
        if let Some(dir) = exe_dir {
            let p = if experimental {
                dir.join("experimental").join(name)
            } else {
                dir.join(name)
            };
            if p.is_file() {
                return true;
            }
        }
        if let Some(cache) = cache_dir {
            let p = if experimental {
                cache.join("experimental").join(name)
            } else {
                cache.join(name)
            };
            if p.is_file() {
                return true;
            }
        }
    }
    false
}

pub fn parse_sha256_manifest(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, |c: char| c.is_ascii_whitespace());
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(rest) = parts.next() else {
            continue;
        };
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let name = rest.trim().trim_start_matches('*');
        let file_name = Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(name);
        if !file_name.is_empty() {
            map.insert(file_name.to_string(), hash);
        }
    }
    map
}

pub fn file_sha256(path: &Path) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Ok(hex::encode(hasher.finalize()))
}

pub fn needs_download(local_path: &Path, expected_sha256: Option<&str>, force: bool) -> bool {
    if !local_path.is_file() {
        return true;
    }
    if force && expected_sha256.is_none() {
        return true;
    }
    match expected_sha256 {
        Some(expected) => match file_sha256(local_path) {
            Ok(actual) => !actual.eq_ignore_ascii_case(expected),
            Err(_) => true,
        },
        None => false,
    }
}

fn new_curl_command() -> Result<Command, String> {
    crate::self_updater::new_curl_command()
}

pub fn validate_release_tag(tag: &str) -> Result<(), String> {
    if tag != tag.trim()
        || tag.is_empty()
        || tag.len() > 128
        || tag == "."
        || tag == ".."
        || tag.contains("..")
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
    {
        return Err(format!("invalid release tag '{tag}'"));
    }
    Ok(())
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to follow symlink: {}", path.display()));
        }
    }
    Ok(())
}

fn random_tmp_path_for(dest: &Path) -> PathBuf {
    use rand::RngCore;
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let mut os = dest.as_os_str().to_os_string();
    os.push(format!(".{}.osf_tmp", hex::encode(rnd)));
    PathBuf::from(os)
}

fn fetch_text(url: &str) -> Option<String> {
    const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
    let out = new_curl_command()
        .ok()?
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "--max-filesize",
            "1048576",
            url,
        ])
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Verifies `candidate_path` against `expected_sha256` (if provided) before replacing `dest`.
/// Ensures a failed checksum never overwrites or removes an existing valid `dest` file.
pub fn finalize_verified_download(
    candidate_path: &Path,
    dest: &Path,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    reject_if_symlink(candidate_path)?;
    reject_if_symlink(dest)?;
    if let Some(expected_hash) = expected_sha256 {
        let actual = match file_sha256(candidate_path) {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(candidate_path);
                return Err(e);
            }
        };
        if !actual.eq_ignore_ascii_case(expected_hash) {
            let _ = fs::remove_file(candidate_path);
            let exp_short = &expected_hash[..expected_hash.len().min(12)];
            let act_short = &actual[..actual.len().min(12)];
            return Err(format!(
                "SHA-256 mismatch (expected {exp_short}, got {act_short})"
            ));
        }
    }
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(candidate_path, dest).map_err(|e| {
        let _ = fs::remove_file(candidate_path);
        format!("rename {} -> {}: {e}", candidate_path.display(), dest.display())
    })
}

fn download_file_verified(
    url: &str,
    dest: &Path,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    reject_if_symlink(dest)?;
    let tmp = random_tmp_path_for(dest);
    reject_if_symlink(&tmp)?;
    if tmp.exists() {
        return Err(format!("refusing to overwrite existing temp file: {}", tmp.display()));
    }
    let out = new_curl_command()?
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "60",
            "--max-filesize",
            "67108864",
            "-o",
            &tmp.to_string_lossy(),
            url,
        ])
        .output()
        .map_err(|e| format!("curl launch failed: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("exit {}", out.status)
        } else {
            stderr
        };
        return Err(format!("{detail} ({url})"));
    }
    finalize_verified_download(&tmp, dest, expected_sha256)
}

pub fn sync_wrappers(
    repo: &str,
    tag: &str,
    dest_dir: &Path,
    assets: &[WrapperAsset],
    allow_unverified: bool,
) -> Result<SyncReport, String> {
    crate::compat_db::validate_github_repo(repo)?;
    validate_release_tag(tag)?;
    let exp_dir = dest_dir.join("experimental");
    fs::create_dir_all(&exp_dir).map_err(|e| format!("mkdir {}: {e}", exp_dir.display()))?;

    let base_url = release_base_url(repo, tag);
    let manifest_url = format!("{base_url}/{WRAPPER_MANIFEST_NAME}");
    let manifest = match fetch_text(&manifest_url) {
        Some(text) => {
            if let Some(pk_hex) = crate::self_updater::RELEASE_MANIFEST_PUBKEY_HEX {
                let sig_url = format!("{manifest_url}.sig");
                let sig_text = fetch_text(&sig_url).ok_or_else(|| {
                    format!("missing detached signature {WRAPPER_MANIFEST_NAME}.sig")
                })?;
                crate::self_updater::verify_manifest_ed25519_signature(
                    text.as_bytes(),
                    &sig_text,
                    pk_hex,
                )?;
            }
            parse_sha256_manifest(&text)
        }
        None => HashMap::new(),
    };

    let mut report = SyncReport {
        used_manifest: !manifest.is_empty(),
        ..SyncReport::default()
    };

    for asset in assets {
        let expected = manifest.get(asset.asset_name).map(String::as_str);
        if expected.is_none() && !allow_unverified {
            // Fail closed when `wrappers.sha256` is missing or omits this asset.
            if asset.local_path.is_file() {
                report.skipped.push(asset.asset_name.to_string());
            } else {
                report.errors.push(format!(
                    "{}: refused unverified download (missing {WRAPPER_MANIFEST_NAME} entry); pass --allow-unverified to override",
                    asset.asset_name
                ));
            }
            continue;
        }
        if !needs_download(&asset.local_path, expected, allow_unverified) {
            report.up_to_date.push(asset.asset_name.to_string());
            continue;
        }
        let url = format!("{base_url}/{}", asset.asset_name);
        match download_file_verified(&url, &asset.local_path, expected) {
            Ok(()) => {
                report.updated.push(asset.asset_name.to_string());
            }
            Err(e) => {
                if allow_unverified || report.used_manifest {
                    report.errors.push(format!("{}: {e}", asset.asset_name));
                } else {
                    report.skipped.push(asset.asset_name.to_string());
                }
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "osf_wrapper_updater_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parse_sha256_manifest_handles_standard_and_binary_mode() {
        let sample = "\
# OpenSpaceFix wrapper checksums
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  steam_api64.dll
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB *artifacts/steam_api.dll
not-a-valid-hash  ignored.dll
";
        let map = parse_sha256_manifest(sample);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get("steam_api64.dll").map(String::as_str),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        );
        assert_eq!(
            map.get("steam_api.dll").map(String::as_str),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
    }

    #[test]
    fn file_sha256_and_needs_download_detect_missing_matching_and_outdated() {
        let dir = temp_dir("digest");
        let file = dir.join("steam_api64.dll");
        assert!(needs_download(&file, None, false));

        fs::write(&file, b"abc").unwrap();
        let digest = file_sha256(&file).unwrap();
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert!(!needs_download(&file, Some(&digest), false));
        assert!(!needs_download(&file, Some(&digest.to_ascii_uppercase()), false));
        assert!(needs_download(
            &file,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            false
        ));
        assert!(!needs_download(&file, None, false));
        assert!(needs_download(&file, None, true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_wrapper_with_cache_prefers_exe_dir_and_falls_back_to_cache() {
        let root = temp_dir("cache_discovery");
        let exe_dir = root.join("exe");
        let cache_dir = root.join("cache");
        let game_dir = root.join("game");
        fs::create_dir_all(exe_dir.join("experimental")).unwrap();
        fs::create_dir_all(cache_dir.join("experimental")).unwrap();
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(game_dir.join("steam_api64.dll"), b"orig").unwrap();

        let cached_reg = cache_dir.join("steam_api64.dll");
        let cached_exp = cache_dir.join("experimental").join("steam_api64.dll");
        fs::write(&cached_reg, b"cached-reg").unwrap();
        fs::write(&cached_exp, b"cached-exp").unwrap();

        // When exe_dir has no wrapper, shared cache is used.
        assert_eq!(
            discover_wrapper_with_cache(
                Some(&root),
                Some(&exe_dir),
                Some(&cache_dir),
                &game_dir,
                false
            ),
            Some(cached_reg.clone())
        );
        assert_eq!(
            discover_wrapper_with_cache(
                Some(&root),
                Some(&exe_dir),
                Some(&cache_dir),
                &game_dir,
                true
            ),
            Some(cached_exp)
        );

        // When exe_dir provides an explicit wrapper override, exe_dir wins.
        let exe_reg = exe_dir.join("steam_api64.dll");
        fs::write(&exe_reg, b"exe-reg").unwrap();
        assert_eq!(
            discover_wrapper_with_cache(
                Some(&root),
                Some(&exe_dir),
                Some(&cache_dir),
                &game_dir,
                false
            ),
            Some(exe_reg)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn finalize_verified_download_preserves_existing_dest_on_mismatch() {
        let dir = temp_dir("verify_before_rename");
        let dest = dir.join("steam_api64.dll");
        let tmp = dir.join("steam_api64.osf_tmp");
        fs::write(&dest, b"GOOD_EXISTING").unwrap();
        fs::write(&tmp, b"TAMPERED_NEW").unwrap();

        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let err = finalize_verified_download(&tmp, &dest, Some(expected)).unwrap_err();
        assert!(err.contains("SHA-256 mismatch"));
        assert!(!tmp.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"GOOD_EXISTING");

        // Matching hash replaces dest cleanly.
        fs::write(&tmp, b"abc").unwrap();
        finalize_verified_download(&tmp, &dest, Some(expected)).unwrap();
        assert!(!tmp.exists());
        assert_eq!(fs::read(&dest).unwrap(), b"abc");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_wrappers_rejects_invalid_repo_and_tag() {
        let dir = temp_dir("invalid_repo_tag");
        let bad_repo = sync_wrappers("../evil", "latest", &dir, &[], false);
        let bad_tag = sync_wrappers("Omjihn/OpenSpaceFix", "../bad?x=1", &dir, &[], false);
        let _ = fs::remove_dir_all(&dir);

        let repo_err = bad_repo.expect_err("expected invalid repo error");
        assert!(
            repo_err.to_ascii_lowercase().contains("invalid"),
            "got: {repo_err}"
        );
        let tag_err = bad_tag.expect_err("expected invalid tag error");
        assert!(
            tag_err.to_ascii_lowercase().contains("invalid"),
            "got: {tag_err}"
        );
    }

    #[test]
    fn any_wrapper_available_in_ignores_unrelated_cwd_and_checks_exe_and_cache() {
        let root = temp_dir("any_wrapper_cwd");
        let exe_dir = root.join("exe");
        let cache_dir = root.join("cache");
        let fake_rel = root.join("target").join("release");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&fake_rel).unwrap();
        fs::write(fake_rel.join("steam_api64.dll"), b"cwd-decoy").unwrap();

        assert!(!any_wrapper_available_in(Some(&exe_dir), Some(&cache_dir), false));
        fs::write(cache_dir.join("steam_api64.dll"), b"cached").unwrap();
        assert!(any_wrapper_available_in(Some(&exe_dir), Some(&cache_dir), false));
        assert!(!any_wrapper_available_in(Some(&exe_dir), Some(&cache_dir), true));

        let exp_exe = exe_dir.join("experimental");
        fs::create_dir_all(&exp_exe).unwrap();
        fs::write(exp_exe.join("steam_api64.dll"), b"exp").unwrap();
        assert!(any_wrapper_available_in(Some(&exe_dir), Some(&cache_dir), true));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_wrapper_with_cache_requires_matching_arch_and_steam_lib() {
        let root = temp_dir("strict_arch");
        let cache_dir = root.join("cache");
        let game32 = root.join("game32");
        let no_api = root.join("no_api");
        fs::create_dir_all(&cache_dir).unwrap();
        fs::create_dir_all(&game32).unwrap();
        fs::create_dir_all(&no_api).unwrap();

        fs::write(game32.join("steam_api.dll"), b"orig32").unwrap();
        fs::write(cache_dir.join("steam_api64.dll"), b"wrap64").unwrap();

        // 32-bit game must NEVER pick up a 64-bit wrapper.
        assert_eq!(
            discover_wrapper_with_cache(None, None, Some(&cache_dir), &game32, false),
            None
        );

        // No Steamworks library at all must return None even when cache has wrappers.
        assert_eq!(
            discover_wrapper_with_cache(None, None, Some(&cache_dir), &no_api, false),
            None
        );

        // Once matching 32-bit wrapper exists, it is discovered.
        let wrap32 = cache_dir.join("steam_api.dll");
        fs::write(&wrap32, b"wrap32").unwrap();
        assert_eq!(
            discover_wrapper_with_cache(None, None, Some(&cache_dir), &game32, false),
            Some(wrap32)
        );

        let _ = fs::remove_dir_all(&root);
    }
}
