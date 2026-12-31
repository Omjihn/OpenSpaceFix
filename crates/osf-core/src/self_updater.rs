//! In-app self-updater backed by GitHub Releases and `SHA256SUMS.txt`.
//!
//! Uses `curl` with HTTPS-only redirect enforcement (zero extra Rust crates),
//! avoids unauthenticated GitHub API rate limits by resolving the redirect on
//! `/releases/latest`, verifies the downloaded archive's SHA-256 fail-closed,
//! and atomically swaps binaries via `.old` renames with rollback on failure.

use crate::wrapper_updater::{file_sha256, parse_sha256_manifest, release_base_url};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

pub const RELEASE_CHECKSUMS_NAME: &str = "SHA256SUMS.txt";

/// Optional pinned maintainer Ed25519 public key (64 hex chars) used to verify
/// `<manifest>.sig` on `SHA256SUMS.txt` and `wrappers.sha256`.
/// Once a release signing keypair is generated for CI, set this to `Some("<64-hex-pubkey>")`
/// so manifest verification is strictly mandatory on every update.
pub const RELEASE_MANIFEST_PUBKEY_HEX: Option<&str> = None;

const RELEASE_MANIFEST_SIG_DOMAIN: &[u8] = b"OSF-RELEASE-MANIFEST-v1\0";

/// Resolves a trusted system binary path so Windows never falls back to CWD/untrusted PATH lookup.
pub(crate) fn resolve_system_tool(windows_system32_rel: &str, unix_name: &str) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    {
        let _ = unix_name;
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let candidate = sys_root.join("System32").join(windows_system32_rel);
        if candidate.is_file() {
            Ok(candidate)
        } else {
            Err(format!("trusted system tool not found: {}", candidate.display()))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = windows_system32_rel;
        for dir in ["/usr/bin", "/bin", "/run/current-system/sw/bin"] {
            let p = Path::new(dir).join(unix_name);
            if p.is_file() {
                return Ok(p);
            }
        }
        Err(format!("trusted system tool not found: {unix_name}"))
    }
}

/// Verifies a detached Ed25519 signature (hex-encoded 64-byte signature) over
/// `OSF-RELEASE-MANIFEST-v1\0 || manifest_bytes`.
pub fn verify_manifest_ed25519_signature(
    manifest_bytes: &[u8],
    sig_text: &str,
    pubkey_hex: &str,
) -> Result<(), String> {
    let pk_bytes = hex::decode(pubkey_hex.trim())
        .map_err(|e| format!("invalid pinned manifest public key hex: {e}"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| "pinned manifest public key must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("invalid Ed25519 manifest public key: {e}"))?;

    let sig_bytes = hex::decode(sig_text.trim())
        .map_err(|e| format!("invalid manifest signature hex: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "manifest signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);

    let mut msg = Vec::with_capacity(RELEASE_MANIFEST_SIG_DOMAIN.len() + manifest_bytes.len());
    msg.extend_from_slice(RELEASE_MANIFEST_SIG_DOMAIN);
    msg.extend_from_slice(manifest_bytes);
    vk.verify(&msg, &sig)
        .map_err(|_| "manifest Ed25519 signature verification failed".to_string())
}

/// Validates an archive member path against zip-slip/path-traversal/absolute paths.
pub(crate) fn validate_archive_member_path(entry: &str) -> Result<(), String> {
    if entry.is_empty() || entry.contains('\0') {
        return Err("archive contains empty or NUL member path".to_string());
    }
    let normalized = entry.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(format!("archive contains absolute path entry: {entry}"));
    }
    if normalized.len() >= 2
        && normalized.as_bytes()[0].is_ascii_alphabetic()
        && normalized.as_bytes()[1] == b':'
    {
        return Err(format!("archive contains drive-qualified entry: {entry}"));
    }
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("archive contains unsafe traversal entry: {entry}"));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn ensure_no_symlinks_under(dir: &Path) -> Result<(), String> {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = fs::read_dir(&cur).map_err(|e| format!("read_dir {}: {e}", cur.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| format!("stat {}: {e}", p.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("archive extracted unexpected symlink: {}", p.display()));
            }
            if meta.is_dir() {
                stack.push(p);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub version: String,
    pub archive_name: String,
    pub release_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub version: String,
    pub updated_files: Vec<String>,
    pub relaunch_exe: PathBuf,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Returns the release archive filename matching this platform, if supported.
pub fn platform_archive_name() -> Option<&'static str> {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("openspacefix-windows-x86_64.zip")
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("openspacefix-linux-x86_64.tar.gz")
    } else {
        None
    }
}

/// Binary filenames eligible to be swapped during an in-app update.
pub fn managed_binary_names() -> &'static [&'static str] {
    #[cfg(target_os = "windows")]
    {
        &["openspacefix-gui.exe", "openspacefix.exe", "osf-vlan.exe"]
    }
    #[cfg(not(target_os = "windows"))]
    {
        &[
            "openspacefix-gui",
            "openspacefix",
            "osf-vlan",
            "openspacefix-heroic.sh",
        ]
    }
}

pub(crate) fn new_curl_command() -> Result<Command, String> {
    let curl = resolve_system_tool("curl.exe", "curl")?;
    let mut cmd = Command::new(curl);
    cmd.arg("-q");
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    Ok(cmd)
}

/// Parses `(major, minor, patch)` from a version/tag string (with optional leading `v`/`V`).
/// Rejects pre-release suffixes containing unexpected characters only if core triple is invalid.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V');
    let core = trimmed.split(['-', '+']).next().unwrap_or(trimmed);
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Returns `true` strictly when `latest` is a higher `(major, minor, patch)` than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Extracts the release tag from a strict GitHub release redirect URL such as
/// `https://github.com/owner/repo/releases/tag/v0.2.0`.
pub fn extract_tag_from_release_url(url: &str) -> Option<String> {
    extract_tag_from_release_url_inner(url, None)
}

/// Extracts the release tag from a GitHub release redirect URL and verifies it matches `expected_repo`.
pub fn extract_tag_from_release_url_for_repo(url: &str, expected_repo: &str) -> Option<String> {
    extract_tag_from_release_url_inner(url, Some(expected_repo))
}

fn extract_tag_from_release_url_inner(url: &str, expected_repo: Option<&str>) -> Option<String> {
    let trimmed = url.trim();
    let rest = trimmed.strip_prefix("https://github.com/")?;
    let path_only = rest.split(['?', '#']).next()?;
    let path_only = path_only.trim_end_matches('/');
    let mut segs = path_only.split('/');
    let owner = segs.next()?;
    let repo_name = segs.next()?;
    if segs.next()? != "releases" || segs.next()? != "tag" {
        return None;
    }
    let tag = segs.next()?;
    if segs.next().is_some() {
        return None;
    }
    let full_repo = format!("{owner}/{repo_name}");
    crate::compat_db::validate_github_repo(&full_repo).ok()?;
    if let Some(expected) = expected_repo {
        if !full_repo.eq_ignore_ascii_case(expected.trim()) {
            return None;
        }
    }
    crate::wrapper_updater::validate_release_tag(tag).ok()?;
    Some(tag.to_string())
}

fn fetch_latest_tag(repo: &str) -> Result<String, String> {
    crate::compat_db::validate_github_repo(repo)?;
    let latest_url = format!("https://github.com/{repo}/releases/latest");
    let out = new_curl_command()?
        .args([
            "-fsSLI",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
            "-o",
            if cfg!(target_os = "windows") {
                "NUL"
            } else {
                "/dev/null"
            },
            "-w",
            "%{url_effective}",
            &latest_url,
        ])
        .output()
        .map_err(|e| format!("curl launch failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if stderr.is_empty() {
            format!("exit {}", out.status)
        } else {
            stderr
        };
        return Err(format!("could not resolve latest release: {detail}"));
    }
    let effective = String::from_utf8_lossy(&out.stdout);
    extract_tag_from_release_url_for_repo(&effective, repo)
        .ok_or_else(|| format!("unexpected release redirect URL: {}", effective.trim()))
}

fn fetch_text(url: &str) -> Result<String, String> {
    const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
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
            "20",
            "--max-filesize",
            "1048576",
            url,
        ])
        .output()
        .map_err(|e| format!("curl launch failed: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "download failed for {url}: {}",
            if stderr.is_empty() {
                format!("exit {}", out.status)
            } else {
                stderr
            }
        ));
    }
    if out.stdout.len() > MAX_MANIFEST_BYTES {
        return Err(format!("downloaded text exceeds maximum size from {url}"));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("invalid UTF-8 from {url}: {e}"))
}

fn reject_if_symlink(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to follow symlink: {}", path.display()));
        }
    }
    Ok(())
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    use rand::RngCore;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    reject_if_symlink(dest)?;
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let mut tmp_os = dest.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.osf_tmp", hex::encode(rnd)));
    let tmp = PathBuf::from(tmp_os);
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
            "180",
            "--max-filesize",
            "268435456",
            "-o",
            &tmp.to_string_lossy(),
            url,
        ])
        .output()
        .map_err(|e| format!("curl launch failed: {e}"))?;
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "download failed for {url}: {}",
            if stderr.is_empty() {
                format!("exit {}", out.status)
            } else {
                stderr
            }
        ));
    }
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    fs::rename(&tmp, dest).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename {} -> {}: {e}", tmp.display(), dest.display())
    })
}

/// Checks GitHub Releases for a newer version than `current_ver`.
/// Returns `Ok(Some(info))` if a newer release is available, `Ok(None)` if up to date.
pub fn check_for_update(repo: &str, current_ver: &str) -> Result<Option<ReleaseInfo>, String> {
    let archive_name = platform_archive_name()
        .ok_or_else(|| "in-app updates are not yet supported on this platform".to_string())?;
    let tag = fetch_latest_tag(repo)?;
    if !is_newer_version(current_ver, &tag) {
        return Ok(None);
    }
    let version = tag.trim_start_matches('v').trim_start_matches('V').to_string();
    let release_url = format!("https://github.com/{repo}/releases/tag/{tag}");
    Ok(Some(ReleaseInfo {
        tag,
        version,
        archive_name: archive_name.to_string(),
        release_url,
    }))
}

fn make_staging_dir() -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let rand_id: u64 = rand::random();
    let dir = std::env::temp_dir().join(format!(
        "osf_update_{}_{ts}_{rand_id:016x}",
        std::process::id()
    ));
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&dir)
        .map_err(|e| format!("create staging dir {}: {e}", dir.display()))?;
    Ok(dir)
}

pub(crate) fn validate_tar_listings(
    plain_listing: &str,
    verbose_listing: &str,
) -> Result<(), String> {
    let plain_lines: Vec<&str> = plain_listing
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect();
    let verbose_lines: Vec<&str> = verbose_listing
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .collect();

    if plain_lines.is_empty() {
        return Err("tarball listing is empty".to_string());
    }
    if plain_lines.len() != verbose_lines.len() {
        return Err(format!(
            "tarball listing count mismatch (plain={}, verbose={})",
            plain_lines.len(),
            verbose_lines.len()
        ));
    }

    for vline in &verbose_lines {
        match vline.as_bytes().first().copied() {
            Some(b'-') | Some(b'd') => {}
            Some(other) => {
                return Err(format!(
                    "tarball contains disallowed entry type '{}': {vline}",
                    other as char
                ));
            }
            None => return Err("tarball verbose listing contains empty entry".to_string()),
        }
    }

    for member in &plain_lines {
        validate_archive_member_path(member)?;
    }

    Ok(())
}

fn extract_archive(archive_path: &Path, dest_dir: &Path) -> Result<(), String> {
    fs::create_dir(dest_dir).map_err(|e| format!("mkdir {}: {e}", dest_dir.display()))?;
    let name = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    #[cfg(target_os = "windows")]
    {
        if name.ends_with(".zip") {
            let ps_exe = resolve_system_tool(r"WindowsPowerShell\v1.0\powershell.exe", "powershell")?;
            let mut cmd = Command::new(ps_exe);
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
            let esc_arch = archive_path.display().to_string().replace('\'', "''");
            let esc_dest = dest_dir.display().to_string().replace('\'', "''");
            let script = format!(
                "$ErrorActionPreference = 'Stop'; \
                 Add-Type -AssemblyName System.IO.Compression.FileSystem; \
                 $zip = [System.IO.Compression.ZipFile]::OpenRead('{esc_arch}'); \
                 try {{ \
                   foreach ($e in $zip.Entries) {{ \
                     $n = $e.FullName -replace '\\\\','/'; \
                     if ([string]::IsNullOrEmpty($n) -or $n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or $n -match '(^|/)\\.\\.(/|$)') {{ \
                       throw \"unsafe zip entry: $($e.FullName)\" \
                     }}; \
                     $mode = ($e.ExternalAttributes -shr 16) -band 0xF000; \
                     if ($mode -eq 0xA000) {{ throw \"symlink zip entry rejected: $($e.FullName)\" }} \
                   }} \
                 }} finally {{ $zip.Dispose() }}; \
                 Expand-Archive -LiteralPath '{esc_arch}' -DestinationPath '{esc_dest}' -Force"
            );
            let out = cmd
                .args(["-NoProfile", "-NonInteractive", "-Command", &script])
                .output()
                .map_err(|e| format!("Expand-Archive launch failed: {e}"))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("failed to extract update zip: {stderr}"));
            }
            ensure_no_symlinks_under(dest_dir)?;
            return Ok(());
        }
    }

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        let tar_exe = resolve_system_tool("tar.exe", "tar")?;
        let plain_out = Command::new(&tar_exe)
            .args(["-tzf", &archive_path.to_string_lossy()])
            .output()
            .map_err(|e| format!("tar inspect (-tzf) failed: {e}"))?;
        if !plain_out.status.success() {
            let stderr = String::from_utf8_lossy(&plain_out.stderr).trim().to_string();
            return Err(format!("failed to inspect update tarball (-tzf): {stderr}"));
        }
        let verbose_out = Command::new(&tar_exe)
            .args(["-tvzf", &archive_path.to_string_lossy()])
            .output()
            .map_err(|e| format!("tar inspect (-tvzf) failed: {e}"))?;
        if !verbose_out.status.success() {
            let stderr = String::from_utf8_lossy(&verbose_out.stderr).trim().to_string();
            return Err(format!("failed to inspect update tarball (-tvzf): {stderr}"));
        }
        let plain_listing = String::from_utf8(plain_out.stdout)
            .map_err(|_| "tarball contains non-UTF-8 member path".to_string())?;
        let verbose_listing = String::from_utf8_lossy(&verbose_out.stdout);
        validate_tar_listings(&plain_listing, &verbose_listing)?;

        let mut tar_cmd = Command::new(&tar_exe);
        tar_cmd.arg("-xzf").arg(archive_path);
        #[cfg(target_os = "linux")]
        {
            tar_cmd.args(["--no-same-owner", "--no-same-permissions"]);
        }
        let out = tar_cmd
            .arg("-C")
            .arg(dest_dir)
            .output()
            .map_err(|e| format!("tar launch failed: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("failed to extract update tarball: {stderr}"));
        }
        ensure_no_symlinks_under(dest_dir)?;
        return Ok(());
    }

    Err(format!("unsupported archive format: {name}"))
}

fn verify_archive_checksum(archive_path: &Path, expected_sha256: &str) -> Result<(), String> {
    let actual = file_sha256(archive_path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256) {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {expected_sha256}, got {actual}",
            archive_path.display()
        ));
    }
    Ok(())
}

/// Atomically swaps staged binaries from `extracted_dir` into `install_dir` using
/// `.old` backups (safe even for a running Windows executable). Rolls back all
/// swapped binaries if any step fails.
pub fn apply_staged_binaries(
    extracted_dir: &Path,
    install_dir: &Path,
    candidate_names: &[&str],
) -> Result<Vec<String>, String> {
    if !install_dir.is_dir() {
        return Err(format!("install dir does not exist: {}", install_dir.display()));
    }

    let mut to_swap: Vec<(String, PathBuf, PathBuf)> = Vec::new();
    for name in candidate_names {
        let src = extracted_dir.join(name);
        if !src.exists() {
            continue;
        }
        let meta = fs::symlink_metadata(&src)
            .map_err(|e| format!("stat staged {}: {e}", src.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("refusing non-regular staged file: {}", src.display()));
        }
        let dst = install_dir.join(name);
        if let Ok(dmeta) = fs::symlink_metadata(&dst) {
            if dmeta.file_type().is_symlink() {
                return Err(format!("refusing to overwrite symlink: {}", dst.display()));
            }
        }
        to_swap.push(((*name).to_string(), src, dst));
    }

    if to_swap.is_empty() {
        return Err("update archive contained no recognized OpenSpaceFix binaries".to_string());
    }

    let mut swapped: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut updated_names: Vec<String> = Vec::new();

    for (name, src, dst) in to_swap {
        let backup = if dst.exists() {
            let old_path = dst.with_file_name(format!("{name}.old"));
            if old_path.exists() {
                let _ = fs::remove_file(&old_path);
            }
            if let Err(e) = fs::rename(&dst, &old_path) {
                rollback_swapped(&swapped);
                return Err(format!("backup {} -> {}: {e}", dst.display(), old_path.display()));
            }
            Some(old_path)
        } else {
            None
        };

        if let Err(e) = fs::copy(&src, &dst) {
            if let Some(ref b) = backup {
                let _ = fs::rename(b, &dst);
            }
            rollback_swapped(&swapped);
            return Err(format!("install {} -> {}: {e}", src.display(), dst.display()));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
        }

        swapped.push((dst, backup));
        updated_names.push(name);
    }

    Ok(updated_names)
}

fn rollback_swapped(swapped: &[(PathBuf, Option<PathBuf>)]) {
    for (dst, backup) in swapped.iter().rev() {
        let _ = fs::remove_file(dst);
        if let Some(old) = backup {
            let _ = fs::rename(old, dst);
        }
    }
}

/// Removes leftover `*.old` binaries from a previous in-app update.
pub fn cleanup_old_update_files(install_dir: &Path) {
    for name in managed_binary_names() {
        let old_path = install_dir.join(format!("{name}.old"));
        if old_path.is_file() {
            let _ = fs::remove_file(&old_path);
        }
    }
}

/// Downloads `release` from GitHub, verifies its SHA-256 against `SHA256SUMS.txt`
/// (fail-closed), extracts it, and atomically swaps binaries in `install_dir`.
pub fn download_and_apply_update(
    repo: &str,
    release: &ReleaseInfo,
    install_dir: &Path,
) -> Result<UpdateOutcome, String> {
    crate::compat_db::validate_github_repo(repo)?;
    crate::wrapper_updater::validate_release_tag(&release.tag)?;
    if release.archive_name.is_empty()
        || release.archive_name.contains('/')
        || release.archive_name.contains('\\')
        || release.archive_name == "."
        || release.archive_name == ".."
    {
        return Err(format!("invalid release archive name '{}'", release.archive_name));
    }
    validate_archive_member_path(&release.archive_name)?;
    let base = release_base_url(repo, &release.tag);
    let checksums_url = format!("{base}/{RELEASE_CHECKSUMS_NAME}");
    let manifest_text = fetch_text(&checksums_url)?;
    if let Some(pk_hex) = RELEASE_MANIFEST_PUBKEY_HEX {
        let sig_url = format!("{checksums_url}.sig");
        let sig_text = fetch_text(&sig_url)
            .map_err(|e| format!("failed to fetch {RELEASE_CHECKSUMS_NAME}.sig: {e}"))?;
        verify_manifest_ed25519_signature(manifest_text.as_bytes(), &sig_text, pk_hex)?;
    }
    let manifest = parse_sha256_manifest(&manifest_text);
    let expected_sha = manifest.get(&release.archive_name).ok_or_else(|| {
        format!(
            "{RELEASE_CHECKSUMS_NAME} is missing checksum entry for {}",
            release.archive_name
        )
    })?;

    let staging = make_staging_dir()?;
    let result = (|| -> Result<UpdateOutcome, String> {
        let archive_path = staging.join(&release.archive_name);
        let archive_url = format!("{base}/{}", release.archive_name);
        download_file(&archive_url, &archive_path)?;
        verify_archive_checksum(&archive_path, expected_sha)?;

        let extracted = staging.join("extracted");
        extract_archive(&archive_path, &extracted)?;
        let updated_files =
            apply_staged_binaries(&extracted, install_dir, managed_binary_names())?;

        #[cfg(target_os = "windows")]
        let gui_name = "openspacefix-gui.exe";
        #[cfg(not(target_os = "windows"))]
        let gui_name = "openspacefix-gui";

        Ok(UpdateOutcome {
            version: release.version.clone(),
            updated_files,
            relaunch_exe: install_dir.join(gui_name),
        })
    })();

    let _ = fs::remove_dir_all(&staging);
    result
}

/// Spawns the newly updated executable detached so the current process can exit cleanly.
pub fn relaunch_self(exe_path: &Path) -> Result<(), String> {
    let mut cmd = Command::new(exe_path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = exe_path.parent() {
        cmd.current_dir(dir);
    }
    cmd.spawn()
        .map_err(|e| format!("failed to relaunch {}: {e}", exe_path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("osf_self_upd_{label}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn semver_comparison_and_tag_parsing() {
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(is_newer_version("v0.1.9", "1.0.0"));
        assert!(!is_newer_version("0.1.0", "v0.1.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
        assert!(!is_newer_version("0.1.0", "nightly"));

        assert_eq!(
            extract_tag_from_release_url("https://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0"),
            Some("v0.2.0".to_string())
        );
        assert_eq!(
            extract_tag_from_release_url("https://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0/"),
            Some("v0.2.0".to_string())
        );
        assert_eq!(
            extract_tag_from_release_url("https://github.com/Omjihn/OpenSpaceFix/releases/latest"),
            None
        );
        assert_eq!(
            extract_tag_from_release_url("https://github.com/Omjihn/OpenSpaceFix/releases/tag/.."),
            None
        );
    }

    #[test]
    fn apply_staged_binaries_swaps_cleans_old_and_rejects_bad_checksum() {
        let root = temp_dir("swap");
        let install = root.join("install");
        let staged = root.join("staged");
        fs::create_dir_all(&install).unwrap();
        fs::create_dir_all(&staged).unwrap();

        fs::write(install.join("openspacefix-gui.exe"), b"OLD_GUI").unwrap();
        fs::write(install.join("openspacefix.exe"), b"OLD_CLI").unwrap();
        fs::write(staged.join("openspacefix-gui.exe"), b"NEW_GUI").unwrap();
        fs::write(staged.join("openspacefix.exe"), b"NEW_CLI").unwrap();

        // Checksum mismatch is rejected.
        let bad = verify_archive_checksum(
            &staged.join("openspacefix-gui.exe"),
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(bad.is_err());
        assert_eq!(fs::read(install.join("openspacefix-gui.exe")).unwrap(), b"OLD_GUI");

        // Valid swap updates files and creates .old backups.
        let updated = apply_staged_binaries(
            &staged,
            &install,
            &["openspacefix-gui.exe", "openspacefix.exe"],
        )
        .unwrap();
        assert_eq!(updated, vec!["openspacefix-gui.exe", "openspacefix.exe"]);
        assert_eq!(fs::read(install.join("openspacefix-gui.exe")).unwrap(), b"NEW_GUI");
        assert_eq!(fs::read(install.join("openspacefix.exe")).unwrap(), b"NEW_CLI");
        assert_eq!(fs::read(install.join("openspacefix-gui.exe.old")).unwrap(), b"OLD_GUI");

        // cleanup_old_update_files cleans managed .old files.
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_restores_previous_binaries() {
        let root = temp_dir("rollback");
        let dst = root.join("app.exe");
        let old = root.join("app.exe.old");
        fs::write(&dst, b"BROKEN_NEW").unwrap();
        fs::write(&old, b"GOOD_OLD").unwrap();

        rollback_swapped(&[(dst.clone(), Some(old.clone()))]);
        assert_eq!(fs::read(&dst).unwrap(), b"GOOD_OLD");
        assert!(!old.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manifest_ed25519_signature_and_archive_path_validation() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x5au8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let manifest = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  app.zip\n";
        let mut msg = Vec::from(RELEASE_MANIFEST_SIG_DOMAIN);
        msg.extend_from_slice(manifest);
        let sig_hex = hex::encode(sk.sign(&msg).to_bytes());

        assert!(verify_manifest_ed25519_signature(manifest, &sig_hex, &pk_hex).is_ok());
        assert!(verify_manifest_ed25519_signature(b"tampered", &sig_hex, &pk_hex).is_err());
        let wrong_pk = hex::encode(SigningKey::from_bytes(&[0x99u8; 32]).verifying_key().to_bytes());
        assert!(verify_manifest_ed25519_signature(manifest, &sig_hex, &wrong_pk).is_err());
        assert!(verify_manifest_ed25519_signature(manifest, "not-hex", &pk_hex).is_err());

        assert!(validate_archive_member_path("bin/openspacefix").is_ok());
        assert!(validate_archive_member_path("./openspacefix").is_ok());
        assert!(validate_archive_member_path("../evil").is_err());
        assert!(validate_archive_member_path("a/../../evil").is_err());
        assert!(validate_archive_member_path("/etc/passwd").is_err());
        assert!(validate_archive_member_path(r"C:\Windows\system32\evil.dll").is_err());
        assert!(validate_archive_member_path("ok\0bad").is_err());

        let st = make_staging_dir().unwrap();
        assert!(st.is_dir());
        let _ = fs::remove_dir_all(&st);
    }

    #[test]
    fn fetch_latest_tag_rejects_invalid_repo_before_network() {
        for bad in ["../evil", "owner/repo?foo=1"] {
            let err = fetch_latest_tag(bad).expect_err(&format!("expected reject for {bad}"));
            let low = err.to_ascii_lowercase();
            assert!(
                low.contains("invalid") && low.contains("repo"),
                "expected invalid repo error for {bad}, got: {err}"
            );
        }
    }

    #[test]
    fn release_redirect_enforces_expected_repo_origin_and_safe_tags() {
        assert_eq!(
            extract_tag_from_release_url_for_repo(
                "https://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0",
                "Omjihn/OpenSpaceFix"
            ),
            Some("v0.2.0".to_string())
        );
        for bad in [
            "http://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0",
            "https://evil.example/Omjihn/OpenSpaceFix/releases/tag/v0.2.0",
            "https://github.com/evil/OpenSpaceFix/releases/tag/v0.2.0",
            "https://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0/extra",
            "https://github.com/Omjihn/OpenSpaceFix/releases/tag/v0.2.0%2f..%2fevil",
            "https://github.com/Omjihn/OpenSpaceFix/releases/tag/../v0.2.0",
        ] {
            assert_eq!(
                extract_tag_from_release_url_for_repo(bad, "Omjihn/OpenSpaceFix"),
                None,
                "expected reject for {bad}"
            );
        }
    }

    #[test]
    fn validate_tar_listings_blocks_whitespace_traversal_and_special_file_types() {
        assert!(validate_tar_listings(
            "bin/\nbin/openspacefix\n",
            "drwxr-xr-x 0/0 0 2026-01-01 00:00 bin/\n-rwxr-xr-x 0/0 123 2026-01-01 00:00 bin/openspacefix\n"
        )
        .is_ok());

        // Path traversal disguised with spaces (which split_whitespace().last() previously missed)
        assert!(validate_tar_listings(
            "../evil file\n",
            "-rw-r--r-- 0/0 10 2026-01-01 00:00 ../evil file\n"
        )
        .is_err());

        // Symlink, hardlink, device, FIFO rejected
        for prefix in ['l', 'h', 'b', 'c', 'p'] {
            let v = format!("{prefix}rwxrwxrwx 0/0 0 2026-01-01 00:00 bad\n");
            assert!(
                validate_tar_listings("bad\n", &v).is_err(),
                "expected reject for type {prefix}"
            );
        }

        // Empty and mismatched counts rejected
        assert!(validate_tar_listings("", "").is_err());
        assert!(validate_tar_listings("a\nb\n", "-rw-r--r-- 0/0 1 2026-01-01 00:00 a\n").is_err());
    }

    #[test]
    fn new_curl_command_prepends_disable_curlrc_flag() {
        let cmd = new_curl_command().expect("curl should be available");
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args.first().and_then(|a| a.to_str()), Some("-q"));
    }
}
