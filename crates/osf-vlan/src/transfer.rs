use crate::cdc::{chunk_file_blocking, CdcChunk, CDC_MAX_CHUNK, CDC_MIN_CHUNK, DELTA_FILE_MIN_BYTES};
use crate::crypto::{parse_pubkey_hex, verify_ed25519_strict, NodeIdentity};
use crate::userspace_net::UserspaceNetHandle;
use anyhow::{anyhow, bail, Context, Result};
use osf_core::rendezvous::normalize_room_code;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Semaphore};

/// Reserved TCP port inside the encrypted `osf-vlan` subnet for E2EE file & folder transfers.
pub const OSF_FILE_TRANSFER_PORT: u16 = crate::presets::OSF_FILE_TRANSFER_PORT;
pub const OSFT_MAGIC: [u8; 4] = *b"OSFT";
pub const OSFT_VERSION: u8 = 1;
pub const OSFT_VERSION_V2: u8 = 2;

const MAX_CONTROL_FRAME_LEN: usize = 4 * 1024 * 1024;
const MAX_OFFER_FRAME_LEN: usize = 64 * 1024;
const MAX_MANIFEST_FILES: usize = 100_000;
const MAX_MANIFEST_DIRS: usize = 10_000;
const MAX_CONCURRENT_TRANSFERS: usize = 8;
const MAX_PHASE_FRAMES_PER_CALL: usize = 10_000;
const CHUNK_SIZE: usize = 256 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const ACCEPT_WAIT_TIMEOUT: Duration = Duration::from_secs(300);
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

const TAG_DIR: u8 = 0x01;
const TAG_FILE_START: u8 = 0x02;
const TAG_FILE_END: u8 = 0x03;
const TAG_COMPLETE: u8 = 0x04;
const TAG_CANCEL: u8 = 0x05;
const TAG_ACK: u8 = 0x06;
const TAG_MANIFEST: u8 = 0x07;
const TAG_DIFF_REQUEST: u8 = 0x08;
const TAG_PHASE_PROGRESS: u8 = 0x09;
const TAG_FILE_DELTA_START: u8 = 0x0A;
const TAG_FILE_DELTA_MAP: u8 = 0x0B;
const TAG_FILE_DELTA_REQ: u8 = 0x0C;
const TAG_FILE_DELTA_CHUNK: u8 = 0x0D;

const MANIFEST_CHUNK_ENTRIES: usize = 2_000;
const DELTA_CHUNK_MAP_ENTRIES: usize = 2_000;
const PHASE_PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferOffer {
    pub transfer_id: String,
    pub sender_name: String,
    pub item_name: String,
    pub is_folder: bool,
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    #[serde(default)]
    pub supports_diff: bool,
    #[serde(default)]
    pub supports_delta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferReply {
    pub accepted: bool,
    pub reason: Option<String>,
    #[serde(default)]
    pub request_manifest: bool,
    #[serde(default)]
    pub enable_delta: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFileEntry {
    pub rel_path: String,
    pub size: u64,
    pub sha256_hex: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffSummary {
    pub skipped_files: u64,
    pub skipped_bytes: u64,
    pub updated_files: u64,
    pub delta_reused_bytes: u64,
    pub extra_files: Vec<String>,
    pub extra_dirs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferDecision {
    /// For a single file, `save_path` is the exact destination file path.
    /// For a folder, `save_path` is the chosen parent folder (contents land in `save_path/<item_name>`).
    Accept { save_path: PathBuf },
    Decline { reason: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub files_completed: u64,
    pub total_files: u64,
    pub current_item: String,
    pub bytes_per_sec: f64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferOutcome {
    pub transfer_id: String,
    pub overall_sha256_hex: String,
    pub bytes_transferred: u64,
    pub files_transferred: u64,
    pub saved_path: Option<PathBuf>,
    pub diff_summary: Option<DiffSummary>,
}

/// Optional Ed25519 sender authentication material for `OSFT` v2 challenge-response.
#[derive(Clone)]
pub struct TransferSenderAuth {
    pub room_code: String,
    pub identity: NodeIdentity,
}

#[derive(Debug, Serialize, Deserialize)]
struct OfferAuthChallenge {
    challenge_nonce_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct OfferAuthResponse {
    pubkey_hex: String,
    sig_hex: String,
}

fn osft_auth_transcript(
    room_code: &str,
    challenge_nonce: &[u8; 32],
    offer: &TransferOffer,
) -> [u8; 32] {
    let norm_room = normalize_room_code(room_code)
        .unwrap_or_else(|_| room_code.trim().to_ascii_uppercase());
    let mut hasher = Sha256::new();
    hasher.update(b"OSFT-AUTH-V2\0");
    hasher.update(norm_room.as_bytes());
    hasher.update(b"\0");
    hasher.update(challenge_nonce);
    hasher.update(offer.transfer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(offer.item_name.as_bytes());
    hasher.update(b"\0");
    hasher.update([u8::from(offer.is_folder)]);
    hasher.update(offer.total_bytes.to_le_bytes());
    hasher.update(offer.file_count.to_le_bytes());
    hasher.update(offer.dir_count.to_le_bytes());
    hasher.finalize().into()
}

#[derive(Debug)]
pub struct IncomingTransferRequest {
    pub offer: TransferOffer,
    pub peer_ip: Ipv4Addr,
    /// Ed25519 public key (lowercase 64-hex) verified via `OSFT` v2 challenge-response.
    /// `None` for legacy v1 transfers (must NEVER be eligible for auto-accept).
    pub verified_pubkey_hex: Option<String>,
    pub decision_tx: oneshot::Sender<TransferDecision>,
    pub cancel: Arc<AtomicBool>,
}

#[derive(Debug, Serialize, Deserialize)]
struct DirFrame {
    rel_path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileStartFrame {
    rel_path: String,
    size: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileEndFrame {
    sha256_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CompleteFrame {
    overall_sha256_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct CancelFrame {
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct AckFrame {
    verified: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestChunkFrame {
    #[serde(default)]
    dirs: Vec<String>,
    #[serde(default)]
    files: Vec<ManifestFileEntry>,
    done: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiffRequestChunkFrame {
    #[serde(default)]
    needed_files: Vec<String>,
    #[serde(default)]
    delta_eligible: Vec<String>,
    done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PhaseProgressFrame {
    phase: String,
    files_done: u64,
    total_files: u64,
    bytes_done: u64,
    total_bytes: u64,
    current_item: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileDeltaStartFrame {
    rel_path: String,
    size: u64,
    chunk_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeltaChunkMeta {
    len: u32,
    sha256_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileDeltaMapChunkFrame {
    #[serde(default)]
    chunks: Vec<DeltaChunkMeta>,
    done: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileDeltaReqChunkFrame {
    #[serde(default)]
    missing_indices: Vec<u32>,
    done: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileDeltaChunkHeader {
    index: u32,
    len: u32,
}

fn phase_to_progress(transfer_id: &str, p: &PhaseProgressFrame) -> TransferProgress {
    TransferProgress {
        transfer_id: transfer_id.to_string(),
        bytes_transferred: p.bytes_done,
        total_bytes: p.total_bytes,
        files_completed: p.files_done,
        total_files: p.total_files,
        current_item: format!("PHASE:{}", p.current_item),
        bytes_per_sec: 0.0,
    }
}

async fn run_blocking_with_phase<T, S, FProgress>(
    mut handle: tokio::task::JoinHandle<Result<T>>,
    mut rx: tokio::sync::mpsc::Receiver<PhaseProgressFrame>,
    stream: &mut S,
    send_remote: bool,
    transfer_id: &str,
    on_progress: &FProgress,
) -> Result<T>
where
    S: AsyncWrite + Unpin,
    FProgress: Fn(TransferProgress) + Send + Sync,
{
    loop {
        tokio::select! {
            msg = rx.recv() => {
                if let Some(p) = msg {
                    on_progress(phase_to_progress(transfer_id, &p));
                    if send_remote {
                        let _ = write_tagged_frame(stream, TAG_PHASE_PROGRESS, &p).await;
                        let _ = stream.flush().await;
                    }
                } else {
                    break handle.await.map_err(|e| anyhow!("worker task failed: {e}"))?;
                }
            }
            res = &mut handle => {
                while let Ok(p) = rx.try_recv() {
                    on_progress(phase_to_progress(transfer_id, &p));
                }
                break res.map_err(|e| anyhow!("worker task failed: {e}"))?;
            }
        }
    }
}

#[derive(Debug)]
struct ScannedFile {
    rel_path: String,
    abs_path: PathBuf,
    size: u64,
}

#[derive(Debug)]
struct ScannedSource {
    item_name: String,
    is_folder: bool,
    dirs: Vec<String>,
    files: Vec<ScannedFile>,
    total_bytes: u64,
}

/// Human-readable byte formatter for transfer progress & UI labels.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b < KB {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.2} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn has_unsafe_filename_chars(seg: &str) -> bool {
    seg.ends_with('.')
        || seg.ends_with(' ')
        || is_windows_reserved_name(seg)
        || seg.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
        })
}

/// Validates a single top-level file or folder name (must be one safe normal path segment).
pub fn sanitize_item_name(name: &str) -> Result<String> {
    if name.is_empty() || name == "." || name == ".." || has_unsafe_filename_chars(name) {
        bail!("unsafe transfer item name: {name:?}");
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name.to_string()),
        _ => bail!("transfer item name must be a single path segment: {name:?}"),
    }
}

/// Validates and normalizes a relative path sent over `OSFT`, rejecting traversal,
/// absolute/drive paths, backslashes, NUL bytes, and control characters.
pub fn sanitize_rel_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.starts_with('/') || rel.ends_with('/') || rel.contains('\\') {
        bail!("invalid relative transfer path: {rel:?}");
    }
    if rel.chars().any(|c| c == '\0' || c.is_control()) {
        bail!("control or NUL character in relative path: {rel:?}");
    }
    let mut out = PathBuf::new();
    let mut count = 0usize;
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || has_unsafe_filename_chars(seg) {
            bail!("unsafe path segment {seg:?} in {rel:?}");
        }
        let mut comps = Path::new(seg).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(s)), None) => {
                out.push(s);
                count += 1;
            }
            _ => bail!("non-normal path segment {seg:?} in {rel:?}"),
        }
    }
    if count == 0 {
        bail!("empty relative transfer path");
    }
    Ok(out)
}

fn scan_source_blocking(source: &Path) -> Result<ScannedSource> {
    let meta = std::fs::symlink_metadata(source)
        .with_context(|| format!("stat source {}", source.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to transfer top-level symlink: {}", source.display());
    }
    let raw_name = source
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("source path has no valid UTF-8 name: {}", source.display()))?;
    let item_name = sanitize_item_name(raw_name)?;

    if meta.is_file() {
        let size = meta.len();
        return Ok(ScannedSource {
            item_name: item_name.clone(),
            is_folder: false,
            dirs: Vec::new(),
            files: vec![ScannedFile {
                rel_path: item_name,
                abs_path: source.to_path_buf(),
                size,
            }],
            total_bytes: size,
        });
    }

    if !meta.is_dir() {
        bail!("source is neither a regular file nor directory: {}", source.display());
    }

    let mut dir_set: BTreeSet<String> = BTreeSet::new();
    let mut files: Vec<ScannedFile> = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(source.to_path_buf(), String::new())];

    while let Some((cur_abs, cur_rel)) = stack.pop() {
        let entries = std::fs::read_dir(&cur_abs)
            .with_context(|| format!("read directory {}", cur_abs.display()))?;
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            let fmeta = std::fs::symlink_metadata(&path)
                .with_context(|| format!("stat {}", path.display()))?;
            if fmeta.file_type().is_symlink() {
                // Skip symlinks to prevent directory loops and path escapes.
                continue;
            }
            let name = entry
                .file_name()
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 entry name in {}", cur_abs.display()))?
                .to_string();
            sanitize_item_name(&name)?;
            let rel_path = if cur_rel.is_empty() {
                name
            } else {
                format!("{cur_rel}/{name}")
            };
            if fmeta.is_dir() {
                dir_set.insert(rel_path.clone());
                stack.push((path, rel_path));
            } else if fmeta.is_file() {
                files.push(ScannedFile {
                    rel_path,
                    abs_path: path,
                    size: fmeta.len(),
                });
            }
        }
    }

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let total_bytes = files.iter().map(|f| f.size).sum();

    Ok(ScannedSource {
        item_name,
        is_folder: true,
        dirs: dir_set.into_iter().collect(),
        files,
        total_bytes,
    })
}

fn update_manifest_dir(hasher: &mut Sha256, rel_path: &str) {
    hasher.update(b"D\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
}

fn update_manifest_file(hasher: &mut Sha256, rel_path: &str, size: u64, file_sha256: &[u8]) {
    hasher.update(b"F\0");
    hasher.update(rel_path.as_bytes());
    hasher.update(b"\0");
    hasher.update(size.to_be_bytes());
    hasher.update(file_sha256);
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str).with_context(|| format!("invalid SHA-256 hex: {hex_str}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("SHA-256 hex must decode to 32 bytes"))?;
    Ok(arr)
}

fn compute_canonical_overall_sha256(
    dirs: &[String],
    files: &BTreeMap<String, (u64, [u8; 32])>,
) -> [u8; 32] {
    let mut sorted_dirs: Vec<&str> = dirs.iter().map(String::as_str).collect();
    sorted_dirs.sort_unstable();
    sorted_dirs.dedup();
    let mut hasher = Sha256::new();
    for d in sorted_dirs {
        update_manifest_dir(&mut hasher, d);
    }
    for (rel_path, (size, digest)) in files {
        update_manifest_file(&mut hasher, rel_path, *size, digest);
    }
    hasher.finalize().into()
}

fn hash_file_blocking<F>(
    path: &Path,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    mut on_bytes: F,
) -> Result<[u8; 32]>
where
    F: FnMut(u64),
{
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing to hash symlink: {}", path.display());
    }
    let mut file =
        std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        on_bytes(n as u64);
    }
    Ok(hasher.finalize().into())
}

fn normalize_cmp_key(rel: &str) -> String {
    #[cfg(target_os = "windows")]
    {
        rel.to_ascii_lowercase()
    }
    #[cfg(not(target_os = "windows"))]
    {
        rel.to_string()
    }
}

struct LocalDiffResult {
    needed_files: Vec<String>,
    delta_eligible: Vec<String>,
    skipped_files: u64,
    skipped_bytes: u64,
    file_digests: BTreeMap<String, (u64, [u8; 32])>,
    expected_digests: BTreeMap<String, (u64, [u8; 32])>,
    extra_files: Vec<String>,
    extra_dirs: Vec<String>,
}

fn diff_local_folder_blocking(
    root_dir: &Path,
    manifest_dirs: &[String],
    manifest_files: &[ManifestFileEntry],
    enable_delta: bool,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    phase_tx: Option<&tokio::sync::mpsc::Sender<PhaseProgressFrame>>,
) -> Result<LocalDiffResult> {
    let root_meta = std::fs::symlink_metadata(root_dir)
        .with_context(|| format!("stat {}", root_dir.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("destination root is not a regular directory: {}", root_dir.display());
    }

    let total_files = manifest_files.len() as u64;
    let total_bytes: u64 = manifest_files.iter().map(|f| f.size).sum();
    let mut bytes_done: u64 = 0;
    let mut last_emit = Instant::now() - PHASE_PROGRESS_INTERVAL;

    let mut needed_files = Vec::new();
    let mut delta_eligible = Vec::new();
    let mut skipped_files: u64 = 0;
    let mut skipped_bytes: u64 = 0;
    let mut file_digests: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();
    let mut expected_digests: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();
    let mut manifest_file_keys: BTreeSet<String> = BTreeSet::new();
    let mut manifest_dir_keys: BTreeSet<String> = BTreeSet::new();

    for d in manifest_dirs {
        let _ = sanitize_rel_path(d)?;
        manifest_dir_keys.insert(normalize_cmp_key(d));
    }

    for (idx, entry) in manifest_files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        let rel_buf = sanitize_rel_path(&entry.rel_path)?;
        let expected_digest = decode_sha256_hex(&entry.sha256_hex)?;
        manifest_file_keys.insert(normalize_cmp_key(&entry.rel_path));
        expected_digests.insert(entry.rel_path.clone(), (entry.size, expected_digest));

        let local_path = root_dir.join(&rel_buf);
        let mut is_regular_local = false;
        let mut unchanged = false;
        let files_done = idx as u64;

        match std::fs::symlink_metadata(&local_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                is_regular_local = true;
                if meta.len() == entry.size {
                    let mut hashed_this = 0u64;
                    let rel_name = entry.rel_path.clone();
                    match hash_file_blocking(&local_path, cancel, stop, |n| {
                        hashed_this += n;
                        bytes_done += n;
                        if let Some(tx) = phase_tx {
                            if last_emit.elapsed() >= PHASE_PROGRESS_INTERVAL {
                                let _ = tx.try_send(PhaseProgressFrame {
                                    phase: "comparing".to_string(),
                                    files_done,
                                    total_files,
                                    bytes_done: bytes_done.min(total_bytes),
                                    total_bytes,
                                    current_item: format!(
                                        "Comparing ({files_done}/{total_files}) — {rel_name}"
                                    ),
                                });
                                last_emit = Instant::now();
                            }
                        }
                    }) {
                        Ok(local_digest) => unchanged = local_digest == expected_digest,
                        Err(e) => {
                            if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
                                return Err(e);
                            }
                            bytes_done += entry.size.saturating_sub(hashed_this);
                        }
                    }
                } else {
                    bytes_done += entry.size;
                }
            }
            _ => {
                bytes_done += entry.size;
            }
        }

        if let Some(tx) = phase_tx {
            if last_emit.elapsed() >= PHASE_PROGRESS_INTERVAL || idx + 1 == manifest_files.len() {
                let done_f = (idx + 1) as u64;
                let _ = tx.try_send(PhaseProgressFrame {
                    phase: "comparing".to_string(),
                    files_done: done_f,
                    total_files,
                    bytes_done: bytes_done.min(total_bytes),
                    total_bytes,
                    current_item: format!(
                        "Comparing ({done_f}/{total_files}) — {}",
                        entry.rel_path
                    ),
                });
                last_emit = Instant::now();
            }
        }

        if unchanged {
            skipped_files += 1;
            skipped_bytes += entry.size;
            file_digests.insert(entry.rel_path.clone(), (entry.size, expected_digest));
        } else {
            needed_files.push(entry.rel_path.clone());
            if enable_delta && is_regular_local && entry.size >= DELTA_FILE_MIN_BYTES {
                delta_eligible.push(entry.rel_path.clone());
            }
        }
    }

    // Scan local destination folder for extra files/dirs absent from manifest.
    let mut extra_files = Vec::new();
    let mut extra_dirs = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root_dir.to_path_buf(), String::new())];
    while let Some((cur_abs, cur_rel)) = stack.pop() {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        let entries = match std::fs::read_dir(&cur_abs) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            let fmeta = std::fs::symlink_metadata(&path)?;
            if fmeta.file_type().is_symlink() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                continue;
            };
            if name.ends_with(".osfpart") {
                continue;
            }
            if sanitize_item_name(&name).is_err() {
                continue;
            }
            let rel_path = if cur_rel.is_empty() {
                name
            } else {
                format!("{cur_rel}/{name}")
            };
            let cmp_key = normalize_cmp_key(&rel_path);
            if fmeta.is_dir() {
                stack.push((path, rel_path.clone()));
                if !manifest_dir_keys.contains(&cmp_key) {
                    extra_dirs.push(rel_path);
                }
            } else if fmeta.is_file() && !manifest_file_keys.contains(&cmp_key) {
                extra_files.push(rel_path);
            }
        }
    }

    extra_files.sort();
    extra_dirs.sort_by(|a, b| {
        let da = a.matches('/').count();
        let db = b.matches('/').count();
        db.cmp(&da).then_with(|| b.cmp(a))
    });

    Ok(LocalDiffResult {
        needed_files,
        delta_eligible,
        skipped_files,
        skipped_bytes,
        file_digests,
        expected_digests,
        extra_files,
        extra_dirs,
    })
}

/// Safely deletes user-confirmed extra files (and removes empty extra directories deepest-first)
/// inside `root`. Rejects path traversal and symlinks at every step.
pub fn prune_extra_entries(
    root: &Path,
    extra_files: &[String],
    extra_dirs: &[String],
) -> Result<u64> {
    let root_meta = std::fs::symlink_metadata(root)
        .with_context(|| format!("stat root {}", root.display()))?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        bail!("prune root is not a regular directory: {}", root.display());
    }

    let mut deleted: u64 = 0;

    for rel in extra_files {
        let clean = sanitize_rel_path(rel)?;
        ensure_no_symlink_in_chain(root, &clean)?;
        let full = root.join(&clean);
        match std::fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to delete symlink: {}", full.display());
                }
                if meta.is_file() {
                    std::fs::remove_file(&full)
                        .with_context(|| format!("remove file {}", full.display()))?;
                    deleted += 1;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }

    let mut sorted_dirs: Vec<String> = extra_dirs.to_vec();
    sorted_dirs.sort_by(|a, b| {
        let da = a.matches('/').count();
        let db = b.matches('/').count();
        db.cmp(&da).then_with(|| b.cmp(a))
    });
    sorted_dirs.dedup();

    for rel in sorted_dirs {
        let clean = sanitize_rel_path(&rel)?;
        ensure_no_symlink_in_chain(root, &clean)?;
        let full = root.join(&clean);
        match std::fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("refusing to remove symlink directory: {}", full.display());
                }
                if meta.is_dir() {
                    // Only remove if empty so unexpected user files are never destroyed.
                    if std::fs::remove_dir(&full).is_ok() {
                        deleted += 1;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(deleted)
}

async fn send_manifest_chunks<S>(
    stream: &mut S,
    dirs: &[String],
    files: &[ManifestFileEntry],
    chunk_size: usize,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let chunk_size = chunk_size.max(1);
    let mut dir_idx = 0usize;
    let mut file_idx = 0usize;
    loop {
        let dir_end = (dir_idx + chunk_size).min(dirs.len());
        let chunk_dirs = dirs[dir_idx..dir_end].to_vec();
        dir_idx = dir_end;

        let rem_cap = chunk_size.saturating_sub(chunk_dirs.len());
        let chunk_files = if rem_cap > 0 && file_idx < files.len() {
            let file_end = (file_idx + rem_cap).min(files.len());
            let slice = files[file_idx..file_end].to_vec();
            file_idx = file_end;
            slice
        } else {
            Vec::new()
        };

        let done = dir_idx >= dirs.len() && file_idx >= files.len();
        write_tagged_frame(
            stream,
            TAG_MANIFEST,
            &ManifestChunkFrame {
                dirs: chunk_dirs,
                files: chunk_files,
                done,
            },
        )
        .await?;
        if done {
            break;
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn recv_manifest_chunks<S, FPhase>(
    stream: &mut S,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    on_phase: &FPhase,
) -> Result<(Vec<String>, Vec<ManifestFileEntry>)>
where
    S: AsyncRead + Unpin,
    FPhase: Fn(PhaseProgressFrame),
{
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let mut seen_files = BTreeSet::new();
    let mut phase_count = 0usize;
    loop {
        let (tag, payload) = read_frame_cancellable(stream, cancel, stop).await?;
        if tag == TAG_PHASE_PROGRESS {
            phase_count += 1;
            if phase_count > MAX_PHASE_FRAMES_PER_CALL {
                bail!("too many progress frames while reading manifest");
            }
            if let Ok(pf) = serde_json::from_slice::<PhaseProgressFrame>(&payload) {
                on_phase(pf);
            }
            continue;
        }
        if tag == TAG_CANCEL {
            let cf: CancelFrame = serde_json::from_slice(&payload).unwrap_or(CancelFrame {
                reason: "Cancelled by sender".to_string(),
            });
            bail!("Cancelled: {}", cf.reason);
        }
        if tag != TAG_MANIFEST {
            bail!("expected Manifest frame, got 0x{tag:02x}");
        }
        let frame: ManifestChunkFrame = serde_json::from_slice(&payload)?;
        for d in frame.dirs {
            if dirs.len() >= MAX_MANIFEST_DIRS {
                bail!("manifest exceeded maximum directory count ({MAX_MANIFEST_DIRS})");
            }
            let _ = sanitize_rel_path(&d)?;
            dirs.push(d);
        }
        for f in frame.files {
            if files.len() >= MAX_MANIFEST_FILES {
                bail!("manifest exceeded maximum file count ({MAX_MANIFEST_FILES})");
            }
            let _ = sanitize_rel_path(&f.rel_path)?;
            let _ = decode_sha256_hex(&f.sha256_hex)?;
            if !seen_files.insert(f.rel_path.clone()) {
                bail!("duplicate manifest file entry: {}", f.rel_path);
            }
            files.push(f);
        }
        if frame.done {
            break;
        }
    }
    Ok((dirs, files))
}

async fn send_diff_request_chunks<S>(
    stream: &mut S,
    needed_files: &[String],
    delta_eligible: &[String],
    chunk_size: usize,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let chunk_size = chunk_size.max(1);
    let mut n_idx = 0usize;
    let mut d_idx = 0usize;
    loop {
        let n_end = (n_idx + chunk_size).min(needed_files.len());
        let n_slice = needed_files[n_idx..n_end].to_vec();
        n_idx = n_end;

        let rem_cap = chunk_size.saturating_sub(n_slice.len());
        let d_slice = if rem_cap > 0 && d_idx < delta_eligible.len() {
            let d_end = (d_idx + rem_cap).min(delta_eligible.len());
            let s = delta_eligible[d_idx..d_end].to_vec();
            d_idx = d_end;
            s
        } else {
            Vec::new()
        };

        let done = n_idx >= needed_files.len() && d_idx >= delta_eligible.len();
        write_tagged_frame(
            stream,
            TAG_DIFF_REQUEST,
            &DiffRequestChunkFrame {
                needed_files: n_slice,
                delta_eligible: d_slice,
                done,
            },
        )
        .await?;
        if done {
            break;
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn recv_diff_request_chunks<S, FPhase>(
    stream: &mut S,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    on_phase: &FPhase,
) -> Result<(BTreeSet<String>, BTreeSet<String>)>
where
    S: AsyncRead + Unpin,
    FPhase: Fn(PhaseProgressFrame),
{
    let mut needed = BTreeSet::new();
    let mut delta_eligible = BTreeSet::new();
    let mut phase_count = 0usize;
    loop {
        let (tag, payload) = read_frame_cancellable(stream, cancel, stop).await?;
        if tag == TAG_PHASE_PROGRESS {
            phase_count += 1;
            if phase_count > MAX_PHASE_FRAMES_PER_CALL {
                bail!("too many progress frames while reading diff request");
            }
            if let Ok(pf) = serde_json::from_slice::<PhaseProgressFrame>(&payload) {
                on_phase(pf);
            }
            continue;
        }
        if tag == TAG_CANCEL {
            let cf: CancelFrame = serde_json::from_slice(&payload).unwrap_or(CancelFrame {
                reason: "Cancelled by receiver".to_string(),
            });
            bail!("Cancelled: {}", cf.reason);
        }
        if tag != TAG_DIFF_REQUEST {
            bail!("expected DiffRequest frame, got 0x{tag:02x}");
        }
        let frame: DiffRequestChunkFrame = serde_json::from_slice(&payload)?;
        for rel in frame.needed_files {
            if needed.len() >= MAX_MANIFEST_FILES {
                bail!("diff request exceeded maximum file count ({MAX_MANIFEST_FILES})");
            }
            let _ = sanitize_rel_path(&rel)?;
            needed.insert(rel);
        }
        for rel in frame.delta_eligible {
            if delta_eligible.len() >= MAX_MANIFEST_FILES {
                bail!("delta eligible list exceeded maximum file count ({MAX_MANIFEST_FILES})");
            }
            let _ = sanitize_rel_path(&rel)?;
            delta_eligible.insert(rel);
        }
        if frame.done {
            break;
        }
    }
    Ok((needed, delta_eligible))
}

async fn send_delta_map_chunks<S>(
    stream: &mut S,
    chunks: &[CdcChunk],
    chunk_size: usize,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let chunk_size = chunk_size.max(1);
    let mut idx = 0usize;
    loop {
        let end = (idx + chunk_size).min(chunks.len());
        let slice: Vec<DeltaChunkMeta> = chunks[idx..end]
            .iter()
            .map(|c| DeltaChunkMeta {
                len: c.len,
                sha256_hex: hex::encode(c.sha256),
            })
            .collect();
        idx = end;
        let done = idx >= chunks.len();
        write_tagged_frame(
            stream,
            TAG_FILE_DELTA_MAP,
            &FileDeltaMapChunkFrame {
                chunks: slice,
                done,
            },
        )
        .await?;
        if done {
            break;
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn recv_delta_map_chunks<S, FPhase>(
    stream: &mut S,
    expected_count: u32,
    max_chunks: u32,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    on_phase: &FPhase,
) -> Result<Vec<(u32, [u8; 32])>>
where
    S: AsyncRead + Unpin,
    FPhase: Fn(PhaseProgressFrame),
{
    if expected_count > max_chunks {
        bail!("delta chunk_count {expected_count} exceeds maximum allowed ({max_chunks})");
    }
    let mut out = Vec::with_capacity((expected_count as usize).min(4096));
    let mut phase_count = 0usize;
    loop {
        let (tag, payload) = read_frame_cancellable(stream, cancel, stop).await?;
        if tag == TAG_PHASE_PROGRESS {
            phase_count += 1;
            if phase_count > MAX_PHASE_FRAMES_PER_CALL {
                bail!("too many progress frames while reading delta map");
            }
            if let Ok(pf) = serde_json::from_slice::<PhaseProgressFrame>(&payload) {
                on_phase(pf);
            }
            continue;
        }
        if tag == TAG_CANCEL {
            let cf: CancelFrame = serde_json::from_slice(&payload).unwrap_or(CancelFrame {
                reason: "Cancelled by sender".to_string(),
            });
            bail!("Cancelled: {}", cf.reason);
        }
        if tag != TAG_FILE_DELTA_MAP {
            bail!("expected FileDeltaMap frame, got 0x{tag:02x}");
        }
        let frame: FileDeltaMapChunkFrame = serde_json::from_slice(&payload)?;
        for meta in frame.chunks {
            if out.len() >= expected_count as usize {
                bail!("delta map exceeded declared chunk_count ({expected_count})");
            }
            if meta.len == 0 || meta.len as usize > CDC_MAX_CHUNK {
                bail!("invalid delta chunk length {}", meta.len);
            }
            let digest = decode_sha256_hex(&meta.sha256_hex)?;
            out.push((meta.len, digest));
        }
        if frame.done {
            break;
        }
    }
    if out.len() != expected_count as usize {
        bail!(
            "delta map count mismatch: expected {expected_count}, got {}",
            out.len()
        );
    }
    Ok(out)
}

async fn send_delta_req_chunks<S>(
    stream: &mut S,
    missing_indices: &[u32],
    chunk_size: usize,
) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let chunk_size = chunk_size.max(1);
    let mut idx = 0usize;
    loop {
        let end = (idx + chunk_size).min(missing_indices.len());
        let slice = missing_indices[idx..end].to_vec();
        idx = end;
        let done = idx >= missing_indices.len();
        write_tagged_frame(
            stream,
            TAG_FILE_DELTA_REQ,
            &FileDeltaReqChunkFrame {
                missing_indices: slice,
                done,
            },
        )
        .await?;
        if done {
            break;
        }
    }
    stream.flush().await?;
    Ok(())
}

async fn recv_delta_req_chunks<S, FPhase>(
    stream: &mut S,
    chunk_count: u32,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    on_phase: &FPhase,
) -> Result<Vec<u32>>
where
    S: AsyncRead + Unpin,
    FPhase: Fn(PhaseProgressFrame),
{
    let mut set = BTreeSet::new();
    let mut phase_count = 0usize;
    loop {
        let (tag, payload) = read_frame_cancellable(stream, cancel, stop).await?;
        if tag == TAG_PHASE_PROGRESS {
            phase_count += 1;
            if phase_count > MAX_PHASE_FRAMES_PER_CALL {
                bail!("too many progress frames while reading delta request");
            }
            if let Ok(pf) = serde_json::from_slice::<PhaseProgressFrame>(&payload) {
                on_phase(pf);
            }
            continue;
        }
        if tag == TAG_CANCEL {
            let cf: CancelFrame = serde_json::from_slice(&payload).unwrap_or(CancelFrame {
                reason: "Cancelled by receiver".to_string(),
            });
            bail!("Cancelled: {}", cf.reason);
        }
        if tag != TAG_FILE_DELTA_REQ {
            bail!("expected FileDeltaReq frame, got 0x{tag:02x}");
        }
        let frame: FileDeltaReqChunkFrame = serde_json::from_slice(&payload)?;
        for i in frame.missing_indices {
            if i >= chunk_count {
                bail!("delta request index {i} out of bounds ({chunk_count})");
            }
            set.insert(i);
        }
        if frame.done {
            break;
        }
    }
    Ok(set.into_iter().collect())
}

async fn write_json_packet<S, T>(stream: &mut S, msg: &T) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_CONTROL_FRAME_LEN {
        bail!("control frame too large ({} bytes)", payload.len());
    }
    let len = payload.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    Ok(())
}

async fn write_tagged_frame<S, T>(stream: &mut S, tag: u8, msg: &T) -> Result<()>
where
    S: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = serde_json::to_vec(msg)?;
    if payload.len() > MAX_CONTROL_FRAME_LEN {
        bail!("tagged frame too large ({} bytes)", payload.len());
    }
    let len = payload.len() as u32;
    stream.write_u8(tag).await?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload).await?;
    Ok(())
}

async fn read_tagged_frame<S>(stream: &mut S) -> Result<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let tag = stream.read_u8().await?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_LEN {
        bail!("tagged frame exceeds limit ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok((tag, buf))
}

async fn wait_for_offer_reply<S>(stream: &mut S, cancel: &AtomicBool) -> Result<OfferReply>
where
    S: AsyncRead + Unpin,
{
    let deadline = Instant::now() + ACCEPT_WAIT_TIMEOUT + Duration::from_secs(10);
    let mut len_buf = [0u8; 4];
    let mut filled = 0usize;
    while filled < 4 {
        if cancel.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        if Instant::now() >= deadline {
            bail!("Timed out waiting for receiver acceptance");
        }
        match tokio::time::timeout(Duration::from_millis(200), stream.read(&mut len_buf[filled..]))
            .await
        {
            Ok(Ok(0)) => bail!("Receiver closed connection before replying"),
            Ok(Ok(n)) => filled += n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_LEN {
        bail!("offer reply exceeds limit ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("Timed out reading offer reply"))??;
    Ok(serde_json::from_slice(&buf)?)
}

/// Streams a local file or folder to an approved peer listening on `target_addr`.
pub async fn send_path_to_peer<F>(
    target_addr: SocketAddr,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    send_path_to_peer_inner(
        target_addr,
        transfer_id,
        sender_name,
        source_path,
        None,
        cancel,
        on_progress,
    )
    .await
}

/// Streams a local file or folder with Ed25519 `OSFT` v2 sender authentication.
pub async fn send_path_to_peer_authenticated<F>(
    target_addr: SocketAddr,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    auth: TransferSenderAuth,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    send_path_to_peer_inner(
        target_addr,
        transfer_id,
        sender_name,
        source_path,
        Some(auth),
        cancel,
        on_progress,
    )
    .await
}

async fn send_path_to_peer_inner<F>(
    target_addr: SocketAddr,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    auth: Option<TransferSenderAuth>,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    if cancel.load(Ordering::Relaxed) {
        bail!("Transfer cancelled");
    }

    let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(target_addr))
        .await
        .map_err(|_| anyhow!("Connection to {target_addr} timed out"))?
        .with_context(|| format!("connect to {target_addr}"))?;
    let _ = stream.set_nodelay(true);

    send_path_over_stream_inner(
        stream,
        transfer_id,
        sender_name,
        source_path,
        auth,
        cancel,
        on_progress,
    )
    .await
}

/// Streams a local file or folder over an already-connected reliable `AsyncRead + AsyncWrite`
/// stream (used by both OS TCP sockets and the TUN-less userspace `smoltcp` stack).
pub async fn send_path_over_stream<S, F>(
    stream: S,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    send_path_over_stream_inner(
        stream,
        transfer_id,
        sender_name,
        source_path,
        None,
        cancel,
        on_progress,
    )
    .await
}

/// Streams a local file or folder over an existing stream with Ed25519 `OSFT` v2 sender auth.
pub async fn send_path_over_stream_authenticated<S, F>(
    stream: S,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    auth: TransferSenderAuth,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    send_path_over_stream_inner(
        stream,
        transfer_id,
        sender_name,
        source_path,
        Some(auth),
        cancel,
        on_progress,
    )
    .await
}

async fn send_path_over_stream_inner<S, F>(
    mut stream: S,
    transfer_id: String,
    sender_name: String,
    source_path: PathBuf,
    auth: Option<TransferSenderAuth>,
    cancel: Arc<AtomicBool>,
    on_progress: F,
) -> Result<TransferOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(TransferProgress) + Send + Sync + 'static,
{
    if cancel.load(Ordering::Relaxed) {
        bail!("Transfer cancelled");
    }

    let scan_path = source_path.clone();
    let scanned = tokio::task::spawn_blocking(move || scan_source_blocking(&scan_path))
        .await
        .map_err(|e| anyhow!("scan task failed: {e}"))??;

    let total_files = scanned.files.len() as u64;
    let dir_count = scanned.dirs.len() as u64;
    let total_bytes = scanned.total_bytes;

    stream.write_all(&OSFT_MAGIC).await?;
    let version = if auth.is_some() {
        OSFT_VERSION_V2
    } else {
        OSFT_VERSION
    };
    stream.write_u8(version).await?;

    let offer = TransferOffer {
        transfer_id: transfer_id.clone(),
        sender_name,
        item_name: scanned.item_name.clone(),
        is_folder: scanned.is_folder,
        total_bytes,
        file_count: total_files,
        dir_count,
        supports_diff: scanned.is_folder,
        supports_delta: scanned.is_folder,
    };
    write_json_packet(&mut stream, &offer).await?;
    stream.flush().await?;

    if let Some(auth) = auth {
        let ch: OfferAuthChallenge =
            tokio::time::timeout(HANDSHAKE_TIMEOUT, read_json_packet_capped(&mut stream, MAX_OFFER_FRAME_LEN))
                .await
                .map_err(|_| anyhow!("Timed out waiting for OSFT v2 auth challenge"))??;
        let nonce_vec =
            hex::decode(ch.challenge_nonce_hex.trim()).context("invalid OSFT challenge nonce hex")?;
        if nonce_vec.len() != 32 {
            bail!("OSFT challenge nonce must be 32 bytes");
        }
        let mut nonce = [0u8; 32];
        nonce.copy_from_slice(&nonce_vec);
        let digest = osft_auth_transcript(&auth.room_code, &nonce, &offer);
        let sig = auth.identity.sign(&digest);
        write_json_packet(
            &mut stream,
            &OfferAuthResponse {
                pubkey_hex: auth.identity.public_key_hex(),
                sig_hex: hex::encode(sig),
            },
        )
        .await?;
        stream.flush().await?;
    }

    let reply = wait_for_offer_reply(&mut stream, &cancel).await?;
    if !reply.accepted {
        let reason = reply
            .reason
            .unwrap_or_else(|| "Declined by receiver".to_string());
        bail!("Declined: {reason}");
    }

    let use_diff = scanned.is_folder && reply.request_manifest;
    let enable_delta = use_diff && reply.enable_delta;
    let mut manifest_digests: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();
    let mut files_to_send: Vec<&ScannedFile> = Vec::new();
    let mut delta_eligible: BTreeSet<String> = BTreeSet::new();
    let mut skipped_files: u64 = 0;
    let mut skipped_bytes: u64 = 0;
    let mut delta_reused_bytes: u64 = 0;

    if use_diff {
        let init_phase = PhaseProgressFrame {
            phase: "hashing".to_string(),
            files_done: 0,
            total_files,
            bytes_done: 0,
            total_bytes,
            current_item: format!("Hashing (0/{total_files})..."),
        };
        on_progress(phase_to_progress(&transfer_id, &init_phase));
        if enable_delta {
            let _ = write_tagged_frame(&mut stream, TAG_PHASE_PROGRESS, &init_phase).await;
            let _ = stream.flush().await;
        }

        let hash_targets: Vec<(String, PathBuf, u64)> = scanned
            .files
            .iter()
            .map(|f| (f.rel_path.clone(), f.abs_path.clone(), f.size))
            .collect();
        let cancel_hash = Arc::clone(&cancel);
        let no_stop_hash = Arc::new(AtomicBool::new(false));
        let (phase_tx, phase_rx) = tokio::sync::mpsc::channel::<PhaseProgressFrame>(16);
        let hash_handle = tokio::task::spawn_blocking(move || -> Result<Vec<ManifestFileEntry>> {
            let mut out = Vec::with_capacity(hash_targets.len());
            let mut bytes_done: u64 = 0;
            let mut last_emit = Instant::now() - PHASE_PROGRESS_INTERVAL;
            let n_total = hash_targets.len() as u64;
            for (idx, (rel_path, abs_path, size)) in hash_targets.into_iter().enumerate() {
                if cancel_hash.load(Ordering::Relaxed) {
                    bail!("Transfer cancelled");
                }
                let f_idx = idx as u64;
                let rel_for_cb = rel_path.clone();
                let digest = hash_file_blocking(&abs_path, &cancel_hash, &no_stop_hash, |n| {
                    bytes_done += n;
                    if last_emit.elapsed() >= PHASE_PROGRESS_INTERVAL {
                        let _ = phase_tx.try_send(PhaseProgressFrame {
                            phase: "hashing".to_string(),
                            files_done: f_idx,
                            total_files: n_total,
                            bytes_done: bytes_done.min(total_bytes),
                            total_bytes,
                            current_item: format!("Hashing ({f_idx}/{n_total}) — {rel_for_cb}"),
                        });
                        last_emit = Instant::now();
                    }
                })?;
                let done_f = (idx + 1) as u64;
                if last_emit.elapsed() >= PHASE_PROGRESS_INTERVAL || done_f == n_total {
                    let _ = phase_tx.try_send(PhaseProgressFrame {
                        phase: "hashing".to_string(),
                        files_done: done_f,
                        total_files: n_total,
                        bytes_done: bytes_done.min(total_bytes),
                        total_bytes,
                        current_item: format!("Hashing ({done_f}/{n_total}) — {rel_path}"),
                    });
                    last_emit = Instant::now();
                }
                out.push(ManifestFileEntry {
                    rel_path,
                    size,
                    sha256_hex: hex::encode(digest),
                });
            }
            Ok(out)
        });
        let manifest_entries = run_blocking_with_phase(
            hash_handle,
            phase_rx,
            &mut stream,
            enable_delta,
            &transfer_id,
            &on_progress,
        )
        .await?;

        for entry in &manifest_entries {
            manifest_digests.insert(
                entry.rel_path.clone(),
                (entry.size, decode_sha256_hex(&entry.sha256_hex)?),
            );
        }

        send_manifest_chunks(&mut stream, &scanned.dirs, &manifest_entries, MANIFEST_CHUNK_ENTRIES).await?;

        let no_stop = AtomicBool::new(false);
        let tid_ref = transfer_id.clone();
        let (needed_set, eligible_set) =
            recv_diff_request_chunks(&mut stream, &cancel, &no_stop, &|pf| {
                on_progress(phase_to_progress(&tid_ref, &pf));
            })
            .await?;
        for rel in &needed_set {
            if !manifest_digests.contains_key(rel) {
                bail!("receiver requested unknown file: {rel}");
            }
        }
        delta_eligible = eligible_set;

        for f in &scanned.files {
            if needed_set.contains(&f.rel_path) {
                files_to_send.push(f);
            } else {
                skipped_files += 1;
                skipped_bytes += f.size;
            }
        }
    } else {
        files_to_send.extend(scanned.files.iter());
    }

    let eff_total_files = files_to_send.len() as u64;
    let eff_total_bytes: u64 = files_to_send.iter().map(|f| f.size).sum();

    let started_at = Instant::now();
    let mut last_progress_emit = Instant::now() - PROGRESS_INTERVAL;
    let mut bytes_transferred: u64 = 0;
    let mut files_completed: u64 = 0;
    let mut overall_hasher = Sha256::new();

    on_progress(TransferProgress {
        transfer_id: transfer_id.clone(),
        bytes_transferred: 0,
        total_bytes: eff_total_bytes,
        files_completed: 0,
        total_files: eff_total_files,
        current_item: if use_diff && eff_total_files == 0 {
            "Already up to date".to_string()
        } else {
            scanned.item_name.clone()
        },
        bytes_per_sec: 0.0,
    });

    for dir_rel in &scanned.dirs {
        if cancel.load(Ordering::Relaxed) {
            let _ = write_tagged_frame(
                &mut stream,
                TAG_CANCEL,
                &CancelFrame {
                    reason: "Cancelled by sender".to_string(),
                },
            )
            .await;
            let _ = stream.flush().await;
            bail!("Transfer cancelled");
        }
        write_tagged_frame(
            &mut stream,
            TAG_DIR,
            &DirFrame {
                rel_path: dir_rel.clone(),
            },
        )
        .await?;
        if !use_diff {
            update_manifest_dir(&mut overall_hasher, dir_rel);
        }
    }

    let mut buf = vec![0u8; CHUNK_SIZE];
    for file_entry in &files_to_send {
        if cancel.load(Ordering::Relaxed) {
            let _ = write_tagged_frame(
                &mut stream,
                TAG_CANCEL,
                &CancelFrame {
                    reason: "Cancelled by sender".to_string(),
                },
            )
            .await;
            let _ = stream.flush().await;
            bail!("Transfer cancelled");
        }

        if enable_delta
            && file_entry.size >= DELTA_FILE_MIN_BYTES
            && delta_eligible.contains(&file_entry.rel_path)
        {
            use tokio::io::AsyncSeekExt;
            let abs_path = file_entry.abs_path.clone();
            let fsize = file_entry.size;
            let rel_name = file_entry.rel_path.clone();
            let cancel_c = Arc::clone(&cancel);
            let stop_c = Arc::new(AtomicBool::new(false));
            let (ptx, prx) = tokio::sync::mpsc::channel::<PhaseProgressFrame>(16);
            let chunk_handle = tokio::task::spawn_blocking(move || {
                let mut done: u64 = 0;
                let mut last = Instant::now() - PHASE_PROGRESS_INTERVAL;
                chunk_file_blocking(&abs_path, &cancel_c, &stop_c, |n| {
                    done += n;
                    if last.elapsed() >= PHASE_PROGRESS_INTERVAL || done >= fsize {
                        let _ = ptx.try_send(PhaseProgressFrame {
                            phase: "chunking".to_string(),
                            files_done: files_completed,
                            total_files: eff_total_files,
                            bytes_done: done.min(fsize),
                            total_bytes: fsize,
                            current_item: format!("Chunking {rel_name}"),
                        });
                        last = Instant::now();
                    }
                })
            });
            let (chunks, file_digest) = run_blocking_with_phase(
                chunk_handle,
                prx,
                &mut stream,
                true,
                &transfer_id,
                &on_progress,
            )
            .await?;

            if let Some((_, expected_digest)) = manifest_digests.get(&file_entry.rel_path) {
                if &file_digest != expected_digest {
                    let _ = write_tagged_frame(
                        &mut stream,
                        TAG_CANCEL,
                        &CancelFrame {
                            reason: format!(
                                "File changed while sending: {}",
                                file_entry.rel_path
                            ),
                        },
                    )
                    .await;
                    let _ = stream.flush().await;
                    bail!("file changed while sending: {}", file_entry.rel_path);
                }
            }

            let chunk_count = chunks.len() as u32;
            write_tagged_frame(
                &mut stream,
                TAG_FILE_DELTA_START,
                &FileDeltaStartFrame {
                    rel_path: file_entry.rel_path.clone(),
                    size: file_entry.size,
                    chunk_count,
                },
            )
            .await?;
            send_delta_map_chunks(&mut stream, &chunks, DELTA_CHUNK_MAP_ENTRIES).await?;

            let no_stop = AtomicBool::new(false);
            let tid_ref = transfer_id.clone();
            let missing_indices =
                recv_delta_req_chunks(&mut stream, chunk_count, &cancel, &no_stop, &|pf| {
                    on_progress(phase_to_progress(&tid_ref, &pf));
                })
                .await?;
            let missing_set: BTreeSet<u32> = missing_indices.iter().copied().collect();
            let reused_here: u64 = chunks
                .iter()
                .enumerate()
                .filter(|(i, _)| !missing_set.contains(&(*i as u32)))
                .map(|(_, c)| c.len as u64)
                .sum();
            delta_reused_bytes += reused_here;
            let delta_wire_total: u64 = chunks
                .iter()
                .enumerate()
                .filter(|(i, _)| missing_set.contains(&(*i as u32)))
                .map(|(_, c)| c.len as u64)
                .sum();
            let mut delta_wire_sent: u64 = 0;

            let mut f = tokio::fs::File::open(&file_entry.abs_path)
                .await
                .with_context(|| format!("open {}", file_entry.abs_path.display()))?;
            let mut cur_off: u64 = 0;
            for idx in missing_indices {
                if cancel.load(Ordering::Relaxed) {
                    drop(stream);
                    bail!("Transfer cancelled");
                }
                let c = &chunks[idx as usize];
                if c.offset != cur_off {
                    f.seek(std::io::SeekFrom::Start(c.offset)).await?;
                    cur_off = c.offset;
                }
                write_tagged_frame(
                    &mut stream,
                    TAG_FILE_DELTA_CHUNK,
                    &FileDeltaChunkHeader {
                        index: idx,
                        len: c.len,
                    },
                )
                .await?;
                let mut rem = c.len as u64;
                while rem > 0 {
                    if cancel.load(Ordering::Relaxed) {
                        drop(stream);
                        bail!("Transfer cancelled");
                    }
                    let want = rem.min(CHUNK_SIZE as u64) as usize;
                    let n = f.read(&mut buf[..want]).await?;
                    if n == 0 {
                        bail!(
                            "file shrank while sending delta: {}",
                            file_entry.abs_path.display()
                        );
                    }
                    stream.write_all(&buf[..n]).await?;
                    rem -= n as u64;
                    cur_off += n as u64;
                    bytes_transferred += n as u64;
                    delta_wire_sent += n as u64;

                    if last_progress_emit.elapsed() >= PROGRESS_INTERVAL {
                        let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                        on_progress(TransferProgress {
                            transfer_id: transfer_id.clone(),
                            bytes_transferred: delta_wire_sent,
                            total_bytes: delta_wire_total,
                            files_completed,
                            total_files: eff_total_files,
                            current_item: format!("Delta {}", file_entry.rel_path),
                            bytes_per_sec: bytes_transferred as f64 / elapsed,
                        });
                        last_progress_emit = Instant::now();
                    }
                }
            }

            let file_sha256_hex = hex::encode(file_digest);
            write_tagged_frame(
                &mut stream,
                TAG_FILE_END,
                &FileEndFrame {
                    sha256_hex: file_sha256_hex,
                },
            )
            .await?;
            stream.flush().await?;
            files_completed += 1;

            let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
            on_progress(TransferProgress {
                transfer_id: transfer_id.clone(),
                bytes_transferred: delta_wire_sent,
                total_bytes: delta_wire_total,
                files_completed,
                total_files: eff_total_files,
                current_item: file_entry.rel_path.clone(),
                bytes_per_sec: bytes_transferred as f64 / elapsed,
            });
            last_progress_emit = Instant::now();
            continue;
        }

        write_tagged_frame(
            &mut stream,
            TAG_FILE_START,
            &FileStartFrame {
                rel_path: file_entry.rel_path.clone(),
                size: file_entry.size,
            },
        )
        .await?;

        let mut f = tokio::fs::File::open(&file_entry.abs_path)
            .await
            .with_context(|| format!("open {}", file_entry.abs_path.display()))?;
        let mut file_hasher = Sha256::new();
        let mut remaining = file_entry.size;

        while remaining > 0 {
            if cancel.load(Ordering::Relaxed) {
                drop(stream);
                bail!("Transfer cancelled");
            }
            let want = remaining.min(CHUNK_SIZE as u64) as usize;
            let n = f.read(&mut buf[..want]).await?;
            if n == 0 {
                bail!(
                    "file shrank while reading: {}",
                    file_entry.abs_path.display()
                );
            }
            stream.write_all(&buf[..n]).await?;
            file_hasher.update(&buf[..n]);
            remaining -= n as u64;
            bytes_transferred += n as u64;

            if last_progress_emit.elapsed() >= PROGRESS_INTERVAL {
                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                on_progress(TransferProgress {
                    transfer_id: transfer_id.clone(),
                    bytes_transferred,
                    total_bytes: eff_total_bytes,
                    files_completed,
                    total_files: eff_total_files,
                    current_item: file_entry.rel_path.clone(),
                    bytes_per_sec: bytes_transferred as f64 / elapsed,
                });
                last_progress_emit = Instant::now();
            }
        }

        let file_digest = file_hasher.finalize();
        if use_diff {
            if let Some((_, expected_digest)) = manifest_digests.get(&file_entry.rel_path) {
                if file_digest.as_slice() != expected_digest.as_slice() {
                    let _ = write_tagged_frame(
                        &mut stream,
                        TAG_CANCEL,
                        &CancelFrame {
                            reason: format!(
                                "File changed while sending: {}",
                                file_entry.rel_path
                            ),
                        },
                    )
                    .await;
                    let _ = stream.flush().await;
                    bail!("file changed while sending: {}", file_entry.rel_path);
                }
            }
        }
        let file_sha256_hex = hex::encode(&file_digest);
        write_tagged_frame(
            &mut stream,
            TAG_FILE_END,
            &FileEndFrame { sha256_hex: file_sha256_hex },
        )
        .await?;

        if !use_diff {
            update_manifest_file(
                &mut overall_hasher,
                &file_entry.rel_path,
                file_entry.size,
                &file_digest,
            );
        }
        files_completed += 1;

        let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
        on_progress(TransferProgress {
            transfer_id: transfer_id.clone(),
            bytes_transferred,
            total_bytes: eff_total_bytes,
            files_completed,
            total_files: eff_total_files,
            current_item: file_entry.rel_path.clone(),
            bytes_per_sec: bytes_transferred as f64 / elapsed,
        });
        last_progress_emit = Instant::now();
    }

    let overall_sha256_hex = if use_diff {
        hex::encode(compute_canonical_overall_sha256(&scanned.dirs, &manifest_digests))
    } else {
        hex::encode(overall_hasher.finalize())
    };
    write_tagged_frame(
        &mut stream,
        TAG_COMPLETE,
        &CompleteFrame {
            overall_sha256_hex: overall_sha256_hex.clone(),
        },
    )
    .await?;
    stream.flush().await?;

    let (ack_tag, ack_bytes) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, read_tagged_frame(&mut stream))
            .await
            .map_err(|_| anyhow!("Timed out waiting for receiver verification ack"))??;
    if ack_tag == TAG_CANCEL {
        let cf: CancelFrame = serde_json::from_slice(&ack_bytes).unwrap_or(CancelFrame {
            reason: "Cancelled by receiver".to_string(),
        });
        bail!("Cancelled: {}", cf.reason);
    }
    if ack_tag != TAG_ACK {
        bail!("Unexpected response frame tag from receiver: 0x{ack_tag:02x}");
    }
    let ack: AckFrame = serde_json::from_slice(&ack_bytes)?;
    if !ack.verified {
        bail!(
            "Verification failed on receiver: {}",
            ack.error.unwrap_or_else(|| "SHA-256 mismatch".to_string())
        );
    }

    let diff_summary = use_diff.then_some(DiffSummary {
        skipped_files,
        skipped_bytes,
        updated_files: files_completed,
        delta_reused_bytes,
        extra_files: Vec::new(),
        extra_dirs: Vec::new(),
    });

    Ok(TransferOutcome {
        transfer_id,
        overall_sha256_hex,
        bytes_transferred,
        files_transferred: files_completed,
        saved_path: None,
        diff_summary,
    })
}

const MAX_TRANSFER_DIRS: usize = 10_000;

fn ensure_no_symlink_in_chain(root: &Path, rel: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            bail!("refusing to traverse symlink root: {}", root.display());
        }
    }
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                bail!("refusing to traverse symlink path: {}", cur.display());
            }
        }
    }
    Ok(())
}

fn part_path_for(dest: &Path) -> PathBuf {
    use rand::RngCore;
    let mut rnd = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let mut os = dest.as_os_str().to_os_string();
    os.push(format!(".{}.osfpart", hex::encode(rnd)));
    PathBuf::from(os)
}

async fn wait_for_local_decision(
    mut decision_rx: oneshot::Receiver<TransferDecision>,
    cancel: &AtomicBool,
    stop: &AtomicBool,
) -> TransferDecision {
    let deadline = Instant::now() + ACCEPT_WAIT_TIMEOUT;
    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            return TransferDecision::Decline {
                reason: Some("Cancelled".to_string()),
            };
        }
        if Instant::now() >= deadline {
            return TransferDecision::Decline {
                reason: Some("Timed out waiting for user".to_string()),
            };
        }
        match tokio::time::timeout(Duration::from_millis(200), &mut decision_rx).await {
            Ok(Ok(decision)) => return decision,
            Ok(Err(_)) => {
                return TransferDecision::Decline {
                    reason: Some("Declined".to_string()),
                };
            }
            Err(_) => continue,
        }
    }
}

const DATA_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

async fn read_chunk_cancellable<S>(
    stream: &mut S,
    buf: &mut [u8],
    cancel: &AtomicBool,
    stop: &AtomicBool,
) -> Result<usize>
where
    S: AsyncRead + Unpin,
{
    let idle_deadline = Instant::now() + DATA_IDLE_TIMEOUT;
    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        if Instant::now() >= idle_deadline {
            bail!("Timed out waiting for data from sender (connection stalled)");
        }
        match tokio::time::timeout(Duration::from_millis(250), stream.read(buf)).await {
            Ok(Ok(0)) => bail!("Unexpected EOF from sender"),
            Ok(Ok(n)) => return Ok(n),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
}

async fn read_json_packet_capped<S, T>(stream: &mut S, max_len: usize) -> Result<T>
where
    S: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_len {
        bail!("JSON control packet exceeds limit ({len} > {max_len} bytes)");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

async fn read_frame_cancellable<S>(
    stream: &mut S,
    cancel: &AtomicBool,
    stop: &AtomicBool,
) -> Result<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let wait_started = Instant::now();
    let mut tag_buf = [0u8; 1];
    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }
        if wait_started.elapsed() >= DATA_IDLE_TIMEOUT {
            bail!("Timed out waiting for control frame");
        }
        match tokio::time::timeout(Duration::from_millis(250), stream.read(&mut tag_buf)).await {
            Ok(Ok(0)) => bail!("Unexpected EOF from sender"),
            Ok(Ok(_)) => break,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => continue,
        }
    }
    let tag = tag_buf[0];
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| anyhow!("Timed out reading frame length"))??;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_CONTROL_FRAME_LEN {
        bail!("incoming frame exceeds limit ({len} bytes)");
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("Timed out reading frame body"))??;
    Ok((tag, buf))
}

/// Handles a single incoming `OSFT` file/folder transfer over any reliable async stream.
pub async fn handle_incoming_transfer_stream<S, FIncoming, FProgress, FDone>(
    stream: S,
    peer_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    on_incoming: Arc<FIncoming>,
    on_progress: Arc<FProgress>,
    on_done: Arc<FDone>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    handle_incoming_transfer_stream_inner(
        stream,
        peer_addr,
        None,
        stop,
        on_incoming,
        on_progress,
        on_done,
    )
    .await
}

async fn handle_incoming_transfer_stream_inner<S, FIncoming, FProgress, FDone>(
    mut stream: S,
    peer_addr: SocketAddr,
    expected_room_code: Option<String>,
    stop: Arc<AtomicBool>,
    on_incoming: Arc<FIncoming>,
    on_progress: Arc<FProgress>,
    on_done: Arc<FDone>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    let peer_ip = match peer_addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => return,
    };

    let handshake = async {
        let mut magic = [0u8; 4];
        stream.read_exact(&mut magic).await?;
        if magic != OSFT_MAGIC {
            bail!("invalid OSFT magic");
        }
        let version = stream.read_u8().await?;
        if version != OSFT_VERSION && version != OSFT_VERSION_V2 {
            bail!("unsupported OSFT version {version}");
        }
        if expected_room_code.is_some() && version != OSFT_VERSION_V2 {
            bail!(
                "OSFT v1 unauthenticated transfer rejected; room requires OSFT v2 Ed25519 authentication"
            );
        }
        let offer: TransferOffer = read_json_packet_capped(&mut stream, MAX_OFFER_FRAME_LEN).await?;
        sanitize_item_name(&offer.item_name)?;

        let verified_pubkey_hex = if version == OSFT_VERSION_V2 {
            let room_code = expected_room_code.as_deref().unwrap_or("");
            let mut nonce = [0u8; 32];
            OsRng.fill_bytes(&mut nonce);
            write_json_packet(
                &mut stream,
                &OfferAuthChallenge {
                    challenge_nonce_hex: hex::encode(nonce),
                },
            )
            .await?;
            stream.flush().await?;
            let resp: OfferAuthResponse =
                read_json_packet_capped(&mut stream, MAX_OFFER_FRAME_LEN).await?;
            let pk = parse_pubkey_hex(&resp.pubkey_hex)?;
            let sig_vec = hex::decode(resp.sig_hex.trim()).context("invalid OSFT auth sig hex")?;
            if sig_vec.len() != 64 {
                bail!("OSFT auth signature must be 64 bytes");
            }
            let mut sig = [0u8; 64];
            sig.copy_from_slice(&sig_vec);
            let digest = osft_auth_transcript(room_code, &nonce, &offer);
            if !verify_ed25519_strict(&pk, &digest, &sig) {
                bail!("OSFT v2 Ed25519 sender signature verification failed");
            }
            Some(hex::encode(pk))
        } else {
            None
        };
        Ok::<(TransferOffer, Option<String>), anyhow::Error>((offer, verified_pubkey_hex))
    };

    let (offer, verified_pubkey_hex) = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await
    {
        Ok(Ok(res)) => res,
        _ => return,
    };

    let transfer_id = offer.transfer_id.clone();
    let cancel = Arc::new(AtomicBool::new(false));
    let (decision_tx, decision_rx) = oneshot::channel();

    on_incoming(IncomingTransferRequest {
        offer: offer.clone(),
        peer_ip,
        verified_pubkey_hex,
        decision_tx,
        cancel: cancel.clone(),
    });

    let decision = wait_for_local_decision(decision_rx, &cancel, &stop).await;
    let (save_path, request_manifest) = match decision {
        TransferDecision::Accept { save_path } => {
            let req_manifest = if offer.is_folder && offer.supports_diff {
                if let Ok(safe_name) = sanitize_item_name(&offer.item_name) {
                    let candidate = save_path.join(safe_name);
                    std::fs::symlink_metadata(&candidate)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
                } else {
                    false
                }
            } else {
                false
            };
            let enable_delta = req_manifest && offer.supports_delta;
            if write_json_packet(
                &mut stream,
                &OfferReply {
                    accepted: true,
                    reason: None,
                    request_manifest: req_manifest,
                    enable_delta,
                },
            )
            .await
            .is_err()
                || stream.flush().await.is_err()
            {
                on_done(transfer_id, Err(anyhow!("Connection lost while accepting offer")));
                return;
            }
            (save_path, (req_manifest, enable_delta))
        }
        TransferDecision::Decline { reason } => {
            let _ = write_json_packet(
                &mut stream,
                &OfferReply {
                    accepted: false,
                    reason,
                    request_manifest: false,
                    enable_delta: false,
                },
            )
            .await;
            let _ = stream.flush().await;
            return;
        }
    };
    let (request_manifest, enable_delta) = request_manifest;

    let mut active_part_file: Option<PathBuf> = None;
    let res = receive_transfer_body(
        &mut stream,
        &offer,
        &save_path,
        request_manifest,
        enable_delta,
        &cancel,
        &stop,
        &*on_progress,
        &mut active_part_file,
    )
    .await;

    if let Some(part) = active_part_file.take() {
        let _ = tokio::fs::remove_file(&part).await;
    }

    match res {
        Ok(outcome) => {
            let _ = write_tagged_frame(
                &mut stream,
                TAG_ACK,
                &AckFrame {
                    verified: true,
                    error: None,
                },
            )
            .await;
            let _ = stream.flush().await;
            on_done(transfer_id, Ok(outcome));
        }
        Err(err) => {
            let err_str = err.to_string();
            let _ = write_tagged_frame(
                &mut stream,
                TAG_ACK,
                &AckFrame {
                    verified: false,
                    error: Some(err_str.clone()),
                },
            )
            .await;
            let _ = stream.flush().await;
            on_done(transfer_id, Err(err));
        }
    }
}

async fn receive_transfer_body<S, FProgress>(
    stream: &mut S,
    offer: &TransferOffer,
    save_path: &Path,
    request_manifest: bool,
    enable_delta: bool,
    cancel: &Arc<AtomicBool>,
    stop: &Arc<AtomicBool>,
    on_progress: &FProgress,
    active_part_file: &mut Option<PathBuf>,
) -> Result<TransferOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
{
    let safe_root_name = sanitize_item_name(&offer.item_name)?;
    let root_dir = if offer.is_folder {
        let dir = save_path.join(&safe_root_name);
        if let Ok(meta) = std::fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() {
                bail!("refusing to write into symlink directory: {}", dir.display());
            }
        }
        tokio::fs::create_dir_all(&dir).await?;
        Some(dir)
    } else {
        if let Some(parent) = save_path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        None
    };

    let mut eff_total_bytes = offer.total_bytes;
    let mut eff_total_files = offer.file_count;
    let mut diff_dirs: Vec<String> = Vec::new();
    let mut diff_dirs_set: BTreeSet<String> = BTreeSet::new();
    let mut diff_file_digests: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();
    let mut diff_expected_digests: BTreeMap<String, (u64, [u8; 32])> = BTreeMap::new();
    let mut remaining_needed: BTreeSet<String> = BTreeSet::new();
    let mut delta_eligible_set: BTreeSet<String> = BTreeSet::new();
    let mut seen_received_files: BTreeSet<String> = BTreeSet::new();
    let mut diff_summary_opt: Option<DiffSummary> = None;

    if request_manifest {
        let rdir = root_dir
            .as_ref()
            .ok_or_else(|| anyhow!("missing root dir for diff sync"))?
            .clone();
        on_progress(TransferProgress {
            transfer_id: offer.transfer_id.clone(),
            bytes_transferred: 0,
            total_bytes: offer.total_bytes,
            files_completed: 0,
            total_files: offer.file_count,
            current_item: "PHASE:Waiting for folder manifest...".to_string(),
            bytes_per_sec: 0.0,
        });

        let (m_dirs, m_files) =
            recv_manifest_chunks(stream, cancel, stop, &|pf| {
                on_progress(phase_to_progress(&offer.transfer_id, &pf));
            })
            .await?;

        if (m_dirs.len() as u64) > offer.dir_count {
            bail!(
                "manifest exceeded offered directory count ({} > {})",
                m_dirs.len(),
                offer.dir_count
            );
        }
        if (m_files.len() as u64) > offer.file_count {
            bail!(
                "manifest exceeded offered file count ({} > {})",
                m_files.len(),
                offer.file_count
            );
        }
        let manifest_total_bytes = m_files
            .iter()
            .try_fold(0u64, |acc, f| acc.checked_add(f.size))
            .ok_or_else(|| anyhow!("manifest byte size overflow"))?;
        if manifest_total_bytes > offer.total_bytes {
            bail!(
                "manifest exceeded offered byte size ({manifest_total_bytes} > {} bytes)",
                offer.total_bytes
            );
        }

        let m_dirs_c = m_dirs.clone();
        let m_files_c = m_files.clone();
        let cancel_c = Arc::clone(cancel);
        let stop_c = Arc::clone(stop);
        let (ptx, prx) = tokio::sync::mpsc::channel::<PhaseProgressFrame>(16);
        let diff_handle = tokio::task::spawn_blocking(move || {
            diff_local_folder_blocking(
                &rdir,
                &m_dirs_c,
                &m_files_c,
                enable_delta,
                &cancel_c,
                &stop_c,
                Some(&ptx),
            )
        });
        let diff = run_blocking_with_phase(
            diff_handle,
            prx,
            stream,
            enable_delta,
            &offer.transfer_id,
            on_progress,
        )
        .await?;

        send_diff_request_chunks(
            stream,
            &diff.needed_files,
            &diff.delta_eligible,
            MANIFEST_CHUNK_ENTRIES,
        )
        .await?;

        eff_total_files = diff.needed_files.len() as u64;
        eff_total_bytes = diff
            .needed_files
            .iter()
            .filter_map(|p| diff.expected_digests.get(p).map(|(sz, _)| *sz))
            .try_fold(0u64, |acc, sz| acc.checked_add(sz))
            .ok_or_else(|| anyhow!("diff transfer byte size overflow"))?;
        if eff_total_bytes > offer.total_bytes {
            bail!(
                "diff transfer exceeded offered byte size ({eff_total_bytes} > {} bytes)",
                offer.total_bytes
            );
        }
        diff_dirs_set = m_dirs.iter().cloned().collect();
        diff_dirs = m_dirs;
        diff_file_digests = diff.file_digests;
        diff_expected_digests = diff.expected_digests;
        remaining_needed = diff.needed_files.into_iter().collect();
        delta_eligible_set = diff.delta_eligible.into_iter().collect();
        diff_summary_opt = Some(DiffSummary {
            skipped_files: diff.skipped_files,
            skipped_bytes: diff.skipped_bytes,
            updated_files: 0,
            delta_reused_bytes: 0,
            extra_files: diff.extra_files,
            extra_dirs: diff.extra_dirs,
        });
    }

    const MAX_CONSECUTIVE_BODY_PHASE_SECS: u64 = 600;
    let started_at = Instant::now();
    let mut last_progress_emit = Instant::now() - PROGRESS_INTERVAL;
    let mut bytes_transferred: u64 = 0;
    let mut files_completed: u64 = 0;
    let mut dirs_created: usize = 0;
    let mut consecutive_phase_frames: usize = 0;
    let mut phase_burst_started: Option<Instant> = None;
    let mut overall_hasher = Sha256::new();
    let mut chunk = vec![0u8; CHUNK_SIZE];

    loop {
        let (tag, payload) = read_frame_cancellable(stream, cancel, stop).await?;
        if tag == TAG_PHASE_PROGRESS {
            consecutive_phase_frames = consecutive_phase_frames.saturating_add(1);
            let burst_start = *phase_burst_started.get_or_insert_with(Instant::now);
            if consecutive_phase_frames > MAX_PHASE_FRAMES_PER_CALL {
                bail!("too many consecutive progress frames during file transfer");
            }
            if burst_start.elapsed() > Duration::from_secs(MAX_CONSECUTIVE_BODY_PHASE_SECS) {
                bail!("file transfer stalled sending only progress frames");
            }
        } else {
            consecutive_phase_frames = 0;
            phase_burst_started = None;
        }
        match tag {
            TAG_PHASE_PROGRESS => {
                if let Ok(pf) = serde_json::from_slice::<PhaseProgressFrame>(&payload) {
                    on_progress(phase_to_progress(&offer.transfer_id, &pf));
                }
            }
            TAG_FILE_DELTA_START => {
                use tokio::io::AsyncSeekExt;
                if !request_manifest || !enable_delta {
                    bail!("unexpected FileDeltaStart frame");
                }
                if files_completed >= eff_total_files {
                    bail!("transfer exceeded offered file count ({eff_total_files})");
                }
                let frame: FileDeltaStartFrame = serde_json::from_slice(&payload)?;
                if !delta_eligible_set.contains(&frame.rel_path)
                    || !remaining_needed.remove(&frame.rel_path)
                {
                    bail!(
                        "received unexpected or duplicate delta file: {}",
                        frame.rel_path
                    );
                }
                let &(exp_size, _exp_digest) = diff_expected_digests
                    .get(&frame.rel_path)
                    .ok_or_else(|| {
                        anyhow!("received unexpected delta file not in manifest: {}", frame.rel_path)
                    })?;
                if frame.size != exp_size {
                    bail!(
                        "delta size mismatch on {}: declared {}, manifest {}",
                        frame.rel_path,
                        frame.size,
                        exp_size
                    );
                }
                let max_chunks = if exp_size == 0 {
                    1
                } else {
                    ((exp_size / CDC_MIN_CHUNK as u64) + 2).min(u32::MAX as u64) as u32
                };
                if frame.chunk_count > max_chunks {
                    bail!(
                        "delta chunk_count {} exceeds max {max_chunks} for {}",
                        frame.chunk_count,
                        frame.rel_path
                    );
                }
                let rdir = root_dir
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing root dir for delta file"))?;
                let rel = sanitize_rel_path(&frame.rel_path)?;
                let dest_path = rdir.join(&rel);
                ensure_no_symlink_in_chain(rdir, &rel)?;
                if let Ok(meta) = std::fs::symlink_metadata(&dest_path) {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        bail!("delta target is missing or symlink: {}", dest_path.display());
                    }
                } else {
                    bail!("delta target missing: {}", dest_path.display());
                }

                let sender_chunks =
                    recv_delta_map_chunks(stream, frame.chunk_count, max_chunks, cancel, stop, &|pf| {
                        on_progress(phase_to_progress(&offer.transfer_id, &pf));
                    })
                    .await?;
                let mut total_chunk_len: u64 = 0;
                for (clen, _) in &sender_chunks {
                    total_chunk_len = total_chunk_len
                        .checked_add(*clen as u64)
                        .ok_or_else(|| anyhow!("delta chunk length overflow"))?;
                }
                if total_chunk_len != exp_size {
                    bail!(
                        "delta chunk sum ({total_chunk_len}) does not match expected size ({exp_size}) on {}",
                        frame.rel_path
                    );
                }

                let local_p = dest_path.clone();
                let local_len = std::fs::symlink_metadata(&dest_path)?.len();
                let rel_name = frame.rel_path.clone();
                let cancel_c = Arc::clone(cancel);
                let stop_c = Arc::clone(stop);
                let (ptx, prx) = tokio::sync::mpsc::channel::<PhaseProgressFrame>(16);
                let idx_handle = tokio::task::spawn_blocking(move || {
                    let mut done: u64 = 0;
                    let mut last = Instant::now() - PHASE_PROGRESS_INTERVAL;
                    chunk_file_blocking(&local_p, &cancel_c, &stop_c, |n| {
                        done += n;
                        if last.elapsed() >= PHASE_PROGRESS_INTERVAL || done >= local_len {
                            let _ = ptx.try_send(PhaseProgressFrame {
                                phase: "indexing".to_string(),
                                files_done: files_completed,
                                total_files: eff_total_files,
                                bytes_done: done.min(local_len),
                                total_bytes: local_len,
                                current_item: format!("Indexing {rel_name}"),
                            });
                            last = Instant::now();
                        }
                    })
                });
                let (local_chunks, _) = run_blocking_with_phase(
                    idx_handle,
                    prx,
                    stream,
                    true,
                    &offer.transfer_id,
                    on_progress,
                )
                .await?;

                let mut local_index: HashMap<[u8; 32], (u64, u32)> =
                    HashMap::with_capacity(local_chunks.len());
                for lc in local_chunks {
                    local_index.entry(lc.sha256).or_insert((lc.offset, lc.len));
                }

                let mut missing_indices: Vec<u32> = Vec::new();
                for (i, (s_len, s_digest)) in sender_chunks.iter().enumerate() {
                    let matched = local_index
                        .get(s_digest)
                        .is_some_and(|(_, l_len)| l_len == s_len);
                    if !matched {
                        missing_indices.push(i as u32);
                    }
                }
                send_delta_req_chunks(stream, &missing_indices, DELTA_CHUNK_MAP_ENTRIES).await?;

                let missing_set: BTreeSet<u32> = missing_indices.iter().copied().collect();
                let part_path = part_path_for(&dest_path);
                if let Ok(meta) = std::fs::symlink_metadata(&part_path) {
                    if meta.file_type().is_symlink() {
                        bail!("refusing to write symlink part file: {}", part_path.display());
                    }
                }
                *active_part_file = Some(part_path.clone());
                let raw_file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&part_path)
                    .await
                    .with_context(|| format!("create {}", part_path.display()))?;
                let mut out_file = BufWriter::with_capacity(CHUNK_SIZE, raw_file);
                let mut old_file = tokio::fs::File::open(&dest_path)
                    .await
                    .with_context(|| format!("open {}", dest_path.display()))?;
                let mut file_hasher = Sha256::new();
                let mut reconstructed: u64 = 0;

                for (i, (expected_len, expected_digest)) in sender_chunks.iter().enumerate() {
                    let idx_u32 = i as u32;
                    let mut c_hasher = Sha256::new();
                    if missing_set.contains(&idx_u32) {
                        let (ctag, cpayload) = read_frame_cancellable(stream, cancel, stop).await?;
                        if ctag == TAG_CANCEL {
                            let cf: CancelFrame = serde_json::from_slice(&cpayload).unwrap_or(
                                CancelFrame {
                                    reason: "Cancelled by sender".to_string(),
                                },
                            );
                            bail!("Cancelled: {}", cf.reason);
                        }
                        if ctag != TAG_FILE_DELTA_CHUNK {
                            bail!("expected FileDeltaChunk frame, got 0x{ctag:02x}");
                        }
                        let hdr: FileDeltaChunkHeader = serde_json::from_slice(&cpayload)?;
                        if hdr.index != idx_u32 || hdr.len != *expected_len {
                            bail!(
                                "delta chunk header mismatch on {} chunk {idx_u32}",
                                frame.rel_path
                            );
                        }
                        if bytes_transferred
                            .checked_add(hdr.len as u64)
                            .is_none_or(|tot| tot > eff_total_bytes)
                        {
                            bail!(
                                "transfer exceeded offered byte size ({eff_total_bytes} bytes)"
                            );
                        }
                        let mut rem = hdr.len as u64;
                        while rem > 0 {
                            let want = rem.min(CHUNK_SIZE as u64) as usize;
                            let n =
                                read_chunk_cancellable(stream, &mut chunk[..want], cancel, stop)
                                    .await?;
                            out_file.write_all(&chunk[..n]).await?;
                            c_hasher.update(&chunk[..n]);
                            file_hasher.update(&chunk[..n]);
                            rem -= n as u64;
                            bytes_transferred += n as u64;
                            reconstructed += n as u64;

                            if last_progress_emit.elapsed() >= PROGRESS_INTERVAL {
                                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                                on_progress(TransferProgress {
                                    transfer_id: offer.transfer_id.clone(),
                                    bytes_transferred: reconstructed,
                                    total_bytes: frame.size,
                                    files_completed,
                                    total_files: eff_total_files,
                                    current_item: format!("PHASE:Patching {}", frame.rel_path),
                                    bytes_per_sec: bytes_transferred as f64 / elapsed,
                                });
                                last_progress_emit = Instant::now();
                            }
                        }
                    } else {
                        let (l_off, l_len) = local_index[expected_digest];
                        old_file.seek(std::io::SeekFrom::Start(l_off)).await?;
                        let mut rem = l_len as u64;
                        while rem > 0 {
                            if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
                                bail!("Transfer cancelled");
                            }
                            let want = rem.min(CHUNK_SIZE as u64) as usize;
                            let n = old_file.read(&mut chunk[..want]).await?;
                            if n == 0 {
                                bail!(
                                    "local file truncated while reconstructing {}",
                                    frame.rel_path
                                );
                            }
                            out_file.write_all(&chunk[..n]).await?;
                            c_hasher.update(&chunk[..n]);
                            file_hasher.update(&chunk[..n]);
                            rem -= n as u64;
                            reconstructed += n as u64;
                        }
                        if let Some(ref mut ds) = diff_summary_opt {
                            ds.delta_reused_bytes += l_len as u64;
                        }
                    }
                    let got_c_digest: [u8; 32] = c_hasher.finalize().into();
                    if &got_c_digest != expected_digest {
                        bail!(
                            "delta chunk SHA-256 mismatch on {} chunk {idx_u32}",
                            frame.rel_path
                        );
                    }
                }

                drop(old_file);
                out_file.flush().await?;
                drop(out_file);

                let (end_tag, end_payload) =
                    read_frame_cancellable(stream, cancel, stop).await?;
                if end_tag == TAG_CANCEL {
                    let cf: CancelFrame = serde_json::from_slice(&end_payload).unwrap_or(
                        CancelFrame {
                            reason: "Cancelled by sender".to_string(),
                        },
                    );
                    bail!("Cancelled: {}", cf.reason);
                }
                if end_tag != TAG_FILE_END {
                    bail!("expected FileEnd frame after delta, got 0x{end_tag:02x}");
                }
                let end_frame: FileEndFrame = serde_json::from_slice(&end_payload)?;
                let actual_digest: [u8; 32] = file_hasher.finalize().into();
                let actual_hex = hex::encode(actual_digest);
                if !actual_hex.eq_ignore_ascii_case(&end_frame.sha256_hex) {
                    bail!(
                        "SHA-256 mismatch after delta on {}: expected {}, got {}",
                        frame.rel_path,
                        end_frame.sha256_hex,
                        actual_hex
                    );
                }
                if let Some((exp_size, exp_digest)) = diff_expected_digests.get(&frame.rel_path) {
                    if frame.size != *exp_size || &actual_digest != exp_digest {
                        bail!("reconstructed file does not match manifest: {}", frame.rel_path);
                    }
                } else {
                    bail!("received unexpected delta file not in manifest: {}", frame.rel_path);
                }

                if let Ok(meta) = std::fs::symlink_metadata(&dest_path) {
                    if meta.file_type().is_symlink() {
                        bail!("refusing to overwrite symlink: {}", dest_path.display());
                    }
                    tokio::fs::remove_file(&dest_path).await?;
                }
                tokio::fs::rename(&part_path, &dest_path).await?;
                *active_part_file = None;

                diff_file_digests.insert(frame.rel_path.clone(), (frame.size, actual_digest));
                files_completed += 1;

                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                on_progress(TransferProgress {
                    transfer_id: offer.transfer_id.clone(),
                    bytes_transferred,
                    total_bytes: eff_total_bytes,
                    files_completed,
                    total_files: eff_total_files,
                    current_item: frame.rel_path.clone(),
                    bytes_per_sec: bytes_transferred as f64 / elapsed,
                });
                last_progress_emit = Instant::now();
            }
            TAG_DIR => {
                if !offer.is_folder {
                    bail!("unexpected directory frame in single-file transfer");
                }
                if (dirs_created as u64) >= offer.dir_count || dirs_created >= MAX_TRANSFER_DIRS {
                    bail!(
                        "transfer exceeded offered directory count ({})",
                        offer.dir_count.min(MAX_TRANSFER_DIRS as u64)
                    );
                }
                let frame: DirFrame = serde_json::from_slice(&payload)?;
                if request_manifest && !diff_dirs_set.contains(&frame.rel_path) {
                    bail!(
                        "received unexpected directory not in manifest: {}",
                        frame.rel_path
                    );
                }
                let rel = sanitize_rel_path(&frame.rel_path)?;
                let rdir = root_dir
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing root dir"))?;
                ensure_no_symlink_in_chain(rdir, &rel)?;
                let target_dir = rdir.join(&rel);
                tokio::fs::create_dir_all(&target_dir).await?;
                dirs_created += 1;
                if !request_manifest {
                    update_manifest_dir(&mut overall_hasher, &frame.rel_path);
                }
            }
            TAG_FILE_START => {
                let frame: FileStartFrame = serde_json::from_slice(&payload)?;
                if files_completed >= eff_total_files {
                    bail!("transfer exceeded offered file count ({eff_total_files})");
                }
                if request_manifest {
                    if !remaining_needed.remove(&frame.rel_path) {
                        bail!(
                            "received unrequested or duplicate file in diff sync: {}",
                            frame.rel_path
                        );
                    }
                } else if !seen_received_files.insert(frame.rel_path.clone()) {
                    bail!("received duplicate file path in transfer: {}", frame.rel_path);
                }
                if bytes_transferred
                    .checked_add(frame.size)
                    .is_none_or(|tot| tot > eff_total_bytes)
                {
                    bail!(
                        "transfer exceeded offered byte size ({eff_total_bytes} bytes)"
                    );
                }
                let dest_path = if let Some(ref rdir) = root_dir {
                    let rel = sanitize_rel_path(&frame.rel_path)?;
                    ensure_no_symlink_in_chain(rdir, &rel)?;
                    let full = rdir.join(&rel);
                    if let Some(parent) = full.parent() {
                        tokio::fs::create_dir_all(parent).await?;
                    }
                    full
                } else {
                    if files_completed > 0 {
                        bail!("unexpected extra file in single-file transfer");
                    }
                    save_path.to_path_buf()
                };

                if let Ok(meta) = std::fs::symlink_metadata(&dest_path) {
                    if meta.file_type().is_symlink() {
                        bail!("refusing to overwrite symlink: {}", dest_path.display());
                    }
                }

                let part_path = part_path_for(&dest_path);
                if let Ok(meta) = std::fs::symlink_metadata(&part_path) {
                    if meta.file_type().is_symlink() {
                        bail!("refusing to write symlink part file: {}", part_path.display());
                    }
                }
                *active_part_file = Some(part_path.clone());
                let raw_file = tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&part_path)
                    .await
                    .with_context(|| format!("create {}", part_path.display()))?;
                let mut out_file = BufWriter::with_capacity(CHUNK_SIZE, raw_file);

                let mut file_hasher = Sha256::new();
                let mut remaining = frame.size;
                while remaining > 0 {
                    let want = remaining.min(CHUNK_SIZE as u64) as usize;
                    let n =
                        read_chunk_cancellable(stream, &mut chunk[..want], cancel, stop).await?;
                    out_file.write_all(&chunk[..n]).await?;
                    file_hasher.update(&chunk[..n]);
                    remaining -= n as u64;
                    bytes_transferred += n as u64;

                    if last_progress_emit.elapsed() >= PROGRESS_INTERVAL {
                        let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                        on_progress(TransferProgress {
                            transfer_id: offer.transfer_id.clone(),
                            bytes_transferred,
                            total_bytes: eff_total_bytes,
                            files_completed,
                            total_files: eff_total_files,
                            current_item: frame.rel_path.clone(),
                            bytes_per_sec: bytes_transferred as f64 / elapsed,
                        });
                        last_progress_emit = Instant::now();
                    }
                }
                out_file.flush().await?;
                drop(out_file);

                let (end_tag, end_payload) =
                    read_frame_cancellable(stream, cancel, stop).await?;
                if end_tag == TAG_CANCEL {
                    let cf: CancelFrame = serde_json::from_slice(&end_payload).unwrap_or(
                        CancelFrame {
                            reason: "Cancelled by sender".to_string(),
                        },
                    );
                    bail!("Cancelled: {}", cf.reason);
                }
                if end_tag != TAG_FILE_END {
                    bail!("expected FileEnd frame, got 0x{end_tag:02x}");
                }
                let end_frame: FileEndFrame = serde_json::from_slice(&end_payload)?;
                let actual_digest: [u8; 32] = file_hasher.finalize().into();
                let actual_hex = hex::encode(actual_digest);
                if !actual_hex.eq_ignore_ascii_case(&end_frame.sha256_hex) {
                    bail!(
                        "SHA-256 mismatch on {}: expected {}, got {}",
                        frame.rel_path,
                        end_frame.sha256_hex,
                        actual_hex
                    );
                }
                if request_manifest {
                    if let Some((exp_size, exp_digest)) = diff_expected_digests.get(&frame.rel_path) {
                        if frame.size != *exp_size || &actual_digest != exp_digest {
                            bail!("received file does not match manifest: {}", frame.rel_path);
                        }
                    } else {
                        bail!("received unexpected file not in manifest: {}", frame.rel_path);
                    }
                }

                // On Windows, `rename` fails if the destination already exists.
                if let Ok(meta) = std::fs::symlink_metadata(&dest_path) {
                    if meta.file_type().is_symlink() {
                        bail!("refusing to overwrite symlink: {}", dest_path.display());
                    }
                    tokio::fs::remove_file(&dest_path).await?;
                }
                tokio::fs::rename(&part_path, &dest_path).await?;
                *active_part_file = None;

                if request_manifest {
                    diff_file_digests.insert(frame.rel_path.clone(), (frame.size, actual_digest));
                } else {
                    update_manifest_file(
                        &mut overall_hasher,
                        &frame.rel_path,
                        frame.size,
                        &actual_digest,
                    );
                }
                files_completed += 1;

                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                on_progress(TransferProgress {
                    transfer_id: offer.transfer_id.clone(),
                    bytes_transferred,
                    total_bytes: eff_total_bytes,
                    files_completed,
                    total_files: eff_total_files,
                    current_item: frame.rel_path.clone(),
                    bytes_per_sec: bytes_transferred as f64 / elapsed,
                });
                last_progress_emit = Instant::now();
            }
            TAG_COMPLETE => {
                if request_manifest && !remaining_needed.is_empty() {
                    bail!(
                        "diff sync completed with {} missing requested file(s)",
                        remaining_needed.len()
                    );
                }
                let complete: CompleteFrame = serde_json::from_slice(&payload)?;
                let actual_overall = if request_manifest {
                    hex::encode(compute_canonical_overall_sha256(&diff_dirs, &diff_file_digests))
                } else {
                    hex::encode(overall_hasher.finalize())
                };
                if !actual_overall.eq_ignore_ascii_case(&complete.overall_sha256_hex) {
                    bail!(
                        "Overall SHA-256 mismatch: expected {}, got {}",
                        complete.overall_sha256_hex,
                        actual_overall
                    );
                }
                if let Some(ref mut ds) = diff_summary_opt {
                    ds.updated_files = files_completed;
                }
                let final_saved = root_dir.unwrap_or_else(|| save_path.to_path_buf());
                return Ok(TransferOutcome {
                    transfer_id: offer.transfer_id.clone(),
                    overall_sha256_hex: actual_overall,
                    bytes_transferred,
                    files_transferred: files_completed,
                    saved_path: Some(final_saved),
                    diff_summary: diff_summary_opt,
                });
            }
            TAG_CANCEL => {
                let cf: CancelFrame = serde_json::from_slice(&payload).unwrap_or(CancelFrame {
                    reason: "Cancelled by sender".to_string(),
                });
                bail!("Cancelled: {}", cf.reason);
            }
            other => bail!("unexpected frame tag 0x{other:02x}"),
        }
    }
}

/// Runs a TCP file-transfer listener bound strictly to `bind_addr` (an `osf-vlan` local IP,
/// or loopback in tests). Refuses unspecified wildcard binds (`0.0.0.0` / `::`).
pub async fn run_transfer_listener<FIncoming, FProgress, FDone>(
    bind_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    run_transfer_listener_inner(bind_addr, None, stop, on_incoming, on_progress, on_done).await
}

/// Runs a TCP file-transfer listener with `OSFT` v2 room-bound Ed25519 sender verification.
pub async fn run_transfer_listener_with_room<FIncoming, FProgress, FDone>(
    bind_addr: SocketAddr,
    room_code: String,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    run_transfer_listener_inner(
        bind_addr,
        Some(room_code),
        stop,
        on_incoming,
        on_progress,
        on_done,
    )
    .await
}

async fn run_transfer_listener_inner<FIncoming, FProgress, FDone>(
    bind_addr: SocketAddr,
    expected_room_code: Option<String>,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    if bind_addr.ip().is_unspecified() {
        bail!("refusing to bind E2EE transfer listener to unspecified address {bind_addr}");
    }

    let listener = bind_listener_with_retry(bind_addr, &stop).await?;
    run_listener_loop_inner(
        listener,
        expected_room_code,
        stop,
        on_incoming,
        on_progress,
        on_done,
    )
    .await
}

async fn bind_listener_with_retry(
    bind_addr: SocketAddr,
    stop: &AtomicBool,
) -> Result<TcpListener> {
    let mut attempts = 0usize;
    loop {
        if stop.load(Ordering::Relaxed) {
            bail!("transfer listener stopped before bind");
        }
        match TcpListener::bind(bind_addr).await {
            Ok(l) => return Ok(l),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::AddrInUse
                ) && attempts < 8 =>
            {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => {
                if stop.load(Ordering::Relaxed) {
                    bail!("transfer listener stopped before bind");
                }
                return Err(e).with_context(|| format!("bind transfer listener on {bind_addr}"));
            }
        }
    }
}

/// Runs the listener loop on an already-bound `TcpListener` (handy for ephemeral-port tests).
pub async fn run_listener_loop<FIncoming, FProgress, FDone>(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    run_listener_loop_inner(listener, None, stop, on_incoming, on_progress, on_done).await
}

pub(crate) fn is_allowed_tun_transfer_peer(local_ip: IpAddr, peer_ip: IpAddr) -> bool {
    if local_ip.is_loopback() {
        return peer_ip.is_loopback();
    }
    let (IpAddr::V4(lip), IpAddr::V4(pip)) = (local_ip, peer_ip) else {
        return false;
    };
    let lo = lip.octets();
    let po = pip.octets();
    pip != lip && lo[0..3] == po[0..3] && po[3] != 0 && po[3] != 255
}

async fn run_listener_loop_inner<FIncoming, FProgress, FDone>(
    listener: TcpListener,
    expected_room_code: Option<String>,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    let on_incoming = Arc::new(on_incoming);
    let on_progress = Arc::new(on_progress);
    let on_done = Arc::new(on_done);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSFERS));
    let local_ip = listener.local_addr().ok().map(|a| a.ip());

    while !stop.load(Ordering::Relaxed) {
        match tokio::time::timeout(Duration::from_millis(250), listener.accept()).await {
            Ok(Ok((stream, peer_addr))) => {
                // On TUN binds, strictly require peer_addr to be a distinct unicast host in the active /24 subnet.
                if let Some(lip) = local_ip {
                    if !is_allowed_tun_transfer_peer(lip, peer_addr.ip()) {
                        drop(stream);
                        continue;
                    }
                }
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let stop_c = stop.clone();
                let inc_c = on_incoming.clone();
                let prog_c = on_progress.clone();
                let done_c = on_done.clone();
                let room_c = expected_room_code.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_incoming_transfer_stream_inner(
                        stream, peer_addr, room_c, stop_c, inc_c, prog_c, done_c,
                    )
                    .await;
                });
            }
            Ok(Err(e)) => {
                tracing::warn!("file transfer accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

/// Runs an `OSFT` file-transfer listener directly over a TUN-less [`UserspaceNetHandle`].
pub async fn run_userspace_transfer_listener<FIncoming, FProgress, FDone>(
    net: Arc<UserspaceNetHandle>,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    run_userspace_transfer_listener_inner(net, None, stop, on_incoming, on_progress, on_done).await
}

/// Runs a TUN-less `OSFT` listener with `OSFT` v2 room-bound Ed25519 sender verification.
pub async fn run_userspace_transfer_listener_with_room<FIncoming, FProgress, FDone>(
    net: Arc<UserspaceNetHandle>,
    room_code: String,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    run_userspace_transfer_listener_inner(
        net,
        Some(room_code),
        stop,
        on_incoming,
        on_progress,
        on_done,
    )
    .await
}

async fn run_userspace_transfer_listener_inner<FIncoming, FProgress, FDone>(
    net: Arc<UserspaceNetHandle>,
    expected_room_code: Option<String>,
    stop: Arc<AtomicBool>,
    on_incoming: FIncoming,
    on_progress: FProgress,
    on_done: FDone,
) -> Result<()>
where
    FIncoming: Fn(IncomingTransferRequest) + Send + Sync + 'static,
    FProgress: Fn(TransferProgress) + Send + Sync + 'static,
    FDone: Fn(String, Result<TransferOutcome>) + Send + Sync + 'static,
{
    let on_incoming = Arc::new(on_incoming);
    let on_progress = Arc::new(on_progress);
    let on_done = Arc::new(on_done);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TRANSFERS));

    while !stop.load(Ordering::Relaxed) {
        match tokio::time::timeout(Duration::from_millis(250), net.accept()).await {
            Ok(Some((stream, peer_addr))) => {
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let stop_c = Arc::clone(&stop);
                let inc_c = Arc::clone(&on_incoming);
                let prog_c = Arc::clone(&on_progress);
                let done_c = Arc::clone(&on_done);
                let room_c = expected_room_code.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_incoming_transfer_stream_inner(
                        stream, peer_addr, room_c, stop_c, inc_c, prog_c, done_c,
                    )
                    .await;
                });
            }
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "osf_transfer_test_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sanitize_rel_path_rejects_traversal_and_unsafe_inputs() {
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "../evil",
            "a/../../b",
            "a/..",
            ".",
            "a/./b",
            "C:\\Windows\\System32",
            "sub\\file.txt",
            "bad\0name",
            "bad\nname",
            "sub//file.txt",
            "sub/",
            "bad:file.txt",
        ] {
            assert!(
                sanitize_rel_path(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        let good = sanitize_rel_path("sub/dir/file.txt").expect("valid rel path");
        assert_eq!(good, PathBuf::from("sub").join("dir").join("file.txt"));
    }

    #[test]
    fn unspecified_bind_is_refused() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let res = rt.block_on(run_transfer_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            stop,
            |_| {},
            |_| {},
            |_, _| {},
        ));
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn single_file_roundtrip_verified_sha256() {
        let dir = temp_test_dir("single");
        let src_path = dir.join("payload.bin");
        let dest_path = dir.join("received.bin");
        let payload: Vec<u8> = (0..210_000usize).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_path, &payload).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));

        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let dest_clone = dest_path.clone();
        let rx_progress = Arc::new(Mutex::new(Vec::<TransferProgress>::new()));
        let rx_progress_c = rx_progress.clone();
        let stop_c = stop.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dest_clone.clone(),
                    });
                },
                move |p| {
                    rx_progress_c.lock().unwrap().push(p);
                },
                move |_, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let tx_progress = Arc::new(Mutex::new(Vec::<TransferProgress>::new()));
        let tx_progress_c = tx_progress.clone();
        let sender_out = send_path_to_peer(
            addr,
            "tx-single-1".to_string(),
            "Alice".to_string(),
            src_path,
            Arc::new(AtomicBool::new(false)),
            move |p| {
                tx_progress_c.lock().unwrap().push(p);
            },
        )
        .await
        .expect("send single file");

        let recv_out = done_rx.await.unwrap().expect("receive single file");
        stop.store(true, Ordering::Relaxed);

        assert_eq!(sender_out.overall_sha256_hex, recv_out.overall_sha256_hex);
        assert_eq!(sender_out.bytes_transferred, payload.len() as u64);
        assert_eq!(std::fs::read(&dest_path).unwrap(), payload);
        assert!(!part_path_for(&dest_path).exists());
        assert!(!tx_progress.lock().unwrap().is_empty());
        assert!(!rx_progress.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn folder_roundtrip_with_nested_and_empty_dirs() {
        let dir = temp_test_dir("folder");
        let src_root = dir.join("my_pack");
        let dst_parent = dir.join("out");
        std::fs::create_dir_all(src_root.join("nested").join("deep")).unwrap();
        std::fs::create_dir_all(src_root.join("empty_sub")).unwrap();
        std::fs::create_dir_all(&dst_parent).unwrap();

        std::fs::write(src_root.join("root.txt"), b"hello root").unwrap();
        std::fs::write(src_root.join("zero.bin"), b"").unwrap();
        std::fs::write(
            src_root.join("nested").join("deep").join("data.bin"),
            vec![0x5Au8; 100_000],
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let dst_clone = dst_parent.clone();
        let stop_c = stop.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    assert!(req.offer.is_folder);
                    assert_eq!(req.offer.file_count, 3);
                    assert_eq!(req.offer.dir_count, 3);
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dst_clone.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let sender_out = send_path_to_peer(
            addr,
            "tx-folder-1".to_string(),
            "Bob".to_string(),
            src_root,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect("send folder");

        let recv_out = done_rx.await.unwrap().expect("receive folder");
        stop.store(true, Ordering::Relaxed);

        assert_eq!(sender_out.overall_sha256_hex, recv_out.overall_sha256_hex);
        assert_eq!(recv_out.files_transferred, 3);
        let received_root = dst_parent.join("my_pack");
        assert!(received_root.join("empty_sub").is_dir());
        assert_eq!(
            std::fs::read(received_root.join("root.txt")).unwrap(),
            b"hello root"
        );
        assert_eq!(std::fs::read(received_root.join("zero.bin")).unwrap(), b"");
        assert_eq!(
            std::fs::read(received_root.join("nested").join("deep").join("data.bin")).unwrap(),
            vec![0x5Au8; 100_000]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn receiver_decline_returns_error_without_writing_file() {
        let dir = temp_test_dir("decline");
        let src_path = dir.join("secret.txt");
        let dest_path = dir.join("should_not_exist.txt");
        std::fs::write(&src_path, b"classified").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Decline {
                        reason: Some("No thanks".to_string()),
                    });
                },
                |_| {},
                |_, _| {},
            )
            .await;
        });

        let res = send_path_to_peer(
            addr,
            "tx-decline-1".to_string(),
            "Alice".to_string(),
            src_path,
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await;
        stop.store(true, Ordering::Relaxed);

        assert!(res.is_err());
        assert!(!dest_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mid_stream_cancellation_aborts_and_cleans_partial_file() {
        let dir = temp_test_dir("cancel");
        let src_path = dir.join("big.bin");
        let dest_path = dir.join("big_rx.bin");
        std::fs::write(&src_path, vec![0xABu8; 4 * 1024 * 1024]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let dest_clone = dest_path.clone();
        let stop_c = stop.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dest_clone.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_c = cancel.clone();
        let tx_res = send_path_to_peer(
            addr,
            "tx-cancel-1".to_string(),
            "Alice".to_string(),
            src_path,
            cancel,
            move |p| {
                if p.bytes_transferred > 0 {
                    cancel_c.store(true, Ordering::Relaxed);
                }
            },
        )
        .await;

        let rx_res = done_rx.await.unwrap();
        stop.store(true, Ordering::Relaxed);

        assert!(tx_res.is_err());
        assert!(rx_res.is_err());
        assert!(!dest_path.exists());
        assert!(!part_path_for(&dest_path).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn corrupted_sha256_is_rejected_and_cleans_partial_file() {
        let dir = temp_test_dir("corrupt");
        let dest_path = dir.join("corrupted.bin");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let dest_clone = dest_path.clone();
        let stop_c = stop.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dest_clone.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&OSFT_MAGIC).await.unwrap();
        client.write_u8(OSFT_VERSION).await.unwrap();
        write_json_packet(
            &mut client,
            &TransferOffer {
                transfer_id: "tx-corrupt-1".to_string(),
                sender_name: "Mallory".to_string(),
                item_name: "corrupted.bin".to_string(),
                is_folder: false,
                total_bytes: 5,
                file_count: 1,
                dir_count: 0,
                supports_diff: false,
                supports_delta: false,
            },
        )
        .await
        .unwrap();
        let reply: OfferReply = read_json_packet_capped(&mut client, MAX_OFFER_FRAME_LEN)
            .await
            .unwrap();
        assert!(reply.accepted);

        write_tagged_frame(
            &mut client,
            TAG_FILE_START,
            &FileStartFrame {
                rel_path: "corrupted.bin".to_string(),
                size: 5,
            },
        )
        .await
        .unwrap();
        client.write_all(b"hello").await.unwrap();
        write_tagged_frame(
            &mut client,
            TAG_FILE_END,
            &FileEndFrame {
                sha256_hex: "0000000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            },
        )
        .await
        .unwrap();
        client.flush().await.unwrap();

        let (ack_tag, ack_bytes) = read_tagged_frame(&mut client).await.unwrap();
        assert_eq!(ack_tag, TAG_ACK);
        let ack: AckFrame = serde_json::from_slice(&ack_bytes).unwrap();
        assert!(!ack.verified);

        let rx_res = done_rx.await.unwrap();
        stop.store(true, Ordering::Relaxed);
        assert!(rx_res.is_err());
        assert!(!dest_path.exists());
        assert!(!part_path_for(&dest_path).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_rejects_windows_reserved_and_trailing_dot_space() {
        for bad in [
            "CON",
            "con",
            "NUL.txt",
            "PRN.dat",
            "AUX",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt3.bin",
            "file.",
            "file ",
        ] {
            assert!(sanitize_item_name(bad).is_err(), "expected err for {bad:?}");
            assert!(sanitize_rel_path(&format!("sub/{bad}")).is_err(), "expected rel err for {bad:?}");
        }
        assert_eq!(sanitize_item_name("config.txt").unwrap(), "config.txt");
        assert_eq!(sanitize_item_name("console.log").unwrap(), "console.log");
    }

    #[tokio::test]
    async fn folder_diff_sync_skips_unchanged_updates_modified_and_reports_extras() {
        let dir = temp_test_dir("diff_sync");
        let src_root = dir.join("src").join("mod_pack");
        let dst_parent = dir.join("dst");
        std::fs::create_dir_all(src_root.join("sub")).unwrap();
        std::fs::create_dir_all(src_root.join("old_empty_dir")).unwrap();
        std::fs::create_dir_all(&dst_parent).unwrap();

        std::fs::write(src_root.join("keep.txt"), b"unchanged content").unwrap();
        std::fs::write(src_root.join("mod.txt"), b"version 1").unwrap();
        std::fs::write(src_root.join("removed.txt"), b"will be deleted").unwrap();
        std::fs::write(src_root.join("sub").join("nested.bin"), vec![0x11u8; 64_000]).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done_slot: Arc<Mutex<Option<oneshot::Sender<Result<TransferOutcome>>>>> =
            Arc::new(Mutex::new(None));
        let done_slot_c = Arc::clone(&done_slot);
        let dst_parent_c = dst_parent.clone();
        let stop_c = Arc::clone(&stop);

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dst_parent_c.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_slot_c.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        // 1. Initial sync -> full transfer (no diff manifest requested).
        let (tx1, rx1) = oneshot::channel();
        *done_slot.lock().unwrap() = Some(tx1);
        let s1 = send_path_to_peer(
            addr,
            "tx-diff-1".to_string(),
            "Alice".to_string(),
            src_root.clone(),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect("initial send");
        let r1 = rx1.await.unwrap().expect("initial recv");
        assert!(s1.diff_summary.is_none());
        assert!(r1.diff_summary.is_none());
        assert_eq!(r1.files_transferred, 4);

        // 2. Re-send identical folder -> 0 files transferred, 4 skipped.
        let (tx2, rx2) = oneshot::channel();
        *done_slot.lock().unwrap() = Some(tx2);
        let s2 = send_path_to_peer(
            addr,
            "tx-diff-2".to_string(),
            "Alice".to_string(),
            src_root.clone(),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect("noop resend");
        let r2 = rx2.await.unwrap().expect("noop recv");
        assert_eq!(s2.overall_sha256_hex, r2.overall_sha256_hex);
        assert_eq!(s2.files_transferred, 0);
        assert_eq!(r2.files_transferred, 0);
        assert_eq!(r2.bytes_transferred, 0);
        let ds2 = r2.diff_summary.as_ref().expect("diff summary");
        assert_eq!(ds2.skipped_files, 4);
        assert_eq!(ds2.updated_files, 0);
        assert!(ds2.extra_files.is_empty());
        assert!(ds2.extra_dirs.is_empty());

        // 3. Modify 1 file, add 1 file, remove 1 file & 1 empty dir.
        std::fs::write(src_root.join("mod.txt"), b"version 2 updated!").unwrap();
        std::fs::write(src_root.join("added.txt"), b"brand new file").unwrap();
        std::fs::remove_file(src_root.join("removed.txt")).unwrap();
        std::fs::remove_dir(src_root.join("old_empty_dir")).unwrap();

        let (tx3, rx3) = oneshot::channel();
        *done_slot.lock().unwrap() = Some(tx3);
        let s3 = send_path_to_peer(
            addr,
            "tx-diff-3".to_string(),
            "Alice".to_string(),
            src_root.clone(),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect("delta resend");
        let r3 = rx3.await.unwrap().expect("delta recv");
        stop.store(true, Ordering::Relaxed);

        assert_eq!(s3.overall_sha256_hex, r3.overall_sha256_hex);
        assert_eq!(s3.files_transferred, 2);
        assert_eq!(r3.files_transferred, 2);
        let ds3 = r3.diff_summary.as_ref().expect("delta diff summary");
        assert_eq!(ds3.skipped_files, 2);
        assert_eq!(ds3.updated_files, 2);
        assert_eq!(ds3.extra_files, vec!["removed.txt".to_string()]);
        assert_eq!(ds3.extra_dirs, vec!["old_empty_dir".to_string()]);

        let received_root = dst_parent.join("mod_pack");
        assert_eq!(
            std::fs::read(received_root.join("mod.txt")).unwrap(),
            b"version 2 updated!"
        );
        assert_eq!(
            std::fs::read(received_root.join("added.txt")).unwrap(),
            b"brand new file"
        );
        // Extras must NOT be auto-deleted.
        assert!(received_root.join("removed.txt").is_file());
        assert!(received_root.join("old_empty_dir").is_dir());

        // Explicit prune removes them cleanly.
        let pruned =
            prune_extra_entries(&received_root, &ds3.extra_files, &ds3.extra_dirs).unwrap();
        assert_eq!(pruned, 2);
        assert!(!received_root.join("removed.txt").exists());
        assert!(!received_root.join("old_empty_dir").exists());
        assert!(received_root.join("keep.txt").is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manifest_and_diff_request_chunking_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let dirs: Vec<String> = (0..5).map(|i| format!("dir_{i}")).collect();
        let files: Vec<ManifestFileEntry> = (0..5)
            .map(|i| ManifestFileEntry {
                rel_path: format!("dir_{i}/file_{i}.bin"),
                size: i as u64 + 1,
                sha256_hex: hex::encode([i as u8; 32]),
            })
            .collect();
        let needed: Vec<String> = vec!["dir_1/file_1.bin".into(), "dir_3/file_3.bin".into(), "dir_4/file_4.bin".into()];

        let dirs_c = dirs.clone();
        let files_c = files.clone();
        let needed_c = needed.clone();
        let send_task = tokio::spawn(async move {
            send_manifest_chunks(&mut a, &dirs_c, &files_c, 2).await.unwrap();
            let (got_needed, _) = recv_diff_request_chunks(
                &mut a,
                &AtomicBool::new(false),
                &AtomicBool::new(false),
                &|_| {},
            )
            .await
            .unwrap();
            got_needed
        });

        let (got_dirs, got_files) = recv_manifest_chunks(
            &mut b,
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            &|_| {},
        )
        .await
        .unwrap();
        send_diff_request_chunks(&mut b, &needed_c, &[], 2).await.unwrap();
        let got_needed = send_task.await.unwrap();

        assert_eq!(got_dirs, dirs);
        assert_eq!(got_files, files);
        assert_eq!(got_needed, needed.into_iter().collect::<BTreeSet<_>>());
    }

    #[tokio::test]
    async fn large_file_fastcdc_delta_sync_and_phase_progress() {
        fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
            let mut out = vec![0u8; len];
            let mut s = seed;
            for chunk in out.chunks_mut(8) {
                s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = s;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                let b = (z ^ (z >> 31)).to_le_bytes();
                let n = chunk.len();
                chunk.copy_from_slice(&b[..n]);
            }
            out
        }

        let dir = temp_test_dir("delta_pak");
        let src_root = dir.join("src").join("game_pak");
        let dst_parent = dir.join("dst");
        std::fs::create_dir_all(&src_root).unwrap();
        std::fs::create_dir_all(&dst_parent).unwrap();

        let orig = pseudo_random(12 * 1024 * 1024, 0x1111_2222_3333_4444);
        std::fs::write(src_root.join("pakchunk0.pak"), &orig).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done_slot: Arc<Mutex<Option<oneshot::Sender<Result<TransferOutcome>>>>> =
            Arc::new(Mutex::new(None));
        let done_slot_c = Arc::clone(&done_slot);
        let dst_parent_c = dst_parent.clone();
        let stop_c = Arc::clone(&stop);

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dst_parent_c.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_slot_c.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        // 1. Initial sync -> full 12 MiB transfer.
        let (tx1, rx1) = oneshot::channel();
        *done_slot.lock().unwrap() = Some(tx1);
        let _ = send_path_to_peer(
            addr,
            "tx-delta-1".to_string(),
            "Alice".to_string(),
            src_root.clone(),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .expect("initial pak send");
        let _ = rx1.await.unwrap().expect("initial pak recv");

        // 2. Insert 256 KiB near offset 1 MiB and tweak 64 KiB near the end.
        let ins = pseudo_random(256 * 1024, 0xAAAA_BBBB_CCCC_DDDD);
        let mut modified = Vec::with_capacity(orig.len() + ins.len());
        modified.extend_from_slice(&orig[..1024 * 1024]);
        modified.extend_from_slice(&ins);
        modified.extend_from_slice(&orig[1024 * 1024..]);
        let mod_len = modified.len();
        for b in &mut modified[mod_len - 64 * 1024..] {
            *b ^= 0xFF;
        }
        std::fs::write(src_root.join("pakchunk0.pak"), &modified).unwrap();

        let saw_phase = Arc::new(AtomicBool::new(false));
        let saw_phase_c = Arc::clone(&saw_phase);
        let (tx2, rx2) = oneshot::channel();
        *done_slot.lock().unwrap() = Some(tx2);
        let s2 = send_path_to_peer(
            addr,
            "tx-delta-2".to_string(),
            "Alice".to_string(),
            src_root.clone(),
            Arc::new(AtomicBool::new(false)),
            move |p| {
                if p.current_item.starts_with("PHASE:") {
                    saw_phase_c.store(true, Ordering::Relaxed);
                }
            },
        )
        .await
        .expect("delta pak send");
        let r2 = rx2.await.unwrap().expect("delta pak recv");
        stop.store(true, Ordering::Relaxed);

        assert_eq!(s2.overall_sha256_hex, r2.overall_sha256_hex);
        assert!(saw_phase.load(Ordering::Relaxed), "expected PHASE: progress events");
        let ds = r2.diff_summary.as_ref().expect("diff summary");
        assert!(
            r2.bytes_transferred < 6 * 1024 * 1024,
            "expected delta transfer < 6 MiB, got {} bytes",
            r2.bytes_transferred
        );
        assert!(
            ds.delta_reused_bytes > 6 * 1024 * 1024,
            "expected > 6 MiB reused, got {} bytes",
            ds.delta_reused_bytes
        );
        assert_eq!(
            std::fs::read(dst_parent.join("game_pak").join("pakchunk0.pak")).unwrap(),
            modified
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_extra_entries_rejects_traversal() {
        let dir = temp_test_dir("prune_traversal");
        let root = dir.join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, b"keep me").unwrap();

        let res = prune_extra_entries(&root, &["../outside.txt".to_string()], &[]);
        assert!(res.is_err());
        assert!(outside.is_file());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn receive_rejects_file_exceeding_offered_total_bytes_and_count() {
        let dir = temp_test_dir("quota_exceed");
        let dest_path = dir.join("big.bin");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = oneshot::channel();
        let done_slot = Arc::new(Mutex::new(Some(done_tx)));
        let dest_c = dest_path.clone();
        let stop_c = Arc::clone(&stop);

        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: dest_c.clone(),
                    });
                },
                |_| {},
                move |_, res| {
                    if let Some(tx) = done_slot.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&OSFT_MAGIC).await.unwrap();
        client.write_u8(OSFT_VERSION).await.unwrap();
        write_json_packet(
            &mut client,
            &TransferOffer {
                transfer_id: "tx-quota-1".to_string(),
                sender_name: "Mallory".to_string(),
                item_name: "big.bin".to_string(),
                is_folder: false,
                total_bytes: 4,
                file_count: 1,
                dir_count: 0,
                supports_diff: false,
                supports_delta: false,
            },
        )
        .await
        .unwrap();
        let reply: OfferReply = read_json_packet_capped(&mut client, MAX_OFFER_FRAME_LEN)
            .await
            .unwrap();
        assert!(reply.accepted);

        write_tagged_frame(
            &mut client,
            TAG_FILE_START,
            &FileStartFrame {
                rel_path: "big.bin".to_string(),
                size: 16,
            },
        )
        .await
        .unwrap();
        client.flush().await.unwrap();

        let rx_res = done_rx.await.unwrap();
        stop.store(true, Ordering::Relaxed);
        let err = rx_res.unwrap_err().to_string();
        assert!(err.contains("exceeded offered byte size"), "unexpected err: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn ensure_no_symlink_in_chain_rejects_ancestor_symlink() {
        let dir = temp_test_dir("symlink_chain");
        let root = dir.join("root");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linkdir")).unwrap();

        let err = ensure_no_symlink_in_chain(&root, Path::new("linkdir/sub/file.txt")).unwrap_err();
        assert!(err.to_string().contains("symlink"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn quota_zero_total_bytes_cannot_bypass_file_size_check() {
        let dir = temp_test_dir("quota_zero");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let save_path = dir.join("out.bin");

        let stop_c = stop.clone();
        tokio::spawn(async move {
            let _ = run_listener_loop(
                listener,
                stop_c,
                move |req| {
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: save_path.clone(),
                    });
                },
                |_| {},
                move |_tid, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&OSFT_MAGIC).await.unwrap();
        client.write_u8(OSFT_VERSION).await.unwrap();
        let offer = TransferOffer {
            transfer_id: "zero-bypass".to_string(),
            sender_name: "Mallory".to_string(),
            item_name: "out.bin".to_string(),
            is_folder: false,
            total_bytes: 0,
            file_count: 1,
            dir_count: 0,
            supports_diff: false,
            supports_delta: false,
        };
        write_json_packet(&mut client, &offer).await.unwrap();
        client.flush().await.unwrap();
        let _reply: OfferReply = read_json_packet_capped(&mut client, MAX_OFFER_FRAME_LEN)
            .await
            .unwrap();
        write_tagged_frame(
            &mut client,
            TAG_FILE_START,
            &FileStartFrame {
                rel_path: "out.bin".to_string(),
                size: 16,
            },
        )
        .await
        .unwrap();
        client.flush().await.unwrap();

        let err = done_rx.await.unwrap().unwrap_err().to_string();
        stop.store(true, Ordering::Relaxed);
        assert!(err.contains("exceeded offered byte size"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn osft_v2_auth_verifies_ed25519_sender_and_rejects_bad_sig() {
        let dir = temp_test_dir("osft_v2_auth");
        let src = dir.join("hello.txt");
        std::fs::write(&src, b"verified-content").unwrap();
        let save_path = dir.join("saved.txt");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let sender_id = NodeIdentity::generate();
        let expected_pk = sender_id.public_key_hex();

        let (seen_tx, seen_rx) = oneshot::channel();
        let seen_tx = Arc::new(Mutex::new(Some(seen_tx)));
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let stop_c = stop.clone();
        let save_c = save_path.clone();

        tokio::spawn(async move {
            let _ = run_listener_loop_inner(
                listener,
                Some("AUTHROOM2026".to_string()),
                stop_c,
                move |req| {
                    if let Some(tx) = seen_tx.lock().unwrap().take() {
                        let _ = tx.send(req.verified_pubkey_hex.clone());
                    }
                    let _ = req.decision_tx.send(TransferDecision::Accept {
                        save_path: save_c.clone(),
                    });
                },
                |_| {},
                move |_tid, res| {
                    if let Some(tx) = done_tx.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                },
            )
            .await;
        });

        let outcome = send_path_to_peer_authenticated(
            addr,
            "v2-ok".to_string(),
            "Alice".to_string(),
            src,
            TransferSenderAuth {
                room_code: "AUTHROOM2026".to_string(),
                identity: sender_id,
            },
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .await
        .unwrap();
        assert_eq!(seen_rx.await.unwrap().as_deref(), Some(expected_pk.as_str()));
        let rx_out = done_rx.await.unwrap().unwrap();
        assert_eq!(outcome.overall_sha256_hex, rx_out.overall_sha256_hex);
        assert_eq!(std::fs::read(&save_path).unwrap(), b"verified-content");
        stop.store(true, Ordering::Relaxed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recv_delta_map_chunks_rejects_huge_chunk_count_without_oom() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let cancel = AtomicBool::new(false);
        let stop = AtomicBool::new(false);
        let err = recv_delta_map_chunks(&mut server, u32::MAX, 16, &cancel, &stop, &|_| {})
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exceeds maximum allowed"), "got: {err}");
        let _ = client.shutdown().await;
    }

    #[tokio::test]
    async fn receive_transfer_body_aborts_on_unbounded_phase_progress_flood() {
        let (mut sender, mut receiver) = tokio::io::duplex(64 * 1024);
        let dir = std::env::temp_dir().join(format!(
            "osf_phase_flood_{}_{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let save_path = dir.join("out.bin");
        let offer = TransferOffer {
            transfer_id: "flood-1".to_string(),
            sender_name: "Mallory".to_string(),
            item_name: "out.bin".to_string(),
            is_folder: false,
            total_bytes: 10,
            file_count: 1,
            dir_count: 0,
            supports_diff: false,
            supports_delta: false,
        };
        let writer = tokio::spawn(async move {
            let pf = PhaseProgressFrame {
                phase: "preparing".to_string(),
                files_done: 0,
                total_files: 1,
                bytes_done: 0,
                total_bytes: 10,
                current_item: String::new(),
            };
            for _ in 0..=(MAX_PHASE_FRAMES_PER_CALL + 1) {
                if write_tagged_frame(&mut sender, TAG_PHASE_PROGRESS, &pf)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let mut active_part_file = None;
        let err = receive_transfer_body(
            &mut receiver,
            &offer,
            &save_path,
            false,
            false,
            &cancel,
            &stop,
            &|_| {},
            &mut active_part_file,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("too many consecutive progress frames"), "got: {err}");
        let _ = writer.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn diff_sync_manifest_exceeding_offered_limits_is_rejected() {
        let dir = temp_test_dir("manifest_limits");
        let dest_parent = dir.join("dest");
        let sync_root = dest_parent.join("SyncFolder");
        std::fs::create_dir_all(&sync_root).unwrap();

        let (mut client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let stop = Arc::new(AtomicBool::new(false));
        let dest_for_accept = dest_parent.clone();

        tokio::spawn(handle_incoming_transfer_stream(
            server_stream,
            "10.66.0.9:50000".parse().unwrap(),
            stop,
            Arc::new(move |req: IncomingTransferRequest| {
                let _ = req.decision_tx.send(TransferDecision::Accept {
                    save_path: dest_for_accept.clone(),
                });
            }),
            Arc::new(|_| {}),
            Arc::new(move |_id, res| {
                if let Some(tx) = done_tx.lock().unwrap().take() {
                    let _ = tx.send(res);
                }
            }),
        ));

        let offer = TransferOffer {
            transfer_id: "manifest-bypass-1".to_string(),
            sender_name: "Mallory".to_string(),
            item_name: "SyncFolder".to_string(),
            is_folder: true,
            total_bytes: 10,
            file_count: 1,
            dir_count: 0,
            supports_diff: true,
            supports_delta: false,
        };
        client_stream.write_all(&OSFT_MAGIC).await.unwrap();
        client_stream.write_u8(OSFT_VERSION).await.unwrap();
        write_json_packet(&mut client_stream, &offer).await.unwrap();
        client_stream.flush().await.unwrap();

        let reply: OfferReply =
            read_json_packet_capped(&mut client_stream, MAX_OFFER_FRAME_LEN)
                .await
                .unwrap();
        assert!(reply.accepted && reply.request_manifest);

        let a_bytes = vec![b'A'; 2048];
        let b_bytes = vec![b'B'; 2048];
        let a_digest: [u8; 32] = Sha256::digest(&a_bytes).into();
        let b_digest: [u8; 32] = Sha256::digest(&b_bytes).into();
        let dirs = vec!["extra_dir".to_string()];
        let files = vec![
            ManifestFileEntry {
                rel_path: "a.bin".to_string(),
                size: a_bytes.len() as u64,
                sha256_hex: hex::encode(a_digest),
            },
            ManifestFileEntry {
                rel_path: "b.bin".to_string(),
                size: b_bytes.len() as u64,
                sha256_hex: hex::encode(b_digest),
            },
        ];
        send_manifest_chunks(&mut client_stream, &dirs, &files, 16)
            .await
            .unwrap();

        // If receiver failed to reject the oversized manifest, drive the rest of the transfer
        // to completion so the test asserts cleanly instead of hanging.
        let no_cancel = AtomicBool::new(false);
        let no_stop = AtomicBool::new(false);
        if let Ok(Ok(_)) = tokio::time::timeout(
            Duration::from_secs(2),
            recv_diff_request_chunks(&mut client_stream, &no_cancel, &no_stop, &|_| {}),
        )
        .await
        {
            let _ = write_tagged_frame(
                &mut client_stream,
                TAG_DIR,
                &DirFrame {
                    rel_path: "extra_dir".to_string(),
                },
            )
            .await;
            for (rel, data, digest) in [
                ("a.bin", &a_bytes, a_digest),
                ("b.bin", &b_bytes, b_digest),
            ] {
                let _ = write_tagged_frame(
                    &mut client_stream,
                    TAG_FILE_START,
                    &FileStartFrame {
                        rel_path: rel.to_string(),
                        size: data.len() as u64,
                    },
                )
                .await;
                let _ = client_stream.write_all(data).await;
                let _ = write_tagged_frame(
                    &mut client_stream,
                    TAG_FILE_END,
                    &FileEndFrame {
                        sha256_hex: hex::encode(digest),
                    },
                )
                .await;
            }
            let mut map = BTreeMap::new();
            map.insert("a.bin".to_string(), (a_bytes.len() as u64, a_digest));
            map.insert("b.bin".to_string(), (b_bytes.len() as u64, b_digest));
            let overall = compute_canonical_overall_sha256(&dirs, &map);
            let _ = write_tagged_frame(
                &mut client_stream,
                TAG_COMPLETE,
                &CompleteFrame {
                    overall_sha256_hex: hex::encode(overall),
                },
            )
            .await;
            let _ = client_stream.flush().await;
        }

        let done_res = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("receiver timed out")
            .expect("done channel dropped");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            done_res.is_err(),
            "receiver must reject diff-sync manifest exceeding offered limits, got: {done_res:?}"
        );
    }

    #[tokio::test]
    async fn folder_transfer_rejects_dir_frames_exceeding_offer_dir_count() {
        let dir = temp_test_dir("dir_count_limit");
        let dest_parent = dir.join("dest");
        std::fs::create_dir_all(&dest_parent).unwrap();

        let (mut client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let (done_tx, done_rx) = oneshot::channel();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let stop = Arc::new(AtomicBool::new(false));
        let dest_for_accept = dest_parent.clone();

        tokio::spawn(handle_incoming_transfer_stream(
            server_stream,
            "10.66.0.9:50001".parse().unwrap(),
            stop,
            Arc::new(move |req: IncomingTransferRequest| {
                let _ = req.decision_tx.send(TransferDecision::Accept {
                    save_path: dest_for_accept.clone(),
                });
            }),
            Arc::new(|_| {}),
            Arc::new(move |_id, res| {
                if let Some(tx) = done_tx.lock().unwrap().take() {
                    let _ = tx.send(res);
                }
            }),
        ));

        let offer = TransferOffer {
            transfer_id: "dir-limit-1".to_string(),
            sender_name: "Mallory".to_string(),
            item_name: "FreshFolder".to_string(),
            is_folder: true,
            total_bytes: 0,
            file_count: 0,
            dir_count: 0,
            supports_diff: false,
            supports_delta: false,
        };
        client_stream.write_all(&OSFT_MAGIC).await.unwrap();
        client_stream.write_u8(OSFT_VERSION).await.unwrap();
        write_json_packet(&mut client_stream, &offer).await.unwrap();
        client_stream.flush().await.unwrap();

        let reply: OfferReply =
            read_json_packet_capped(&mut client_stream, MAX_OFFER_FRAME_LEN)
                .await
                .unwrap();
        assert!(reply.accepted && !reply.request_manifest);

        write_tagged_frame(
            &mut client_stream,
            TAG_DIR,
            &DirFrame {
                rel_path: "sneaky_dir".to_string(),
            },
        )
        .await
        .unwrap();
        let mut hasher = Sha256::new();
        update_manifest_dir(&mut hasher, "sneaky_dir");
        let _ = write_tagged_frame(
            &mut client_stream,
            TAG_COMPLETE,
            &CompleteFrame {
                overall_sha256_hex: hex::encode(hasher.finalize()),
            },
        )
        .await;
        let _ = client_stream.flush().await;

        let done_res = tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("receiver timed out")
            .expect("done channel dropped");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            done_res.is_err(),
            "receiver must reject TAG_DIR exceeding offer.dir_count, got: {done_res:?}"
        );
    }

    #[test]
    fn tun_transfer_peer_filter_allows_only_same_slash24_unicast_peers() {
        let local_tun = IpAddr::V4(Ipv4Addr::new(10, 88, 12, 5));
        assert!(is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::new(10, 88, 12, 42))
        ));
        // Same IP, .0 network, .255 broadcast, loopback, and physical LAN rejected
        assert!(!is_allowed_tun_transfer_peer(local_tun, local_tun));
        assert!(!is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::new(10, 88, 12, 0))
        ));
        assert!(!is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::new(10, 88, 12, 255))
        ));
        assert!(!is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
        assert!(!is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))
        ));
        assert!(!is_allowed_tun_transfer_peer(
            local_tun,
            IpAddr::V4(Ipv4Addr::new(10, 88, 13, 42))
        ));

        // Loopback test listener still accepts loopback peers
        assert!(is_allowed_tun_transfer_peer(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        ));
    }

    #[tokio::test]
    async fn room_bound_transfer_listener_rejects_osft_v1_downgrade() {
        let (mut client_stream, server_stream) = tokio::io::duplex(32 * 1024);
        let stop = Arc::new(AtomicBool::new(false));
        let incoming_called = Arc::new(AtomicBool::new(false));
        let inc_flag = Arc::clone(&incoming_called);

        let srv = tokio::spawn(handle_incoming_transfer_stream_inner(
            server_stream,
            "10.66.0.9:50002".parse().unwrap(),
            Some("ROOMV2ONLY".to_string()),
            stop,
            Arc::new(move |_req: IncomingTransferRequest| {
                inc_flag.store(true, Ordering::SeqCst);
            }),
            Arc::new(|_| {}),
            Arc::new(|_, _| {}),
        ));

        let offer = TransferOffer {
            transfer_id: "v1-downgrade-1".to_string(),
            sender_name: "Mallory".to_string(),
            item_name: "spoof.bin".to_string(),
            is_folder: false,
            total_bytes: 4,
            file_count: 1,
            dir_count: 0,
            supports_diff: false,
            supports_delta: false,
        };
        client_stream.write_all(&OSFT_MAGIC).await.unwrap();
        client_stream.write_u8(OSFT_VERSION).await.unwrap();
        write_json_packet(&mut client_stream, &offer).await.unwrap();
        client_stream.flush().await.unwrap();

        srv.await.unwrap();
        assert!(
            !incoming_called.load(Ordering::SeqCst),
            "room-bound listener must reject unauthenticated OSFT v1 before invoking on_incoming"
        );
    }
}
