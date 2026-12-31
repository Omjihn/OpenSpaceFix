//! Pure-Rust normalized FastCDC (content-defined chunking) using Gear hashing.
//!
//! Used by `transfer.rs` to perform block-level delta synchronization for large
//! modified files (e.g. Unreal `.pak`/`.ucas` or Unity asset bundles) without
//! re-downloading unchanged shifted regions.

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Only files at or above this size (8 MiB) use FastCDC delta sync.
pub const DELTA_FILE_MIN_BYTES: u64 = 8 * 1024 * 1024;
/// Minimum content-defined chunk size (256 KiB).
pub const CDC_MIN_CHUNK: usize = 256 * 1024;
/// Target average content-defined chunk size (1 MiB).
pub const CDC_AVG_CHUNK: usize = 1024 * 1024;
/// Maximum content-defined chunk size (4 MiB).
pub const CDC_MAX_CHUNK: usize = 4 * 1024 * 1024;

/// Upper-half bitmask with 21 set bits (tighter threshold before `CDC_AVG_CHUNK`).
const MASK_S: u64 = 0xFFFF_F800_0000_0000;
/// Upper-half bitmask with 19 set bits (looser threshold after `CDC_AVG_CHUNK`).
const MASK_L: u64 = 0xFFFF_E000_0000_0000;

/// Deterministic Gear-hash lookup table generated with a fixed SplitMix64 seed.
/// Identical across Windows, Linux, x86_64, and ARM64.
const fn build_gear_table() -> [u64; 256] {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
}

const GEAR: [u64; 256] = build_gear_table();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdcChunk {
    pub offset: u64,
    pub len: u32,
    pub sha256: [u8; 32],
}

/// Finds the next FastCDC boundary in `buf` (returns chunk length in `1..=buf.len()`).
pub fn find_chunk_boundary(buf: &[u8]) -> usize {
    let n = buf.len();
    if n <= CDC_MIN_CHUNK {
        return n;
    }
    let max_len = n.min(CDC_MAX_CHUNK);
    let mid = max_len.min(CDC_AVG_CHUNK);
    let mut fp: u64 = 0;

    // Warm-up window before min_chunk isn't required for normalized FastCDC,
    // starting directly at CDC_MIN_CHUNK matches the standard algorithm.
    let mut i = CDC_MIN_CHUNK;
    while i < mid {
        fp = (fp << 1).wrapping_add(GEAR[buf[i] as usize]);
        if (fp & MASK_S) == 0 {
            return i + 1;
        }
        i += 1;
    }
    while i < max_len {
        fp = (fp << 1).wrapping_add(GEAR[buf[i] as usize]);
        if (fp & MASK_L) == 0 {
            return i + 1;
        }
        i += 1;
    }
    max_len
}

/// Streams a regular file in a single sequential pass using an 8 MiB rolling buffer,
/// returning all content-defined chunks and the full-file SHA-256 digest.
pub fn chunk_file_blocking<F>(
    path: &Path,
    cancel: &AtomicBool,
    stop: &AtomicBool,
    mut on_bytes: F,
) -> Result<(Vec<CdcChunk>, [u8; 32])>
where
    F: FnMut(u64),
{
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("stat {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!("refusing to chunk non-regular file or symlink: {}", path.display());
    }

    let mut file =
        std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let cap = CDC_MAX_CHUNK * 2;
    let mut buf = vec![0u8; cap];
    let mut pos: usize = 0;
    let mut filled: usize = 0;
    let mut eof = false;

    let mut chunks = Vec::new();
    let mut file_offset: u64 = 0;
    let mut file_hasher = Sha256::new();

    loop {
        if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
            bail!("Transfer cancelled");
        }

        // Refill rolling buffer when fewer than CDC_MAX_CHUNK bytes remain unread.
        let avail = filled - pos;
        if !eof && avail < CDC_MAX_CHUNK {
            if pos > 0 {
                buf.copy_within(pos..filled, 0);
                pos = 0;
                filled = avail;
            }
            while filled < cap {
                if cancel.load(Ordering::Relaxed) || stop.load(Ordering::Relaxed) {
                    bail!("Transfer cancelled");
                }
                let n = file.read(&mut buf[filled..])?;
                if n == 0 {
                    eof = true;
                    break;
                }
                filled += n;
                on_bytes(n as u64);
            }
        }

        let rem = filled - pos;
        if rem == 0 {
            break;
        }

        let cut = find_chunk_boundary(&buf[pos..filled]);
        let slice = &buf[pos..pos + cut];
        let digest: [u8; 32] = Sha256::digest(slice).into();
        file_hasher.update(slice);
        chunks.push(CdcChunk {
            offset: file_offset,
            len: cut as u32,
            sha256: digest,
        });
        file_offset += cut as u64;
        pos += cut;
    }

    Ok((chunks, file_hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_pseudo_random(len: usize, seed: u64) -> Vec<u8> {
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

    fn chunk_bytes_in_memory(data: &[u8]) -> Vec<CdcChunk> {
        let mut chunks = Vec::new();
        let mut off = 0usize;
        while off < data.len() {
            let cut = find_chunk_boundary(&data[off..]);
            let slice = &data[off..off + cut];
            chunks.push(CdcChunk {
                offset: off as u64,
                len: cut as u32,
                sha256: Sha256::digest(slice).into(),
            });
            off += cut;
        }
        chunks
    }

    #[test]
    fn fastcdc_insertion_preserves_most_chunks() {
        let orig = make_pseudo_random(16 * 1024 * 1024, 0x1234_5678_9ABC_DEF0);
        let ins = make_pseudo_random(123 * 1024, 0xDEAD_BEEF_CAFE_BABE);
        let mut modified = Vec::with_capacity(orig.len() + ins.len());
        let split = 1024 * 1024;
        modified.extend_from_slice(&orig[..split]);
        modified.extend_from_slice(&ins);
        modified.extend_from_slice(&orig[split..]);

        let c1 = chunk_bytes_in_memory(&orig);
        let c2 = chunk_bytes_in_memory(&modified);

        // Verify complete contiguous coverage.
        let mut off = 0u64;
        for c in &c1 {
            assert_eq!(c.offset, off);
            assert!(c.len as usize <= CDC_MAX_CHUNK);
            off += c.len as u64;
        }
        assert_eq!(off, orig.len() as u64);

        let orig_hashes: HashSet<[u8; 32]> = c1.iter().map(|c| c.sha256).collect();
        let reused_bytes: u64 = c2
            .iter()
            .filter(|c| orig_hashes.contains(&c.sha256))
            .map(|c| c.len as u64)
            .sum();
        let ratio = reused_bytes as f64 / modified.len() as f64;
        assert!(
            ratio > 0.80,
            "expected >80% chunk reuse after insertion, got {:.1}% ({reused_bytes}/{})",
            ratio * 100.0,
            modified.len()
        );
    }

    #[test]
    fn chunk_file_blocking_matches_memory_and_full_sha256() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("osf_cdc_test_{nanos}.bin"));
        let data = make_pseudo_random(10 * 1024 * 1024 + 137, 0x55AA_1122_3344_5566);
        std::fs::write(&path, &data).unwrap();

        let expected_full: [u8; 32] = Sha256::digest(&data).into();
        let expected_chunks = chunk_bytes_in_memory(&data);
        let mut reported = 0u64;
        let (got_chunks, got_full) = chunk_file_blocking(
            &path,
            &AtomicBool::new(false),
            &AtomicBool::new(false),
            |n| reported += n,
        )
        .unwrap();

        let _ = std::fs::remove_file(&path);
        assert_eq!(got_full, expected_full);
        assert_eq!(got_chunks, expected_chunks);
        assert_eq!(reported, data.len() as u64);
    }
}
