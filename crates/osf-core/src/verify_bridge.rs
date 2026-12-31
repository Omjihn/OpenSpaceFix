use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest parse error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionManifest {
    pub files: HashMap<String, FileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameManifestDb {
    pub appid: u32,
    pub name: String,
    pub versions: HashMap<String, VersionManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileVerdict {
    KnownClean { version: String },
    KnownSafeMod { mod_name: String },
    UnknownExecutableOrDll,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileVerification {
    pub relative_path: String,
    pub sha256: String,
    pub verdict: FileVerdict,
}

/// Computes lowercase hex SHA-256 of a file using buffered streaming.
pub fn compute_sha256(path: &Path) -> Result<String, VerifyError> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Computes SHA-256 and byte size for all `.exe` / `.dll` / `.so` files in `game_dir`
/// and returns a `GameManifestDb` suitable for `openspacefix verify`.
pub fn generate_manifest(
    game_dir: &Path,
    appid: u32,
    name: &str,
    version: &str,
) -> Result<GameManifestDb, VerifyError> {
    let mut bin_files = Vec::new();
    collect_binaries(game_dir, game_dir, &mut bin_files)?;
    bin_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = HashMap::new();
    for (rel, full_path) in bin_files {
        let sha256 = compute_sha256(&full_path)?;
        let size = fs::metadata(&full_path)?.len();
        files.insert(rel, FileEntry { sha256, size });
    }

    let mut versions = HashMap::new();
    versions.insert(version.to_string(), VersionManifest { files });

    Ok(GameManifestDb {
        appid,
        name: name.to_string(),
        versions,
    })
}

/// Verifies top-level `.exe` / `.dll` / `.so` files in `game_dir` against an OpenGameVerify manifest.
pub fn verify_directory(
    game_dir: &Path,
    manifest: &GameManifestDb,
    safe_mods: &HashMap<String, Vec<String>>,
) -> Result<Vec<FileVerification>, VerifyError> {
    let mut results = Vec::new();
    let mut bin_files = Vec::new();
    collect_binaries(game_dir, game_dir, &mut bin_files)?;

    for (rel, full_path) in bin_files {
        let sha = compute_sha256(&full_path)?;
        let verdict = classify_hash(&rel, &sha, manifest, safe_mods);
        results.push(FileVerification {
            relative_path: rel,
            sha256: sha,
            verdict,
        });
    }
    Ok(results)
}

fn classify_hash(
    rel_path: &str,
    sha256: &str,
    manifest: &GameManifestDb,
    safe_mods: &HashMap<String, Vec<String>>,
) -> FileVerdict {
    for (ver_name, ver_data) in &manifest.versions {
        if let Some(entry) = ver_data.files.get(rel_path) {
            if entry.sha256.eq_ignore_ascii_case(sha256) {
                return FileVerdict::KnownClean {
                    version: ver_name.clone(),
                };
            }
        }
    }
    if let Some(mod_hashes) = safe_mods.get(rel_path) {
        if mod_hashes.iter().any(|h| h.eq_ignore_ascii_case(sha256)) {
            return FileVerdict::KnownSafeMod {
                mod_name: rel_path.to_string(),
            };
        }
    }
    FileVerdict::UnknownExecutableOrDll
}

fn collect_binaries(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), VerifyError> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(".osf_backup") {
                continue;
            }
            collect_binaries(root, &path, out)?;
        } else if ft.is_file() && is_checkable_binary(&path) {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn is_checkable_binary(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("exe" | "dll" | "so")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn flags_unknown_dll_and_accepts_known_exe() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("osf_verify_{nanos}"));
        fs::create_dir_all(&dir).unwrap();

        let exe = dir.join("game.exe");
        let unknown_dll = dir.join("suspicious.dll");
        fs::write(&exe, b"CLEAN_GAME_BYTES").unwrap();
        fs::write(&unknown_dll, b"UNKNOWN_PAYLOAD").unwrap();

        let clean_sha = compute_sha256(&exe).unwrap();
        let mut files = HashMap::new();
        files.insert(
            "game.exe".to_string(),
            FileEntry {
                sha256: clean_sha,
                size: 16,
            },
        );
        let mut versions = HashMap::new();
        versions.insert("1.0.0".to_string(), VersionManifest { files });
        let db = GameManifestDb {
            appid: 480,
            name: "Spacewar".to_string(),
            versions,
        };

        let results = verify_directory(&dir, &db, &HashMap::new()).unwrap();
        assert_eq!(results.len(), 2);
        assert!(results.iter().any(|r| r.relative_path == "game.exe"
            && matches!(r.verdict, FileVerdict::KnownClean { .. })));
        assert!(results.iter().any(|r| r.relative_path == "suspicious.dll"
            && r.verdict == FileVerdict::UnknownExecutableOrDll));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_manifest_and_verify_roundtrip() {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("osf_gen_manifest_{nanos}"));
        let sub = dir.join("Game_Data").join("Plugins");
        fs::create_dir_all(&sub).unwrap();

        fs::write(dir.join("game.exe"), b"EXE_BYTES").unwrap();
        fs::write(sub.join("steam_api64.dll"), b"STEAM_DLL").unwrap();
        fs::write(dir.join("readme.txt"), b"IGNORED_TEXT").unwrap();

        let db = generate_manifest(&dir, 3892270, "Test Game", "1.0.33").unwrap();
        assert_eq!(db.appid, 3892270);
        assert_eq!(db.name, "Test Game");
        let ver = &db.versions["1.0.33"];
        assert_eq!(ver.files.len(), 2);
        assert!(ver.files.contains_key("game.exe"));
        assert!(ver.files.contains_key("Game_Data/Plugins/steam_api64.dll"));

        let results = verify_directory(&dir, &db, &HashMap::new()).unwrap();
        assert_eq!(results.len(), 2);
        assert!(results
            .iter()
            .all(|r| matches!(r.verdict, FileVerdict::KnownClean { .. })));

        let _ = fs::remove_dir_all(&dir);
    }
}
