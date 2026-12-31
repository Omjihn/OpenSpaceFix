//! End-to-end encryption (`ChaCha20-Poly1305`), Noise-style mutual X25519/Ed25519
//! session handshakes, Argon2id passphrase authentication, Ed25519 public-key
//! allowlists, host approval vouchers, replay protection, and authenticated `OSFPv2`
//! NAT hole-punching probes for `osf-vlan`.

use anyhow::{anyhow, bail, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use osf_core::rendezvous::normalize_room_code;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

pub const OSFE_MAGIC: [u8; 4] = *b"OSFE";
/// Standard session header: `[b"OSFE"][kind: 1B][sender_peer_id: 8B][counter: 8B LE]`
pub const OSFE_HEADER_LEN: usize = 4 + 1 + 8 + 8;
/// Headless v2 header: `[b"OSFE"][kind: 1B][sender_peer_id: 8B][session_epoch: 8B LE][counter: 8B LE]`
pub const OSFE_HEADLESS_HEADER_LEN: usize = 4 + 1 + 8 + 8 + 8;
pub const OSFE_TAG_LEN: usize = 16;

pub const OSFP_AUTH_MAGIC: [u8; 4] = *b"OSFP";
pub const OSFP_AUTH_PING_KIND: u8 = 0x10;
pub const OSFP_AUTH_ACK_KIND: u8 = 0x11;
/// `[b"OSFP"][kind: 1B][sender_peer_id: 8B][counter: 8B LE][challenge: 8B LE][hmac_trunc16: 16B]`
pub const OSFP_AUTH_LEN: usize = 4 + 1 + 8 + 8 + 8 + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EncryptionMode {
    /// Mandatory end-to-end ChaCha20-Poly1305 encryption (`OSFE` + authenticated `OSFPv2`).
    #[default]
    Required,
    /// Legacy plaintext `OSFV` mode (forbidden when passphrase or public-key allowlist is set).
    Disabled,
}

impl EncryptionMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "required" | "true" | "1" | "on" | "e2ee" | "chacha20" => Some(Self::Required),
            "disabled" | "false" | "0" | "off" | "none" => Some(Self::Disabled),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Clone, Default)]
pub struct RoomSecurityConfig {
    pub passphrase: Option<String>,
    pub allowed_pubkeys: Vec<[u8; 32]>,
    /// Ed25519 public keys remembered as manually approved across reconnects/restarts.
    /// Does NOT count as strong auth for unknown peers (`has_strong_auth()` remains unchanged).
    pub approved_pubkeys: Vec<[u8; 32]>,
    /// Ordered priority list of trusted co-host Ed25519 public keys.
    /// Co-hosts can approve pending peers and take priority during host migration.
    pub co_host_pubkeys: Vec<[u8; 32]>,
    /// Optional Permanent Room owner Ed25519 public key.
    /// When set, `IP:port` endpoints and sessions are strictly withheld until the
    /// owner (or a co-host proving ownership) is cryptographically verified.
    pub expected_owner_pubkey: Option<[u8; 32]>,
    /// Requested manual host peer approval setting.
    /// Note: `effective_manual_approval()` is ALWAYS `true` when `!has_strong_auth()`.
    pub require_manual_approval: bool,
    /// Set to `true` when the user explicitly requested `--auto-approve` / `manual_approval = false`
    /// so `validate()` rejects unauthenticated auto-approval at startup.
    pub explicit_auto_approve_requested: bool,
    pub encryption: EncryptionMode,
    pub identity_path: Option<PathBuf>,
    pub identity_override: Option<NodeIdentity>,
}

impl std::fmt::Debug for RoomSecurityConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomSecurityConfig")
            .field("has_passphrase", &self.has_passphrase())
            .field("allowed_pubkeys_count", &self.allowed_pubkeys.len())
            .field("approved_pubkeys_count", &self.approved_pubkeys.len())
            .field("co_host_pubkeys_count", &self.co_host_pubkeys.len())
            .field(
                "expected_owner_fingerprint",
                &self.expected_owner_pubkey.as_ref().map(pubkey_fingerprint),
            )
            .field("require_manual_approval", &self.require_manual_approval)
            .field(
                "explicit_auto_approve_requested",
                &self.explicit_auto_approve_requested,
            )
            .field("encryption", &self.encryption)
            .field("identity_path", &self.identity_path)
            .field("has_identity_override", &self.identity_override.is_some())
            .finish()
    }
}

impl RoomSecurityConfig {
    pub fn has_passphrase(&self) -> bool {
        self.passphrase
            .as_ref()
            .is_some_and(|p| !p.trim().is_empty())
    }

    pub fn has_allowlist(&self) -> bool {
        !self.allowed_pubkeys.is_empty()
    }

    pub fn has_expected_owner(&self) -> bool {
        self.expected_owner_pubkey.is_some()
    }

    pub fn has_strong_auth(&self) -> bool {
        self.has_passphrase() || self.has_allowlist()
    }

    /// Manual host peer approval is MANDATORY whenever a room has neither a passphrase
    /// nor a public-key allowlist, and optional when strong auth is enabled.
    pub fn effective_manual_approval(&self) -> bool {
        !self.has_strong_auth() || self.require_manual_approval
    }

    pub fn validate(&self) -> Result<()> {
        if self.has_strong_auth() && self.encryption == EncryptionMode::Disabled {
            bail!("encryption cannot be disabled when a passphrase or public-key allowlist is configured");
        }
        if !self.has_strong_auth() && self.explicit_auto_approve_requested {
            bail!(
                "manual host peer approval is mandatory when no passphrase and no public-key allowlist are configured"
            );
        }
        Ok(())
    }
}

/// Persistent Ed25519 identity keypair for `osf-vlan` peer authentication and host vouchers.
pub struct NodeIdentity {
    secret_seed: [u8; 32],
    signing_key: SigningKey,
}

impl Drop for NodeIdentity {
    fn drop(&mut self) {
        self.secret_seed.zeroize();
    }
}

impl Clone for NodeIdentity {
    fn clone(&self) -> Self {
        Self::from_secret_bytes(self.secret_seed)
    }
}

impl NodeIdentity {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_secret_bytes(seed)
    }

    pub fn from_secret_bytes(seed: [u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        Self {
            secret_seed: seed,
            signing_key,
        }
    }

    pub fn default_path() -> Option<PathBuf> {
        #[cfg(target_os = "windows")]
        let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
        #[cfg(not(target_os = "windows"))]
        let base = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config"))?;
        Some(base.join("OpenSpaceFix").join("vlan_identity.key"))
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.is_file() {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("failed to read identity key {}", path.display()))?;
            let trimmed = raw.trim();
            let was_plaintext = !trimmed.starts_with(osf_core::secret_store::DPAPI_PREFIX);
            let mut plain_hex = osf_core::secret_store::unprotect_secret_string(trimmed)
                .map_err(|e| anyhow!("failed to decrypt identity key {}: {e}", path.display()))?;
            let mut decoded = hex::decode(plain_hex.trim())
                .with_context(|| format!("invalid hex in identity key {}", path.display()))?;
            if decoded.len() != 32 {
                plain_hex.zeroize();
                decoded.zeroize();
                bail!("identity key {} must be 32 bytes (64 hex chars)", path.display());
            }
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded);
            decoded.zeroize();
            // Seamless migration: protect existing plaintext identity key on Windows.
            #[cfg(target_os = "windows")]
            if was_plaintext {
                let mut protected = osf_core::secret_store::protect_secret_string(plain_hex.trim())
                    .map_err(|e| {
                        plain_hex.zeroize();
                        seed.zeroize();
                        anyhow!("failed to DPAPI-protect identity key {}: {e}", path.display())
                    })?;
                let wres = write_private_file(path, protected.as_bytes());
                protected.zeroize();
                wres.with_context(|| format!("failed to migrate identity key {}", path.display()))?;
            }
            let _ = was_plaintext;
            plain_hex.zeroize();
            osf_core::secret_store::restrict_file_to_current_user(path)
                .map_err(|e| anyhow!("failed to restrict permissions on {}: {e}", path.display()))?;
            return Ok(Self::from_secret_bytes(seed));
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let id = Self::generate();
        let mut hex_seed = hex::encode(id.secret_seed);
        let mut stored = match osf_core::secret_store::protect_secret_string(&hex_seed) {
            Ok(s) => s,
            Err(e) => {
                hex_seed.zeroize();
                return Err(anyhow!(
                    "failed to protect new identity key {}: {e}",
                    path.display()
                ));
            }
        };
        let write_res = write_private_file(path, stored.as_bytes());
        hex_seed.zeroize();
        stored.zeroize();
        write_res.with_context(|| format!("failed to save identity key {}", path.display()))?;
        osf_core::secret_store::restrict_file_to_current_user(path)
            .map_err(|e| anyhow!("failed to restrict permissions on {}: {e}", path.display()))?;
        Ok(id)
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    pub fn secret_seed_hex(&self) -> String {
        hex::encode(self.secret_seed)
    }

    pub fn secret_seed_bytes(&self) -> [u8; 32] {
        self.secret_seed
    }

    pub fn fingerprint(&self) -> String {
        pubkey_fingerprint(&self.public_key_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        f.write_all(contents)?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

/// Parses an Ed25519 public key from 64 hex chars (optionally prefixed with `osf1:`).
pub fn parse_pubkey_hex(raw: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("osf1:")
        .or_else(|| trimmed.strip_prefix("OSF1:"))
        .unwrap_or(trimmed)
        .trim();
    let bytes = hex::decode(hex_part).context("public key must be 64 hex characters")?;
    if bytes.len() != 32 {
        bail!("Ed25519 public key must be 32 bytes (64 hex chars), got {} bytes", bytes.len());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    // Validate point lies on Ed25519 curve
    let _ = VerifyingKey::from_bytes(&arr).context("invalid Ed25519 public key point")?;
    Ok(arr)
}

/// Human-verifiable 16-hex-char fingerprint (`XXXX-XXXX-XXXX-XXXX`) of an Ed25519 public key.
pub fn pubkey_fingerprint(pk: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-fp-v1:");
    hasher.update(pk);
    let digest = hasher.finalize();
    format!(
        "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

pub fn verify_ed25519_strict(pk_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pk_bytes) else {
        return false;
    };
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify_strict(msg, &sig).is_ok()
}

/// Argon2id-derived room pre-shared key material from a user passphrase.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RoomPsk {
    handshake_mac_key: [u8; 32],
    handshake_mix_key: [u8; 32],
    headless_master_key: [u8; 32],
    pake_pw_key: [u8; 32],
}

impl RoomPsk {
    pub fn derive(room_code: &str, passphrase: &str) -> Result<Self> {
        let code = normalize_room_code(room_code).map_err(|e| anyhow!(e))?;
        let trimmed = passphrase.trim();
        if trimmed.is_empty() {
            bail!("room passphrase cannot be empty");
        }

        let mut salt_hasher = Sha256::new();
        salt_hasher.update(b"osf-vlan-argon2id-salt-v1:");
        salt_hasher.update(code.as_bytes());
        let salt: [u8; 32] = salt_hasher.finalize().into();

        // OWASP interactive Argon2id profile: 19 MiB memory, 2 iterations, 1 lane, 32-byte output
        let params = Params::new(19 * 1024, 2, 1, Some(32))
            .map_err(|e| anyhow!("invalid Argon2id parameters: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut master = [0u8; 32];
        argon2
            .hash_password_into(trimmed.as_bytes(), &salt, &mut master)
            .map_err(|e| anyhow!("Argon2id derivation failed: {e}"))?;

        let hk = Hkdf::<Sha256>::new(Some(&salt), &master);
        master.zeroize();

        let mut handshake_mac_key = [0u8; 32];
        let mut handshake_mix_key = [0u8; 32];
        let mut headless_master_key = [0u8; 32];
        let mut pake_pw_key = [0u8; 32];
        hk.expand(b"osf-vlan-psk-hs-mac-v1", &mut handshake_mac_key)
            .expect("valid HKDF length");
        hk.expand(b"osf-vlan-psk-hs-mix-v1", &mut handshake_mix_key)
            .expect("valid HKDF length");
        hk.expand(b"osf-vlan-psk-headless-master-v1", &mut headless_master_key)
            .expect("valid HKDF length");
        hk.expand(b"osf-vlan-spake2-pw-v2", &mut pake_pw_key)
            .expect("valid HKDF length");

        Ok(Self {
            handshake_mac_key,
            handshake_mix_key,
            headless_master_key,
            pake_pw_key,
        })
    }

    /// Returns the Argon2id+HKDF password material fed into SPAKE2 (never sent over the wire).
    pub fn pake_password_bytes(&self) -> &[u8; 32] {
        &self.pake_pw_key
    }

    pub fn compute_mac(&self, transcript: &[u8]) -> [u8; 32] {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.handshake_mac_key).expect("32-byte HMAC key");
        mac.update(transcript);
        mac.finalize().into_bytes().into()
    }

    pub fn verify_mac(&self, transcript: &[u8], tag: &[u8]) -> bool {
        let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(&self.handshake_mac_key) else {
            return false;
        };
        mac.update(transcript);
        mac.verify_slice(tag).is_ok()
    }

    /// Derives a per-sender, per-session-epoch AEAD key for headless static-relay mode.
    /// Mixing the random 64-bit `session_epoch` guarantees restarts never reuse `(key, nonce)`.
    pub fn derive_headless_sender_key(
        &self,
        room_code: &str,
        sender_peer_id: &str,
        session_epoch: u64,
    ) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(room_code.as_bytes()), &self.headless_master_key);
        let mut info = Vec::with_capacity(32 + sender_peer_id.len() + 8);
        info.extend_from_slice(b"osf-vlan-headless-v2:");
        info.extend_from_slice(sender_peer_id.as_bytes());
        info.extend_from_slice(&session_epoch.to_le_bytes());
        let mut key = [0u8; 32];
        hk.expand(&info, &mut key).expect("valid HKDF length");
        key
    }
}

const REPLAY_WINDOW_WORDS: usize = 33; // 32 * 64 = 2048 active window + 1 guard word to avoid ring aliasing
pub const REPLAY_WINDOW_SIZE: u64 = 2048;

/// 2048-packet sliding anti-replay window (RFC 6479 ring bitmap).
/// `is_fresh` MUST be checked prior to AEAD decryption and `record` called ONLY after
/// AEAD authentication succeeds so unauthenticated packets cannot advance the window.
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest: Option<u64>,
    bitmap: [u64; REPLAY_WINDOW_WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            highest: None,
            bitmap: [0u64; REPLAY_WINDOW_WORDS],
        }
    }
}

impl ReplayWindow {
    pub fn is_fresh(&self, seq: u64) -> bool {
        let Some(hi) = self.highest else {
            return true;
        };
        if seq > hi {
            return true;
        }
        let diff = hi - seq;
        if diff >= REPLAY_WINDOW_SIZE {
            return false;
        }
        let word = ((seq >> 6) % (REPLAY_WINDOW_WORDS as u64)) as usize;
        let bit = 1u64 << (seq & 63);
        (self.bitmap[word] & bit) == 0
    }

    pub fn record(&mut self, seq: u64) {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.bitmap = [0u64; REPLAY_WINDOW_WORDS];
                let word = ((seq >> 6) % (REPLAY_WINDOW_WORDS as u64)) as usize;
                self.bitmap[word] = 1u64 << (seq & 63);
            }
            Some(hi) if seq > hi => {
                let old_block = hi >> 6;
                let new_block = seq >> 6;
                let block_diff = new_block - old_block;
                if block_diff >= REPLAY_WINDOW_WORDS as u64 {
                    self.bitmap = [0u64; REPLAY_WINDOW_WORDS];
                } else {
                    for step in 1..=block_diff {
                        let w = ((old_block + step) % (REPLAY_WINDOW_WORDS as u64)) as usize;
                        self.bitmap[w] = 0;
                    }
                }
                let word = (new_block % (REPLAY_WINDOW_WORDS as u64)) as usize;
                self.bitmap[word] |= 1u64 << (seq & 63);
                self.highest = Some(seq);
            }
            Some(hi) => {
                if hi - seq < REPLAY_WINDOW_SIZE {
                    let word = ((seq >> 6) % (REPLAY_WINDOW_WORDS as u64)) as usize;
                    self.bitmap[word] |= 1u64 << (seq & 63);
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OsfeKind {
    Unicast = 0,
    Broadcast = 1,
    HeadlessUnicast = 2,
    HeadlessBroadcast = 3,
}

impl OsfeKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unicast),
            1 => Some(Self::Broadcast),
            2 => Some(Self::HeadlessUnicast),
            3 => Some(Self::HeadlessBroadcast),
            _ => None,
        }
    }

    pub fn is_headless(self) -> bool {
        matches!(self, Self::HeadlessUnicast | Self::HeadlessBroadcast)
    }
}

/// Encrypts a headless static-PSK IPv4 packet with a 29-byte v2 header carrying the
/// random 64-bit `session_epoch` bound as AEAD AAD.
pub fn seal_headless_osfe_frame(
    key_bytes: &[u8; 32],
    kind: OsfeKind,
    sender_peer_id: &str,
    session_epoch: u64,
    counter: u64,
    plaintext_ipv4: &[u8],
) -> Result<Vec<u8>> {
    if !kind.is_headless() {
        bail!("seal_headless_osfe_frame requires a headless OsfeKind");
    }
    if sender_peer_id.len() != 8 || !sender_peer_id.is_ascii() {
        bail!("sender_peer_id must be 8 ASCII characters");
    }
    if counter == u64::MAX {
        bail!("OSFE counter exhausted; restart required");
    }
    let mut header = [0u8; OSFE_HEADLESS_HEADER_LEN];
    header[0..4].copy_from_slice(&OSFE_MAGIC);
    header[4] = kind as u8;
    header[5..13].copy_from_slice(sender_peer_id.as_bytes());
    header[13..21].copy_from_slice(&session_epoch.to_le_bytes());
    header[21..29].copy_from_slice(&counter.to_le_bytes());

    let nonce = build_osfe_nonce(kind, counter);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let mut out = Vec::with_capacity(OSFE_HEADLESS_HEADER_LEN + plaintext_ipv4.len() + OSFE_TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext_ipv4);
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &header,
            &mut out[OSFE_HEADLESS_HEADER_LEN..],
        )
        .map_err(|_| anyhow!("OSFE headless encryption failed"))?;
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

fn build_osfe_nonce(kind: OsfeKind, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = kind as u8;
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    nonce
}

/// Encrypts an IPv4 packet into `out` as an `OSFE` ChaCha20-Poly1305 frame using a pre-expanded
/// cipher, binding the 21-byte header (`[b"OSFE"][kind][sender_peer_id][counter]`) as AAD.
pub fn seal_osfe_frame_with_cipher_into(
    cipher: &ChaCha20Poly1305,
    kind: OsfeKind,
    sender_peer_id: &str,
    counter: u64,
    plaintext_ipv4: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if sender_peer_id.len() != 8 || !sender_peer_id.is_ascii() {
        bail!("sender_peer_id must be 8 ASCII characters");
    }
    if counter == u64::MAX {
        bail!("OSFE counter exhausted; session rekey required");
    }
    let mut header = [0u8; OSFE_HEADER_LEN];
    header[0..4].copy_from_slice(&OSFE_MAGIC);
    header[4] = kind as u8;
    header[5..13].copy_from_slice(sender_peer_id.as_bytes());
    header[13..21].copy_from_slice(&counter.to_le_bytes());

    let nonce = build_osfe_nonce(kind, counter);
    out.clear();
    out.reserve(OSFE_HEADER_LEN + plaintext_ipv4.len() + OSFE_TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext_ipv4);
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            &header,
            &mut out[OSFE_HEADER_LEN..],
        )
        .map_err(|_| anyhow!("OSFE ChaCha20-Poly1305 encryption failed"))?;
    out.extend_from_slice(tag.as_slice());
    Ok(())
}

/// Encrypts an IPv4 packet into an `OSFE` ChaCha20-Poly1305 frame, binding the 21-byte
/// header (`[b"OSFE"][kind][sender_peer_id][counter]`) as AEAD Associated Data (AAD).
pub fn seal_osfe_frame(
    key_bytes: &[u8; 32],
    kind: OsfeKind,
    sender_peer_id: &str,
    counter: u64,
    plaintext_ipv4: &[u8],
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let mut out = Vec::new();
    seal_osfe_frame_with_cipher_into(
        &cipher,
        kind,
        sender_peer_id,
        counter,
        plaintext_ipv4,
        &mut out,
    )?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsfeHeader<'a> {
    pub kind: OsfeKind,
    pub sender_peer_id: &'a str,
    pub session_epoch: Option<u64>,
    pub counter: u64,
    pub header_bytes: &'a [u8],
    pub ciphertext: &'a [u8],
}

pub fn parse_osfe_header(frame: &[u8]) -> Option<OsfeHeader<'_>> {
    if frame.len() < OSFE_HEADER_LEN + OSFE_TAG_LEN || frame[0..4] != OSFE_MAGIC {
        return None;
    }
    let kind = OsfeKind::from_u8(frame[4])?;
    let sender_peer_id = std::str::from_utf8(&frame[5..13]).ok()?;
    if !sender_peer_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    if kind.is_headless() {
        if frame.len() < OSFE_HEADLESS_HEADER_LEN + OSFE_TAG_LEN {
            return None;
        }
        let mut ep_bytes = [0u8; 8];
        ep_bytes.copy_from_slice(&frame[13..21]);
        let session_epoch = u64::from_le_bytes(ep_bytes);
        let mut cnt_bytes = [0u8; 8];
        cnt_bytes.copy_from_slice(&frame[21..29]);
        let counter = u64::from_le_bytes(cnt_bytes);
        Some(OsfeHeader {
            kind,
            sender_peer_id,
            session_epoch: Some(session_epoch),
            counter,
            header_bytes: &frame[..OSFE_HEADLESS_HEADER_LEN],
            ciphertext: &frame[OSFE_HEADLESS_HEADER_LEN..],
        })
    } else {
        let mut cnt_bytes = [0u8; 8];
        cnt_bytes.copy_from_slice(&frame[13..21]);
        let counter = u64::from_le_bytes(cnt_bytes);
        Some(OsfeHeader {
            kind,
            sender_peer_id,
            session_epoch: None,
            counter,
            header_bytes: &frame[..OSFE_HEADER_LEN],
            ciphertext: &frame[OSFE_HEADER_LEN..],
        })
    }
}

/// Verifies anti-replay freshness, authenticates and decrypts an `OSFE` frame in place into
/// `out` using a pre-expanded cipher, and advances `replay_window` ONLY if AEAD succeeds.
pub fn open_osfe_frame_with_cipher_into(
    cipher: &ChaCha20Poly1305,
    hdr: &OsfeHeader<'_>,
    replay_window: &mut ReplayWindow,
    out: &mut Vec<u8>,
) -> Result<()> {
    if !replay_window.is_fresh(hdr.counter) {
        bail!("replayed or stale OSFE packet counter {}", hdr.counter);
    }
    if hdr.ciphertext.len() < OSFE_TAG_LEN {
        bail!("OSFE frame too short for authentication tag");
    }
    let ct_len = hdr.ciphertext.len() - OSFE_TAG_LEN;
    let (ct, tag_bytes) = hdr.ciphertext.split_at(ct_len);
    out.clear();
    out.extend_from_slice(ct);
    let nonce = build_osfe_nonce(hdr.kind, hdr.counter);
    if cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce),
            hdr.header_bytes,
            out.as_mut_slice(),
            tag_bytes.into(),
        )
        .is_err()
    {
        out.clear();
        bail!("OSFE authentication tag mismatch");
    }
    replay_window.record(hdr.counter);
    Ok(())
}

/// Verifies anti-replay freshness, authenticates and decrypts an `OSFE` frame,
/// and advances `replay_window` ONLY if ChaCha20-Poly1305 verification succeeds.
pub fn open_osfe_frame(
    key_bytes: &[u8; 32],
    hdr: &OsfeHeader<'_>,
    replay_window: &mut ReplayWindow,
) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key_bytes));
    let mut out = Vec::new();
    open_osfe_frame_with_cipher_into(&cipher, hdr, replay_window, &mut out)?;
    Ok(out)
}

/// Encodes an authenticated `OSFPv2` NAT hole-punching probe bound to `target_peer_id`
/// with a monotonic counter and path-validation challenge so attackers cannot replay
/// probes or hijack/reflect direct routes.
pub fn encode_authenticated_punch(
    punch_key: &[u8; 32],
    room_code: &str,
    is_ack: bool,
    sender_peer_id: &str,
    target_peer_id: &str,
    counter: u64,
    challenge: u64,
) -> Option<Vec<u8>> {
    if counter == 0 || sender_peer_id.len() != 8 || target_peer_id.len() != 8 {
        return None;
    }

    let kind = if is_ack {
        OSFP_AUTH_ACK_KIND
    } else {
        OSFP_AUTH_PING_KIND
    };
    let mut out = Vec::with_capacity(OSFP_AUTH_LEN);
    out.extend_from_slice(&OSFP_AUTH_MAGIC);
    out.push(kind);
    out.extend_from_slice(sender_peer_id.as_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    out.extend_from_slice(&challenge.to_le_bytes());

    let tag = compute_punch_tag(punch_key, room_code, target_peer_id, &out[..29]);
    out.extend_from_slice(&tag);
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAuthPunch {
    pub is_ack: bool,
    pub sender_peer_id: String,
    pub counter: u64,
    pub challenge: u64,
}

pub fn parse_authenticated_punch_header(data: &[u8]) -> Option<(bool, &str, u64, u64, &[u8], &[u8])> {
    if data.len() != OSFP_AUTH_LEN || data[0..4] != OSFP_AUTH_MAGIC {
        return None;
    }
    let is_ack = match data[4] {
        OSFP_AUTH_PING_KIND => false,
        OSFP_AUTH_ACK_KIND => true,
        _ => return None,
    };
    let sender = std::str::from_utf8(&data[5..13]).ok()?;
    if !sender.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut ctr_bytes = [0u8; 8];
    ctr_bytes.copy_from_slice(&data[13..21]);
    let counter = u64::from_le_bytes(ctr_bytes);
    if counter == 0 {
        return None;
    }
    let mut chal_bytes = [0u8; 8];
    chal_bytes.copy_from_slice(&data[21..29]);
    let challenge = u64::from_le_bytes(chal_bytes);
    Some((is_ack, sender, counter, challenge, &data[..29], &data[29..45]))
}

pub fn verify_authenticated_punch(
    punch_key: &[u8; 32],
    room_code: &str,
    local_peer_id: &str,
    data: &[u8],
) -> Option<VerifiedAuthPunch> {
    let (is_ack, sender, counter, challenge, prefix, tag) = parse_authenticated_punch_header(data)?;
    let expected = compute_punch_tag(punch_key, room_code, local_peer_id, prefix);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return None;
    }
    Some(VerifiedAuthPunch {
        is_ack,
        sender_peer_id: sender.to_string(),
        counter,
        challenge,
    })
}

fn compute_punch_tag(
    punch_key: &[u8; 32],
    room_code: &str,
    target_peer_id: &str,
    header_29: &[u8],
) -> [u8; 16] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(punch_key).expect("32-byte punch key");
    mac.update(b"osf-vlan-osfp-v2:");
    mac.update(room_code.as_bytes());
    mac.update(b":");
    mac.update(target_peer_id.as_bytes());
    mac.update(b":");
    mac.update(header_29);
    let full = mac.finalize().into_bytes();
    let mut trunc = [0u8; 16];
    trunc.copy_from_slice(&full[..16]);
    trunc
}

// ============================================================================
// Signaling Discovery, Host Vouchers, and 3-Step Noise-Style Mutual Handshake
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanHello {
    pub peer_id: String,
    pub name: String,
    pub identity_pk: String,
    pub hello_nonce: String,
    pub sig: String,
}

fn hello_transcript(
    room_code: &str,
    peer_id: &str,
    name: &str,
    identity_pk: &[u8; 32],
    hello_nonce: &[u8; 16],
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-hello-v2\0");
    hasher.update(room_code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&(name.len() as u32).to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(identity_pk);
    hasher.update(hello_nonce);
    hasher.finalize().to_vec()
}

pub fn build_vlan_hello(
    room_code: &str,
    peer_id: &str,
    name: &str,
    identity: &NodeIdentity,
    hello_nonce: &[u8; 16],
    _psk: Option<&RoomPsk>,
) -> VlanHello {
    let pk = identity.public_key_bytes();
    let transcript = hello_transcript(room_code, peer_id, name, &pk, hello_nonce);
    let sig = identity.sign(&transcript);
    VlanHello {
        peer_id: peer_id.to_string(),
        name: name.to_string(),
        identity_pk: hex::encode(pk),
        hello_nonce: hex::encode(hello_nonce),
        sig: hex::encode(sig),
    }
}

pub fn verify_vlan_hello(
    room_code: &str,
    hello: &VlanHello,
    _psk: Option<&RoomPsk>,
) -> Result<([u8; 32], [u8; 16])> {
    let pk = parse_pubkey_hex(&hello.identity_pk)?;
    let nonce_vec = hex::decode(hello.hello_nonce.trim()).context("invalid hello_nonce hex")?;
    if nonce_vec.len() != 16 {
        bail!("hello_nonce must be 16 bytes");
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(hello.sig.trim()).context("invalid hello sig hex")?;
    if sig_vec.len() != 64 {
        bail!("hello signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);

    let transcript = hello_transcript(room_code, &hello.peer_id, &hello.name, &pk, &nonce);
    if !verify_ed25519_strict(&pk, &transcript, &sig) {
        bail!("Ed25519 signature verification failed on vlan_hello");
    }
    Ok((pk, nonce))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalVoucher {
    pub room_code: String,
    pub host_peer_id: String,
    pub host_identity_pk: String,
    pub host_hello_nonce: String,
    pub approved_peer_id: String,
    pub approved_identity_pk: String,
    #[serde(default)]
    pub roster_epoch: u64,
    pub host_sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanRoster {
    pub host_peer_id: String,
    pub host_identity_pk: String,
    pub host_hello_nonce: String,
    pub roster_epoch: u64,
    pub roster_sig: String,
    pub vouchers: Vec<ApprovalVoucher>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanBroadcastKeyRotate {
    pub from_peer: String,
    pub to_peer: String,
    pub key_epoch: u64,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanSealedBridgeAnnounce {
    pub from_peer: String,
    pub to_peer: String,
    pub bridge_epoch: u64,
    pub nonce: String,
    pub ciphertext: String,
}

fn decode_16_byte_nonce_hex(raw: &str, label: &str) -> Result<[u8; 16]> {
    let bytes = hex::decode(raw.trim()).with_context(|| format!("invalid {label} hex"))?;
    if bytes.len() != 16 {
        bail!("{label} must be 16 bytes");
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn roster_transcript(
    room_code: &str,
    host_peer_id: &str,
    host_pk: &[u8; 32],
    host_hello_nonce: &[u8; 16],
    roster_epoch: u64,
    vouchers: &[ApprovalVoucher],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-roster-v3\0");
    hasher.update(room_code.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_peer_id.as_bytes());
    hasher.update(host_pk);
    hasher.update(host_hello_nonce);
    hasher.update(roster_epoch.to_le_bytes());
    hasher.update((vouchers.len() as u32).to_le_bytes());
    for v in vouchers {
        hasher.update(v.approved_peer_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(v.approved_identity_pk.as_bytes());
        hasher.update(b"\0");
        hasher.update(v.host_hello_nonce.as_bytes());
        hasher.update(b"\0");
        hasher.update(v.roster_epoch.to_le_bytes());
        hasher.update(v.host_sig.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize().into()
}

pub fn sign_vlan_roster(
    room_code: &str,
    host_peer_id: &str,
    host_identity: &NodeIdentity,
    host_hello_nonce: &[u8; 16],
    roster_epoch: u64,
    vouchers: Vec<ApprovalVoucher>,
) -> VlanRoster {
    let host_pk = host_identity.public_key_bytes();
    let digest = roster_transcript(
        room_code,
        host_peer_id,
        &host_pk,
        host_hello_nonce,
        roster_epoch,
        &vouchers,
    );
    let sig = host_identity.sign(&digest);
    VlanRoster {
        host_peer_id: host_peer_id.to_string(),
        host_identity_pk: hex::encode(host_pk),
        host_hello_nonce: hex::encode(host_hello_nonce),
        roster_epoch,
        roster_sig: hex::encode(sig),
        vouchers,
    }
}

pub fn verify_vlan_roster(
    expected_room_code: &str,
    expected_host_pk: &[u8; 32],
    expected_host_hello_nonce: Option<&[u8; 16]>,
    roster: &VlanRoster,
) -> Result<[u8; 16]> {
    if roster.roster_epoch == 0 {
        bail!("roster_epoch must be >= 1");
    }
    let host_pk = parse_pubkey_hex(&roster.host_identity_pk)?;
    if &host_pk != expected_host_pk {
        bail!("roster host public key mismatch");
    }
    let roster_nonce = decode_16_byte_nonce_hex(&roster.host_hello_nonce, "roster host_hello_nonce")?;
    if let Some(expected_nonce) = expected_host_hello_nonce {
        if &roster_nonce != expected_nonce {
            bail!("roster host_hello_nonce does not match active host session nonce");
        }
    }
    let sig_vec = hex::decode(roster.roster_sig.trim()).context("invalid roster_sig hex")?;
    if sig_vec.len() != 64 {
        bail!("roster_sig must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    let digest = roster_transcript(
        expected_room_code,
        &roster.host_peer_id,
        &host_pk,
        &roster_nonce,
        roster.roster_epoch,
        &roster.vouchers,
    );
    if !verify_ed25519_strict(&host_pk, &digest, &sig) {
        bail!("invalid Ed25519 signature on vlan_roster");
    }
    Ok(roster_nonce)
}

/// Ed25519-signed announcement of allowlisted Host-to-LAN bridge targets visible to a peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanBridgeAnnounce {
    pub peer_id: String,
    pub identity_pk: String,
    pub bridge_epoch: u64,
    pub routes: Vec<crate::bridge::BridgeAdvertisedEntry>,
    pub sig: String,
}

fn bridge_announce_transcript(
    room_code: &str,
    peer_id: &str,
    identity_pk: &[u8; 32],
    bridge_epoch: u64,
    routes: &[crate::bridge::BridgeAdvertisedEntry],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-bridge-v1\0");
    hasher.update(room_code.trim().to_ascii_uppercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(identity_pk);
    hasher.update(bridge_epoch.to_le_bytes());
    hasher.update((routes.len() as u32).to_le_bytes());
    for r in routes {
        hasher.update(r.label.as_bytes());
        hasher.update(b"\0");
        hasher.update(r.target_cidr.network.octets());
        hasher.update([r.target_cidr.prefix_len]);
        hasher.update(r.protocol.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(r.port_range.start.to_le_bytes());
        hasher.update(r.port_range.end.to_le_bytes());
        match r.virtual_port {
            Some(vp) => {
                hasher.update([1u8]);
                hasher.update(vp.to_le_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update([u8::from(r.routable)]);
    }
    hasher.finalize().into()
}

pub fn sign_vlan_bridge_announce(
    room_code: &str,
    peer_id: &str,
    identity: &NodeIdentity,
    bridge_epoch: u64,
    routes: Vec<crate::bridge::BridgeAdvertisedEntry>,
) -> VlanBridgeAnnounce {
    let pk = identity.public_key_bytes();
    let digest = bridge_announce_transcript(room_code, peer_id, &pk, bridge_epoch, &routes);
    let sig = identity.sign(&digest);
    VlanBridgeAnnounce {
        peer_id: peer_id.to_string(),
        identity_pk: hex::encode(pk),
        bridge_epoch,
        routes,
        sig: hex::encode(sig),
    }
}

pub fn verify_vlan_bridge_announce(
    expected_room_code: &str,
    expected_peer_id: &str,
    expected_pk: &[u8; 32],
    ann: &VlanBridgeAnnounce,
) -> Result<()> {
    if ann.bridge_epoch == 0 {
        bail!("bridge_epoch must be >= 1");
    }
    if ann.peer_id != expected_peer_id {
        bail!("bridge announce peer_id mismatch");
    }
    if ann.routes.len() > crate::bridge::MAX_BRIDGE_RULES {
        bail!("too many advertised bridge routes");
    }
    let pk = parse_pubkey_hex(&ann.identity_pk)?;
    if &pk != expected_pk {
        bail!("bridge announce identity_pk mismatch");
    }
    let sig_vec = hex::decode(ann.sig.trim()).context("invalid bridge announce sig hex")?;
    if sig_vec.len() != 64 {
        bail!("bridge announce sig must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    let digest = bridge_announce_transcript(
        expected_room_code,
        &ann.peer_id,
        &pk,
        ann.bridge_epoch,
        &ann.routes,
    );
    if !verify_ed25519_strict(&pk, &digest, &sig) {
        bail!("invalid Ed25519 signature on vlan_bridge_announce");
    }
    for r in &ann.routes {
        r.validate().map_err(|e| anyhow!(e))?;
    }
    Ok(())
}

fn voucher_transcript(
    room_code: &str,
    host_peer_id: &str,
    host_pk: &[u8; 32],
    host_hello_nonce: &[u8; 16],
    approved_peer_id: &str,
    approved_pk: &[u8; 32],
    roster_epoch: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-voucher-v3\0");
    hasher.update(room_code.as_bytes());
    hasher.update(b"\0");
    hasher.update(host_peer_id.as_bytes());
    hasher.update(host_pk);
    hasher.update(host_hello_nonce);
    hasher.update(approved_peer_id.as_bytes());
    hasher.update(approved_pk);
    hasher.update(roster_epoch.to_le_bytes());
    hasher.finalize().into()
}

pub fn sign_approval_voucher_for_epoch(
    room_code: &str,
    host_peer_id: &str,
    host_identity: &NodeIdentity,
    host_hello_nonce: &[u8; 16],
    approved_peer_id: &str,
    approved_pk: &[u8; 32],
    roster_epoch: u64,
) -> ApprovalVoucher {
    let host_pk = host_identity.public_key_bytes();
    let digest = voucher_transcript(
        room_code,
        host_peer_id,
        &host_pk,
        host_hello_nonce,
        approved_peer_id,
        approved_pk,
        roster_epoch,
    );
    let sig = host_identity.sign(&digest);
    ApprovalVoucher {
        room_code: room_code.to_string(),
        host_peer_id: host_peer_id.to_string(),
        host_identity_pk: hex::encode(host_pk),
        host_hello_nonce: hex::encode(host_hello_nonce),
        approved_peer_id: approved_peer_id.to_string(),
        approved_identity_pk: hex::encode(approved_pk),
        roster_epoch,
        host_sig: hex::encode(sig),
    }
}

pub fn sign_approval_voucher(
    room_code: &str,
    host_peer_id: &str,
    host_identity: &NodeIdentity,
    host_hello_nonce: &[u8; 16],
    approved_peer_id: &str,
    approved_pk: &[u8; 32],
) -> ApprovalVoucher {
    sign_approval_voucher_for_epoch(
        room_code,
        host_peer_id,
        host_identity,
        host_hello_nonce,
        approved_peer_id,
        approved_pk,
        1,
    )
}

pub fn verify_approval_voucher(
    expected_room_code: &str,
    expected_host_peer_id: &str,
    expected_host_pk: &[u8; 32],
    expected_host_hello_nonce: &[u8; 16],
    expected_roster_epoch: u64,
    voucher: &ApprovalVoucher,
) -> Result<(String, [u8; 32])> {
    if expected_roster_epoch == 0 || voucher.roster_epoch != expected_roster_epoch {
        bail!("voucher roster_epoch mismatch");
    }
    if voucher.room_code != expected_room_code || voucher.host_peer_id != expected_host_peer_id {
        bail!("voucher room or host_peer_id mismatch");
    }
    let host_pk = parse_pubkey_hex(&voucher.host_identity_pk)?;
    if &host_pk != expected_host_pk {
        bail!("voucher host public key mismatch");
    }
    let v_nonce = decode_16_byte_nonce_hex(&voucher.host_hello_nonce, "voucher host_hello_nonce")?;
    if &v_nonce != expected_host_hello_nonce {
        bail!("voucher host_hello_nonce mismatch");
    }
    let approved_pk = parse_pubkey_hex(&voucher.approved_identity_pk)?;
    let sig_vec = hex::decode(voucher.host_sig.trim()).context("invalid voucher signature hex")?;
    if sig_vec.len() != 64 {
        bail!("voucher signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);

    let digest = voucher_transcript(
        expected_room_code,
        expected_host_peer_id,
        &host_pk,
        expected_host_hello_nonce,
        &voucher.approved_peer_id,
        &approved_pk,
        expected_roster_epoch,
    );
    if !verify_ed25519_strict(&host_pk, &digest, &sig) {
        bail!("invalid host signature on approval voucher");
    }
    Ok((voucher.approved_peer_id.clone(), approved_pk))
}

pub fn relay_co_hosts_digest(co_hosts: Option<&[String]>) -> [u8; 32] {
    let mut canonical: Vec<String> = Vec::new();
    if let Some(list) = co_hosts {
        for raw in list {
            let trimmed = raw.trim().to_ascii_lowercase();
            if !trimmed.is_empty() && !canonical.contains(&trimmed) {
                canonical.push(trimmed);
            }
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"osf-relay-cohosts-v1\0");
    hasher.update((canonical.len() as u32).to_le_bytes());
    for entry in &canonical {
        hasher.update((entry.len() as u32).to_le_bytes());
        hasher.update(entry.as_bytes());
    }
    hasher.finalize().into()
}

pub fn sign_relay_owner_auth(
    action: &str,
    room_code: &str,
    peer_id: &str,
    conn_nonce_hex: &str,
    co_hosts: Option<&[String]>,
    identity: &NodeIdentity,
) -> Result<String> {
    let code = normalize_room_code(room_code).map_err(|e| anyhow!(e))?;
    let nonce_vec = hex::decode(conn_nonce_hex.trim()).context("invalid relay challenge nonce hex")?;
    if nonce_vec.len() != 16 {
        bail!("relay challenge nonce must be 16 bytes");
    }
    let pk = identity.public_key_bytes();
    let co_digest = relay_co_hosts_digest(co_hosts);
    let mut hasher = Sha256::new();
    hasher.update(b"osf-relay-owner-auth-v2\0");
    hasher.update(action.as_bytes());
    hasher.update(b"\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&nonce_vec);
    hasher.update(pk);
    hasher.update(co_digest);
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(hex::encode(identity.sign(&digest)))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanOwnerChallenge {
    pub room_code: String,
    pub challenger_peer_id: String,
    pub target_peer_id: String,
    pub challenge_nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanOwnerProof {
    pub room_code: String,
    pub authority_peer_id: String,
    pub authority_pk: String,
    pub challenger_peer_id: String,
    pub challenge_nonce: String,
    pub owner_pk: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanOwnerAnnounce {
    pub room_code: String,
    pub authority_peer_id: String,
    pub authority_pk: String,
    pub owner_pk: String,
    pub announce_nonce: String,
    pub sig: String,
}

fn owner_proof_transcript(
    room_code: &str,
    authority_peer_id: &str,
    authority_pk: &[u8; 32],
    challenger_peer_id: &str,
    challenge_nonce: &[u8; 16],
    owner_pk: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-owner-proof-v1\0");
    hasher.update(room_code.as_bytes());
    hasher.update(b"\0");
    hasher.update(authority_peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(authority_pk);
    hasher.update(challenger_peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(challenge_nonce);
    hasher.update(owner_pk);
    hasher.finalize().into()
}

fn owner_announce_transcript(
    room_code: &str,
    authority_peer_id: &str,
    authority_pk: &[u8; 32],
    owner_pk: &[u8; 32],
    announce_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-owner-announce-v1\0");
    hasher.update(room_code.as_bytes());
    hasher.update(b"\0");
    hasher.update(authority_peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(authority_pk);
    hasher.update(owner_pk);
    hasher.update(announce_nonce);
    hasher.finalize().into()
}

pub fn sign_owner_proof(
    room_code: &str,
    authority_peer_id: &str,
    authority_identity: &NodeIdentity,
    challenger_peer_id: &str,
    challenge_nonce: &[u8; 16],
    owner_pk: &[u8; 32],
) -> VlanOwnerProof {
    let authority_pk = authority_identity.public_key_bytes();
    let digest = owner_proof_transcript(
        room_code,
        authority_peer_id,
        &authority_pk,
        challenger_peer_id,
        challenge_nonce,
        owner_pk,
    );
    let sig = authority_identity.sign(&digest);
    VlanOwnerProof {
        room_code: room_code.to_string(),
        authority_peer_id: authority_peer_id.to_string(),
        authority_pk: hex::encode(authority_pk),
        challenger_peer_id: challenger_peer_id.to_string(),
        challenge_nonce: hex::encode(challenge_nonce),
        owner_pk: hex::encode(owner_pk),
        sig: hex::encode(sig),
    }
}

pub fn verify_owner_proof(
    expected_room_code: &str,
    expected_challenger_peer_id: &str,
    expected_challenge_nonce: &[u8; 16],
    proof: &VlanOwnerProof,
) -> Result<([u8; 32], [u8; 32])> {
    if proof.room_code != expected_room_code
        || proof.challenger_peer_id != expected_challenger_peer_id
    {
        bail!("owner proof room or challenger mismatch");
    }
    let nonce_vec =
        hex::decode(proof.challenge_nonce.trim()).context("invalid challenge_nonce hex")?;
    if nonce_vec.len() != 16 || nonce_vec.as_slice() != expected_challenge_nonce {
        bail!("owner proof challenge nonce mismatch");
    }
    let authority_pk = parse_pubkey_hex(&proof.authority_pk)?;
    let owner_pk = parse_pubkey_hex(&proof.owner_pk)?;
    let sig_vec = hex::decode(proof.sig.trim()).context("invalid owner proof sig hex")?;
    if sig_vec.len() != 64 {
        bail!("owner proof signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);
    let digest = owner_proof_transcript(
        expected_room_code,
        &proof.authority_peer_id,
        &authority_pk,
        expected_challenger_peer_id,
        expected_challenge_nonce,
        &owner_pk,
    );
    if !verify_ed25519_strict(&authority_pk, &digest, &sig) {
        bail!("Ed25519 signature verification failed on vlan_owner_proof");
    }
    Ok((authority_pk, owner_pk))
}

pub fn sign_owner_announce(
    room_code: &str,
    authority_peer_id: &str,
    authority_identity: &NodeIdentity,
    owner_pk: &[u8; 32],
    announce_nonce: &[u8; 16],
) -> VlanOwnerAnnounce {
    let authority_pk = authority_identity.public_key_bytes();
    let digest = owner_announce_transcript(
        room_code,
        authority_peer_id,
        &authority_pk,
        owner_pk,
        announce_nonce,
    );
    let sig = authority_identity.sign(&digest);
    VlanOwnerAnnounce {
        room_code: room_code.to_string(),
        authority_peer_id: authority_peer_id.to_string(),
        authority_pk: hex::encode(authority_pk),
        owner_pk: hex::encode(owner_pk),
        announce_nonce: hex::encode(announce_nonce),
        sig: hex::encode(sig),
    }
}

pub fn verify_owner_announce(
    expected_room_code: &str,
    announce: &VlanOwnerAnnounce,
) -> Result<([u8; 32], [u8; 32])> {
    if announce.room_code != expected_room_code {
        bail!("owner announce room mismatch");
    }
    let nonce_vec =
        hex::decode(announce.announce_nonce.trim()).context("invalid announce_nonce hex")?;
    if nonce_vec.len() != 16 {
        bail!("announce_nonce must be 16 bytes");
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let authority_pk = parse_pubkey_hex(&announce.authority_pk)?;
    let owner_pk = parse_pubkey_hex(&announce.owner_pk)?;
    let sig_vec = hex::decode(announce.sig.trim()).context("invalid owner announce sig hex")?;
    if sig_vec.len() != 64 {
        bail!("owner announce signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);

    let digest = owner_announce_transcript(
        expected_room_code,
        &announce.authority_peer_id,
        &authority_pk,
        &owner_pk,
        &nonce,
    );
    if !verify_ed25519_strict(&authority_pk, &digest, &sig) {
        bail!("Ed25519 signature verification failed on vlan_owner_announce");
    }
    Ok((authority_pk, owner_pk))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedPeerMaterial {
    pub stun: Option<String>,
    pub lan: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_addrs: Vec<String>,
    pub broadcast_key_hex: String,
}

impl SealedPeerMaterial {
    pub fn from_local(
        stun_addr: Option<SocketAddr>,
        lan_addr: Option<SocketAddr>,
        broadcast_key: &[u8; 32],
    ) -> Self {
        Self::from_local_with_extra(stun_addr, lan_addr, &[], broadcast_key)
    }

    pub fn from_local_with_extra(
        stun_addr: Option<SocketAddr>,
        lan_addr: Option<SocketAddr>,
        extra_addrs: &[SocketAddr],
        broadcast_key: &[u8; 32],
    ) -> Self {
        let mut seen: Vec<SocketAddr> = Vec::new();
        if let Some(a) = stun_addr {
            seen.push(a);
        }
        if let Some(a) = lan_addr {
            if !seen.contains(&a) {
                seen.push(a);
            }
        }
        let mut extra = Vec::new();
        for &a in extra_addrs {
            if extra.len() >= crate::transport::MAX_CANDIDATE_ADDRS {
                break;
            }
            if !seen.contains(&a) {
                seen.push(a);
                extra.push(a.to_string());
            }
        }
        Self {
            stun: stun_addr.map(|a| a.to_string()),
            lan: lan_addr.map(|a| a.to_string()),
            extra_addrs: extra,
            broadcast_key_hex: hex::encode(broadcast_key),
        }
    }

    pub fn unpack(&self) -> Result<(Vec<SocketAddr>, [u8; 32])> {
        let mut cands = Vec::new();
        if let Some(ref s) = self.stun {
            if let Ok(addr) = s.parse::<SocketAddr>() {
                cands.push(addr);
            }
        }
        if let Some(ref l) = self.lan {
            if let Ok(addr) = l.parse::<SocketAddr>() {
                if !cands.contains(&addr) {
                    cands.push(addr);
                }
            }
        }
        for raw in &self.extra_addrs {
            if cands.len() >= crate::transport::MAX_CANDIDATE_ADDRS {
                break;
            }
            if let Ok(addr) = raw.parse::<SocketAddr>() {
                if !cands.contains(&addr) {
                    cands.push(addr);
                }
            }
        }
        let bk_vec = hex::decode(self.broadcast_key_hex.trim())
            .context("invalid broadcast_key_hex in sealed material")?;
        if bk_vec.len() != 32 {
            bail!("broadcast_key must be 32 bytes");
        }
        let mut bk = [0u8; 32];
        bk.copy_from_slice(&bk_vec);
        Ok((cands, bk))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanHsInit {
    pub from_peer: String,
    pub to_peer: String,
    pub identity_pk: String,
    pub init_eph_pk: String,
    pub init_nonce: String,
    pub target_hello_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spake2_msg: Option<String>,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanHsResp {
    pub from_peer: String,
    pub to_peer: String,
    pub identity_pk: String,
    pub init_eph_pk: String,
    pub resp_eph_pk: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spake2_msg: Option<String>,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psk_tag: Option<String>,
    pub sealed_material_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlanHsFin {
    pub from_peer: String,
    pub to_peer: String,
    pub init_eph_pk: String,
    pub resp_eph_pk: String,
    pub sealed_material_hex: String,
}

pub struct PendingInitiatorHandshake {
    eph_sk_bytes: [u8; 32],
    pub init_eph_pk: [u8; 32],
    pub init_nonce: [u8; 16],
    pub target_hello_nonce: [u8; 16],
    pub target_identity_pk: [u8; 32],
    spake2_msg_a: Option<Vec<u8>>,
    spake2_state: Option<Spake2<Ed25519Group>>,
}

impl Drop for PendingInitiatorHandshake {
    fn drop(&mut self) {
        self.eph_sk_bytes.zeroize();
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct DerivedHandshakeSecrets {
    init_to_resp_key: [u8; 32],
    resp_to_init_key: [u8; 32],
    punch_key: [u8; 32],
    control_key: [u8; 32],
    seal_resp_key: [u8; 32],
    seal_fin_key: [u8; 32],
    confirm_resp_key: [u8; 32],
}

pub struct PendingResponderHandshake {
    pub init_eph_pk: [u8; 32],
    pub resp_eph_pk: [u8; 32],
    pub transcript_hash: [u8; 32],
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    punch_key: [u8; 32],
    control_key: [u8; 32],
    seal_fin_key: [u8; 32],
}

impl Drop for PendingResponderHandshake {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
        self.punch_key.zeroize();
        self.control_key.zeroize();
        self.seal_fin_key.zeroize();
    }
}

/// Atomically increments `counter` without wrapping past `u64::MAX`.
pub(crate) fn checked_increment_atomic(counter: &AtomicU64) -> Option<u64> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        let next = cur.checked_add(1)?;
        match counter.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(prev) => return Some(prev),
            Err(actual) => cur = actual,
        }
    }
}

struct RemoteBroadcastState {
    key: [u8; 32],
    cipher: ChaCha20Poly1305,
    epoch: u64,
    replay: ReplayWindow,
}

impl Drop for RemoteBroadcastState {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Active pairwise AEAD + replay-window session for an authenticated, approved peer.
pub struct PeerCryptoSession {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    control_key: [u8; 32],
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    punch_key: [u8; 32],
    tx_counter: AtomicU64,
    punch_tx_counter: AtomicU64,
    punch_rx_replay: Mutex<ReplayWindow>,
    pending_path_challenges: Mutex<HashMap<SocketAddr, (u64, Instant)>>,
    unicast_replay: Mutex<ReplayWindow>,
    remote_broadcast: Mutex<RemoteBroadcastState>,
}

impl Drop for PeerCryptoSession {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
        self.control_key.zeroize();
        self.punch_key.zeroize();
    }
}

impl PeerCryptoSession {
    pub fn new(
        tx_key: [u8; 32],
        rx_key: [u8; 32],
        remote_broadcast_key: [u8; 32],
        punch_key: [u8; 32],
        control_key: [u8; 32],
    ) -> Self {
        let tx_cipher = ChaCha20Poly1305::new(Key::from_slice(&tx_key));
        let rx_cipher = ChaCha20Poly1305::new(Key::from_slice(&rx_key));
        let remote_broadcast_cipher =
            ChaCha20Poly1305::new(Key::from_slice(&remote_broadcast_key));
        Self {
            tx_key,
            rx_key,
            control_key,
            tx_cipher,
            rx_cipher,
            punch_key,
            tx_counter: AtomicU64::new(0),
            punch_tx_counter: AtomicU64::new(1),
            punch_rx_replay: Mutex::new(ReplayWindow::default()),
            pending_path_challenges: Mutex::new(HashMap::new()),
            unicast_replay: Mutex::new(ReplayWindow::default()),
            remote_broadcast: Mutex::new(RemoteBroadcastState {
                key: remote_broadcast_key,
                cipher: remote_broadcast_cipher,
                epoch: 0,
                replay: ReplayWindow::default(),
            }),
        }
    }

    pub fn punch_key(&self) -> &[u8; 32] {
        &self.punch_key
    }

    pub fn next_punch_counter(&self) -> Option<u64> {
        checked_increment_atomic(&self.punch_tx_counter)
    }

    pub fn check_and_mark_punch_replay(&self, counter: u64) -> bool {
        let mut guard = self.punch_rx_replay.lock().unwrap();
        if !guard.is_fresh(counter) {
            return false;
        }
        guard.record(counter);
        true
    }

    /// Issues (or reuses within 500ms) a path-validation challenge bound to `addr`.
    pub fn issue_path_challenge_for(&self, addr: SocketAddr) -> u64 {
        const MAX_PATH_CHALLENGES: usize = 8;
        let now = Instant::now();
        let mut guard = self.pending_path_challenges.lock().unwrap();
        guard.retain(|_, (_, sent)| now.saturating_duration_since(*sent) < Duration::from_secs(15));
        if let Some(&(existing, sent)) = guard.get(&addr) {
            if now.saturating_duration_since(sent) < Duration::from_millis(500) {
                return existing;
            }
        }
        if !guard.contains_key(&addr) && guard.len() >= MAX_PATH_CHALLENGES {
            if let Some(oldest_addr) = guard
                .iter()
                .min_by_key(|(_, (_, sent))| *sent)
                .map(|(k, _)| *k)
            {
                guard.remove(&oldest_addr);
            }
        }
        let challenge = OsRng.next_u64();
        guard.insert(addr, (challenge, now));
        challenge
    }

    pub fn consume_path_challenge(&self, addr: SocketAddr, challenge: u64) -> bool {
        let now = Instant::now();
        let mut guard = self.pending_path_challenges.lock().unwrap();
        let valid = guard.get(&addr).is_some_and(|&(expected, sent)| {
            expected == challenge && now.saturating_duration_since(sent) < Duration::from_secs(15)
        });
        if valid {
            guard.remove(&addr);
        }
        valid
    }

    pub fn seal_broadcast_key_rotate(
        &self,
        room_code: &str,
        local_peer_id: &str,
        target_peer_id: &str,
        key_epoch: u64,
        new_bcast_key: &[u8; 32],
    ) -> Result<VlanBroadcastKeyRotate> {
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.control_key));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let aad = format!("osf-vlan-bcast-rot-v2:{room_code}:{local_peer_id}:{target_peer_id}:{key_epoch}");
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: new_bcast_key,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("failed to seal broadcast key rotation"))?;
        Ok(VlanBroadcastKeyRotate {
            from_peer: local_peer_id.to_string(),
            to_peer: target_peer_id.to_string(),
            key_epoch,
            nonce: hex::encode(nonce_bytes),
            ciphertext: hex::encode(ct),
        })
    }

    pub fn open_broadcast_key_rotate(
        &self,
        room_code: &str,
        local_peer_id: &str,
        msg: &VlanBroadcastKeyRotate,
    ) -> Result<[u8; 32]> {
        if msg.to_peer != local_peer_id {
            bail!("broadcast key rotation target mismatch");
        }
        let nonce = hex::decode(msg.nonce.trim()).context("invalid rotation nonce hex")?;
        if nonce.len() != 12 {
            bail!("invalid rotation nonce length");
        }
        let ct = hex::decode(msg.ciphertext.trim()).context("invalid rotation ciphertext hex")?;
        let aad = format!(
            "osf-vlan-bcast-rot-v2:{room_code}:{}:{}:{epoch}",
            msg.from_peer,
            local_peer_id,
            epoch = msg.key_epoch
        );
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.control_key));
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("broadcast key rotation authentication failed"))?;
        if pt.len() != 32 {
            bail!("rotated broadcast key must be 32 bytes");
        }
        let mut new_key = [0u8; 32];
        new_key.copy_from_slice(&pt);
        Ok(new_key)
    }

    pub fn seal_bridge_announce(
        &self,
        room_code: &str,
        local_peer_id: &str,
        target_peer_id: &str,
        bridge_epoch: u64,
        routes: &[crate::bridge::BridgeAdvertisedEntry],
    ) -> Result<VlanSealedBridgeAnnounce> {
        const MAX_SEALED_BRIDGE_PLAINTEXT_BYTES: usize = 64 * 1024;
        if routes.len() > crate::bridge::MAX_BRIDGE_RULES {
            bail!(
                "too many bridge routes to seal ({} > {})",
                routes.len(),
                crate::bridge::MAX_BRIDGE_RULES
            );
        }
        let plain = serde_json::to_vec(routes).context("failed to serialize bridge routes")?;
        if plain.len() > MAX_SEALED_BRIDGE_PLAINTEXT_BYTES {
            bail!("serialized bridge announce exceeds max size");
        }
        let norm_room = room_code.trim().to_ascii_uppercase();
        let aad = format!(
            "osf-vlan-bridge-v2:{norm_room}:{local_peer_id}:{target_peer_id}:{bridge_epoch}"
        );
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.control_key));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plain,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("failed to seal bridge announcement"))?;
        Ok(VlanSealedBridgeAnnounce {
            from_peer: local_peer_id.to_string(),
            to_peer: target_peer_id.to_string(),
            bridge_epoch,
            nonce: hex::encode(nonce_bytes),
            ciphertext: hex::encode(ct),
        })
    }

    pub fn open_bridge_announce(
        &self,
        room_code: &str,
        local_peer_id: &str,
        msg: &VlanSealedBridgeAnnounce,
    ) -> Result<Vec<crate::bridge::BridgeAdvertisedEntry>> {
        const MAX_SEALED_BRIDGE_CT_BYTES: usize = 64 * 1024 + 32;
        if msg.to_peer != local_peer_id {
            bail!("bridge announcement target mismatch");
        }
        if msg.bridge_epoch == 0 {
            bail!("bridge announcement epoch must be >= 1");
        }
        let nonce = hex::decode(msg.nonce.trim()).context("invalid bridge nonce hex")?;
        if nonce.len() != 12 {
            bail!("invalid bridge nonce length");
        }
        let ct = hex::decode(msg.ciphertext.trim()).context("invalid bridge ciphertext hex")?;
        if ct.len() > MAX_SEALED_BRIDGE_CT_BYTES {
            bail!("bridge announcement ciphertext exceeds max size");
        }
        let norm_room = room_code.trim().to_ascii_uppercase();
        let aad = format!(
            "osf-vlan-bridge-v2:{norm_room}:{}:{}:{}",
            msg.from_peer, local_peer_id, msg.bridge_epoch
        );
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.control_key));
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("bridge announcement authentication failed"))?;
        let routes: Vec<crate::bridge::BridgeAdvertisedEntry> =
            serde_json::from_slice(&pt).context("invalid bridge announcement payload")?;
        if routes.len() > crate::bridge::MAX_BRIDGE_RULES {
            bail!(
                "too many bridge routes in sealed announce ({} > {})",
                routes.len(),
                crate::bridge::MAX_BRIDGE_RULES
            );
        }
        for entry in &routes {
            entry.validate().map_err(|e| anyhow!(e))?;
        }
        Ok(routes)
    }

    pub fn update_remote_broadcast_key(&self, key_epoch: u64, new_key: [u8; 32]) -> bool {
        let mut guard = self.remote_broadcast.lock().unwrap();
        if key_epoch <= guard.epoch {
            return false;
        }
        guard.key.zeroize();
        guard.key = new_key;
        guard.cipher = ChaCha20Poly1305::new(Key::from_slice(&guard.key));
        guard.epoch = key_epoch;
        guard.replay = ReplayWindow::default();
        true
    }

    pub fn seal_unicast_into(
        &self,
        local_peer_id: &str,
        ipv4_pkt: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let cnt = checked_increment_atomic(&self.tx_counter)
            .ok_or_else(|| anyhow!("unicast counter overflow"))?;
        seal_osfe_frame_with_cipher_into(
            &self.tx_cipher,
            OsfeKind::Unicast,
            local_peer_id,
            cnt,
            ipv4_pkt,
            out,
        )
    }

    pub fn seal_unicast(&self, local_peer_id: &str, ipv4_pkt: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_unicast_into(local_peer_id, ipv4_pkt, &mut out)?;
        Ok(out)
    }

    pub fn open_incoming_into(&self, hdr: &OsfeHeader<'_>, out: &mut Vec<u8>) -> Result<()> {
        match hdr.kind {
            OsfeKind::Unicast => {
                let mut guard = self.unicast_replay.lock().unwrap();
                open_osfe_frame_with_cipher_into(&self.rx_cipher, hdr, &mut *guard, out)
            }
            OsfeKind::Broadcast => {
                let mut guard = self.remote_broadcast.lock().unwrap();
                let state = &mut *guard;
                open_osfe_frame_with_cipher_into(&state.cipher, hdr, &mut state.replay, out)
            }
            OsfeKind::HeadlessUnicast | OsfeKind::HeadlessBroadcast => {
                bail!("unexpected headless OSFE frame on authenticated session")
            }
        }
    }

    pub fn open_incoming(&self, hdr: &OsfeHeader<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.open_incoming_into(hdr, &mut out)?;
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn hs_init_transcript(
    room_code: &str,
    from_peer: &str,
    to_peer: &str,
    init_id_pk: &[u8; 32],
    init_eph_pk: &[u8; 32],
    init_nonce: &[u8; 16],
    target_hello_nonce: &[u8; 16],
    spake2_msg_a: Option<&[u8]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"osf-vlan-hs-init-v2\0");
    h.update(room_code.as_bytes());
    h.update(b"\0");
    h.update(from_peer.as_bytes());
    h.update(b"\0");
    h.update(to_peer.as_bytes());
    h.update(init_id_pk);
    h.update(init_eph_pk);
    h.update(init_nonce);
    h.update(target_hello_nonce);
    if let Some(m) = spake2_msg_a {
        h.update(b"\x01");
        h.update((m.len() as u32).to_le_bytes());
        h.update(m);
    } else {
        h.update(b"\x00");
    }
    h.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn session_transcript_hash(
    room_code: &str,
    init_peer: &str,
    resp_peer: &str,
    init_id_pk: &[u8; 32],
    resp_id_pk: &[u8; 32],
    init_eph_pk: &[u8; 32],
    resp_eph_pk: &[u8; 32],
    init_nonce: &[u8; 16],
    target_hello_nonce: &[u8; 16],
    spake2_msg_a: Option<&[u8]>,
    spake2_msg_b: Option<&[u8]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"osf-vlan-session-v2\0");
    h.update(room_code.as_bytes());
    h.update(b"\0");
    h.update(init_peer.as_bytes());
    h.update(b"\0");
    h.update(resp_peer.as_bytes());
    h.update(init_id_pk);
    h.update(resp_id_pk);
    h.update(init_eph_pk);
    h.update(resp_eph_pk);
    h.update(init_nonce);
    h.update(target_hello_nonce);
    for m_opt in [spake2_msg_a, spake2_msg_b] {
        if let Some(m) = m_opt {
            h.update(b"\x01");
            h.update((m.len() as u32).to_le_bytes());
            h.update(m);
        } else {
            h.update(b"\x00");
        }
    }
    h.finalize().into()
}

fn derive_handshake_secrets(
    dh_shared: &[u8; 32],
    pake_shared: Option<&[u8]>,
    transcript_hash: &[u8; 32],
    psk: Option<&RoomPsk>,
) -> DerivedHandshakeSecrets {
    let zero_salt = [0u8; 32];
    let salt = psk.map_or(&zero_salt, |p| &p.handshake_mix_key);
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(dh_shared);
    if let Some(pake) = pake_shared {
        ikm.extend_from_slice(pake);
    }
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    ikm.zeroize();

    let expand_key = |label: &[u8]| -> [u8; 32] {
        let mut info = Vec::with_capacity(label.len() + 32);
        info.extend_from_slice(label);
        info.extend_from_slice(transcript_hash);
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out).expect("valid HKDF length");
        out
    };

    DerivedHandshakeSecrets {
        init_to_resp_key: expand_key(b"osf-vlan-k-i2r:"),
        resp_to_init_key: expand_key(b"osf-vlan-k-r2i:"),
        punch_key: expand_key(b"osf-vlan-k-punch:"),
        control_key: expand_key(b"osf-vlan-k-ctrl:"),
        seal_resp_key: expand_key(b"osf-vlan-k-seal-resp:"),
        seal_fin_key: expand_key(b"osf-vlan-k-seal-fin:"),
        confirm_resp_key: expand_key(b"osf-vlan-k-confirm-resp:"),
    }
}

fn seal_handshake_material(
    seal_key: &[u8; 32],
    aad: &[u8; 32],
    material: &SealedPeerMaterial,
) -> Result<String> {
    let mut pt = serde_json::to_vec(material)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(seal_key));
    let nonce = [0u8; 12]; // Single-use one-time derived `seal_key`
    let ct_res = cipher.encrypt(
        Nonce::from_slice(&nonce),
        Payload {
            msg: &pt,
            aad,
        },
    );
    pt.zeroize();
    let ct = ct_res.map_err(|_| anyhow!("failed to seal handshake material"))?;
    Ok(hex::encode(ct))
}

fn open_handshake_material(
    seal_key: &[u8; 32],
    aad: &[u8; 32],
    ct_hex: &str,
) -> Result<SealedPeerMaterial> {
    let ct = hex::decode(ct_hex.trim()).context("invalid sealed_material_hex")?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(seal_key));
    let nonce = [0u8; 12];
    let mut pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad,
            },
        )
        .map_err(|_| anyhow!("failed to decrypt handshake material (AEAD mismatch)"))?;
    let parsed = serde_json::from_slice::<SealedPeerMaterial>(&pt)
        .context("invalid JSON in decrypted handshake material");
    pt.zeroize();
    parsed
}

pub fn initiate_handshake(
    room_code: &str,
    local_peer_id: &str,
    target_peer_id: &str,
    local_identity: &NodeIdentity,
    target_identity_pk: [u8; 32],
    target_hello_nonce: [u8; 16],
    psk: Option<&RoomPsk>,
) -> (PendingInitiatorHandshake, VlanHsInit) {
    let mut eph_sk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_sk_bytes);
    let eph_sk = X25519Secret::from(eph_sk_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();

    let mut init_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut init_nonce);

    let (spake2_state, spake2_msg_a) = if let Some(room_psk) = psk {
        let id_a = format!("{room_code}:{local_peer_id}");
        let id_b = format!("{room_code}:{target_peer_id}");
        let (state, msg_a) = Spake2::<Ed25519Group>::start_a(
            &Password::new(room_psk.pake_password_bytes()),
            &Identity::new(id_a.as_bytes()),
            &Identity::new(id_b.as_bytes()),
        );
        (Some(state), Some(msg_a))
    } else {
        (None, None)
    };

    let local_id_pk = local_identity.public_key_bytes();
    let digest = hs_init_transcript(
        room_code,
        local_peer_id,
        target_peer_id,
        &local_id_pk,
        &eph_pk,
        &init_nonce,
        &target_hello_nonce,
        spake2_msg_a.as_deref(),
    );
    let sig = local_identity.sign(&digest);

    let pending = PendingInitiatorHandshake {
        eph_sk_bytes,
        init_eph_pk: eph_pk,
        init_nonce,
        target_hello_nonce,
        target_identity_pk,
        spake2_msg_a: spake2_msg_a.clone(),
        spake2_state,
    };
    let msg = VlanHsInit {
        from_peer: local_peer_id.to_string(),
        to_peer: target_peer_id.to_string(),
        identity_pk: hex::encode(local_id_pk),
        init_eph_pk: hex::encode(eph_pk),
        init_nonce: hex::encode(init_nonce),
        target_hello_nonce: hex::encode(target_hello_nonce),
        spake2_msg: spake2_msg_a.as_deref().map(hex::encode),
        sig: hex::encode(sig),
    };
    (pending, msg)
}

#[allow(clippy::too_many_arguments)]
pub fn respond_handshake(
    room_code: &str,
    local_peer_id: &str,
    local_hello_nonce: &[u8; 16],
    local_identity: &NodeIdentity,
    expected_initiator_pk: &[u8; 32],
    init_msg: &VlanHsInit,
    local_material: &SealedPeerMaterial,
    psk: Option<&RoomPsk>,
) -> Result<(PendingResponderHandshake, VlanHsResp)> {
    if init_msg.to_peer != local_peer_id {
        bail!("handshake target peer mismatch");
    }
    let init_id_pk = parse_pubkey_hex(&init_msg.identity_pk)?;
    if &init_id_pk != expected_initiator_pk {
        bail!("initiator Ed25519 public key mismatch");
    }

    let target_nonce_vec =
        hex::decode(init_msg.target_hello_nonce.trim()).context("invalid target_hello_nonce")?;
    if target_nonce_vec.as_slice() != local_hello_nonce {
        bail!("stale or mismatched target_hello_nonce in HsInit");
    }

    let init_eph_vec = hex::decode(init_msg.init_eph_pk.trim()).context("invalid init_eph_pk")?;
    if init_eph_vec.len() != 32 {
        bail!("init_eph_pk must be 32 bytes");
    }
    let mut init_eph_pk = [0u8; 32];
    init_eph_pk.copy_from_slice(&init_eph_vec);

    let init_nonce_vec = hex::decode(init_msg.init_nonce.trim()).context("invalid init_nonce")?;
    if init_nonce_vec.len() != 16 {
        bail!("init_nonce must be 16 bytes");
    }
    let mut init_nonce = [0u8; 16];
    init_nonce.copy_from_slice(&init_nonce_vec);

    let spake2_msg_a = match init_msg.spake2_msg.as_deref() {
        Some(h) => Some(hex::decode(h.trim()).context("invalid spake2_msg hex in HsInit")?),
        None => None,
    };

    let sig_vec = hex::decode(init_msg.sig.trim()).context("invalid HsInit sig")?;
    if sig_vec.len() != 64 {
        bail!("HsInit signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);

    let init_digest = hs_init_transcript(
        room_code,
        &init_msg.from_peer,
        local_peer_id,
        &init_id_pk,
        &init_eph_pk,
        &init_nonce,
        local_hello_nonce,
        spake2_msg_a.as_deref(),
    );
    if !verify_ed25519_strict(&init_id_pk, &init_digest, &sig) {
        bail!("invalid Ed25519 signature on HsInit");
    }

    let (spake2_msg_b, mut pake_shared) = if let Some(room_psk) = psk {
        let msg_a = spake2_msg_a
            .as_deref()
            .ok_or_else(|| anyhow!("missing SPAKE2 message in HsInit"))?;
        let id_a = format!("{room_code}:{}", init_msg.from_peer);
        let id_b = format!("{room_code}:{local_peer_id}");
        let (state_b, msg_b) = Spake2::<Ed25519Group>::start_b(
            &Password::new(room_psk.pake_password_bytes()),
            &Identity::new(id_a.as_bytes()),
            &Identity::new(id_b.as_bytes()),
        );
        let key = state_b
            .finish(msg_a)
            .map_err(|_| anyhow!("SPAKE2 handshake verification failed"))?;
        (Some(msg_b), Some(key))
    } else {
        (None, None)
    };

    let mut resp_sk_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut resp_sk_bytes);
    let resp_sk = X25519Secret::from(resp_sk_bytes);
    resp_sk_bytes.zeroize();
    let resp_eph_pk = X25519PublicKey::from(&resp_sk).to_bytes();

    let shared = resp_sk.diffie_hellman(&X25519PublicKey::from(init_eph_pk));
    if !shared.was_contributory() {
        bail!("non-contributory X25519 public key in HsInit");
    }

    let local_id_pk = local_identity.public_key_bytes();
    let thash = session_transcript_hash(
        room_code,
        &init_msg.from_peer,
        local_peer_id,
        &init_id_pk,
        &local_id_pk,
        &init_eph_pk,
        &resp_eph_pk,
        &init_nonce,
        local_hello_nonce,
        spake2_msg_a.as_deref(),
        spake2_msg_b.as_deref(),
    );
    let secrets = derive_handshake_secrets(shared.as_bytes(), pake_shared.as_deref(), &thash, psk);
    if let Some(ref mut p) = pake_shared {
        p.zeroize();
    }

    let mut resp_sig_input = Vec::with_capacity(24 + 32);
    resp_sig_input.extend_from_slice(b"osf-vlan-hs-resp-v2:");
    resp_sig_input.extend_from_slice(&thash);
    let resp_sig = local_identity.sign(&resp_sig_input);
    let resp_psk_tag = psk.map(|_| {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&secrets.confirm_resp_key)
            .expect("32-byte confirm key");
        mac.update(&resp_sig_input);
        hex::encode(mac.finalize().into_bytes())
    });

    let sealed_hex = seal_handshake_material(&secrets.seal_resp_key, &thash, local_material)?;

    let pending = PendingResponderHandshake {
        init_eph_pk,
        resp_eph_pk,
        transcript_hash: thash,
        tx_key: secrets.resp_to_init_key,
        rx_key: secrets.init_to_resp_key,
        punch_key: secrets.punch_key,
        control_key: secrets.control_key,
        seal_fin_key: secrets.seal_fin_key,
    };
    let resp = VlanHsResp {
        from_peer: local_peer_id.to_string(),
        to_peer: init_msg.from_peer.clone(),
        identity_pk: hex::encode(local_id_pk),
        init_eph_pk: hex::encode(init_eph_pk),
        resp_eph_pk: hex::encode(resp_eph_pk),
        spake2_msg: spake2_msg_b.as_deref().map(hex::encode),
        sig: hex::encode(resp_sig),
        psk_tag: resp_psk_tag,
        sealed_material_hex: sealed_hex,
    };
    Ok((pending, resp))
}

#[allow(clippy::too_many_arguments)]
pub fn finalize_initiator_handshake(
    room_code: &str,
    local_peer_id: &str,
    local_identity: &NodeIdentity,
    pending: &mut PendingInitiatorHandshake,
    resp_msg: &VlanHsResp,
    local_material: &SealedPeerMaterial,
    psk: Option<&RoomPsk>,
) -> Result<(PeerCryptoSession, Vec<SocketAddr>, VlanHsFin)> {
    if resp_msg.to_peer != local_peer_id {
        bail!("HsResp target peer mismatch");
    }
    let resp_id_pk = parse_pubkey_hex(&resp_msg.identity_pk)?;
    if resp_id_pk != pending.target_identity_pk {
        bail!("responder Ed25519 public key mismatch in HsResp");
    }

    let echoed_init_eph =
        hex::decode(resp_msg.init_eph_pk.trim()).context("invalid init_eph_pk in HsResp")?;
    if echoed_init_eph.as_slice() != pending.init_eph_pk {
        bail!("init_eph_pk mismatch in HsResp");
    }

    let resp_eph_vec =
        hex::decode(resp_msg.resp_eph_pk.trim()).context("invalid resp_eph_pk in HsResp")?;
    if resp_eph_vec.len() != 32 {
        bail!("resp_eph_pk must be 32 bytes");
    }
    let mut resp_eph_pk = [0u8; 32];
    resp_eph_pk.copy_from_slice(&resp_eph_vec);

    let spake2_msg_b = match resp_msg.spake2_msg.as_deref() {
        Some(h) => Some(hex::decode(h.trim()).context("invalid spake2_msg hex in HsResp")?),
        None => None,
    };

    let sig_vec = hex::decode(resp_msg.sig.trim()).context("invalid sig in HsResp")?;
    if sig_vec.len() != 64 {
        bail!("HsResp signature must be 64 bytes");
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_vec);

    let local_id_pk = local_identity.public_key_bytes();
    let thash = session_transcript_hash(
        room_code,
        local_peer_id,
        &resp_msg.from_peer,
        &local_id_pk,
        &resp_id_pk,
        &pending.init_eph_pk,
        &resp_eph_pk,
        &pending.init_nonce,
        &pending.target_hello_nonce,
        pending.spake2_msg_a.as_deref(),
        spake2_msg_b.as_deref(),
    );

    let mut resp_sig_input = Vec::with_capacity(24 + 32);
    resp_sig_input.extend_from_slice(b"osf-vlan-hs-resp-v2:");
    resp_sig_input.extend_from_slice(&thash);

    if !verify_ed25519_strict(&resp_id_pk, &resp_sig_input, &sig) {
        bail!("invalid Ed25519 signature on HsResp");
    }

    let mut pake_shared = if psk.is_some() {
        let msg_b = spake2_msg_b
            .as_deref()
            .ok_or_else(|| anyhow!("missing SPAKE2 message in HsResp"))?;
        let state_a = pending
            .spake2_state
            .take()
            .ok_or_else(|| anyhow!("missing local SPAKE2 state"))?;
        let key = state_a
            .finish(msg_b)
            .map_err(|_| anyhow!("SPAKE2 handshake verification failed"))?;
        Some(key)
    } else {
        None
    };

    let init_sk = X25519Secret::from(pending.eph_sk_bytes);
    let shared = init_sk.diffie_hellman(&X25519PublicKey::from(resp_eph_pk));
    if !shared.was_contributory() {
        bail!("non-contributory X25519 public key in HsResp");
    }

    let secrets = derive_handshake_secrets(shared.as_bytes(), pake_shared.as_deref(), &thash, psk);
    if let Some(ref mut p) = pake_shared {
        p.zeroize();
    }

    if psk.is_some() {
        let tag_hex = resp_msg
            .psk_tag
            .as_deref()
            .ok_or_else(|| anyhow!("missing PAKE key-confirmation tag in HsResp"))?;
        let tag = hex::decode(tag_hex).context("invalid PAKE confirm tag hex in HsResp")?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&secrets.confirm_resp_key)
            .expect("32-byte confirm key");
        mac.update(&resp_sig_input);
        if mac.verify_slice(&tag).is_err() {
            bail!("wrong room passphrase (SPAKE2 confirmation mismatch)");
        }
    }

    let remote_material = open_handshake_material(
        &secrets.seal_resp_key,
        &thash,
        &resp_msg.sealed_material_hex,
    )?;
    let (remote_candidates, remote_bcast_key) = remote_material.unpack()?;

    let fin_sealed = seal_handshake_material(&secrets.seal_fin_key, &thash, local_material)?;
    let fin = VlanHsFin {
        from_peer: local_peer_id.to_string(),
        to_peer: resp_msg.from_peer.clone(),
        init_eph_pk: hex::encode(pending.init_eph_pk),
        resp_eph_pk: hex::encode(resp_eph_pk),
        sealed_material_hex: fin_sealed,
    };

    let session = PeerCryptoSession::new(
        secrets.init_to_resp_key,
        secrets.resp_to_init_key,
        remote_bcast_key,
        secrets.punch_key,
        secrets.control_key,
    );
    Ok((session, remote_candidates, fin))
}

pub fn finalize_responder_handshake(
    local_peer_id: &str,
    pending: &PendingResponderHandshake,
    fin_msg: &VlanHsFin,
) -> Result<(PeerCryptoSession, Vec<SocketAddr>)> {
    if fin_msg.to_peer != local_peer_id {
        bail!("HsFin target peer mismatch");
    }
    let init_eph = hex::decode(fin_msg.init_eph_pk.trim()).context("invalid init_eph_pk in HsFin")?;
    let resp_eph = hex::decode(fin_msg.resp_eph_pk.trim()).context("invalid resp_eph_pk in HsFin")?;
    if init_eph.as_slice() != pending.init_eph_pk || resp_eph.as_slice() != pending.resp_eph_pk {
        bail!("ephemeral key mismatch in HsFin");
    }

    let remote_material = open_handshake_material(
        &pending.seal_fin_key,
        &pending.transcript_hash,
        &fin_msg.sealed_material_hex,
    )?;
    let (remote_candidates, remote_bcast_key) = remote_material.unpack()?;

    let session = PeerCryptoSession::new(
        pending.tx_key,
        pending.rx_key,
        remote_bcast_key,
        pending.punch_key,
        pending.control_key,
    );
    Ok((session, remote_candidates))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osfe_aead_and_replay_window_prevent_tamper_and_replay() {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);

        let pkt0 = seal_osfe_frame(&key, OsfeKind::Unicast, "deadbeef", 0, b"ipv4-payload-0").unwrap();
        let pkt1 = seal_osfe_frame(&key, OsfeKind::Unicast, "deadbeef", 1, b"ipv4-payload-1").unwrap();

        let mut win = ReplayWindow::default();
        let hdr0 = parse_osfe_header(&pkt0).unwrap();
        assert_eq!(open_osfe_frame(&key, &hdr0, &mut win).unwrap(), b"ipv4-payload-0");

        // Exact replay rejected
        assert!(open_osfe_frame(&key, &hdr0, &mut win).is_err());

        // Tampered AAD (spoofed sender_peer_id in cleartext header) rejected and does NOT advance window!
        let mut forged = pkt1.clone();
        forged[5..13].copy_from_slice(b"cafebabe");
        let forged_hdr = parse_osfe_header(&forged).unwrap();
        assert!(open_osfe_frame(&key, &forged_hdr, &mut win).is_err());

        // Genuine pkt1 still succeeds because forged packet did not poison ReplayWindow
        let hdr1 = parse_osfe_header(&pkt1).unwrap();
        assert_eq!(open_osfe_frame(&key, &hdr1, &mut win).unwrap(), b"ipv4-payload-1");
    }

    #[test]
    fn mutual_handshake_succeeds_and_rejects_wrong_passphrase() {
        let room = "PRIVATEHOMEVPN2026";
        let id_a = NodeIdentity::generate();
        let id_b = NodeIdentity::generate();
        let psk_ok = RoomPsk::derive(room, "correct-horse-battery-staple").unwrap();
        let psk_bad = RoomPsk::derive(room, "wrong-passphrase").unwrap();

        let nonce_b = [7u8; 16];
        let hello_b = build_vlan_hello(room, "peerbbbb", "Bob", &id_b, &nonce_b, Some(&psk_ok));
        let hello_json = serde_json::to_string(&hello_b).unwrap();
        assert!(
            !hello_json.contains("psk_tag"),
            "SPAKE2 VlanHello must not expose plaintext psk_tag"
        );
        let (pk_b, verified_nonce_b) = verify_vlan_hello(room, &hello_b, Some(&psk_ok)).unwrap();

        let (pending_a, hs_init) = initiate_handshake(
            room,
            "peeraaaa",
            "peerbbbb",
            &id_a,
            pk_b,
            verified_nonce_b,
            Some(&psk_ok),
        );
        let init_json = serde_json::to_string(&hs_init).unwrap();
        assert!(
            !init_json.contains("psk_tag"),
            "SPAKE2 VlanHsInit must not expose plaintext psk_tag"
        );

        let bcast_a = [0x11u8; 32];
        let bcast_b = [0x22u8; 32];
        let mat_a = SealedPeerMaterial::from_local(
            Some("203.0.113.10:41000".parse().unwrap()),
            Some("192.168.1.10:41000".parse().unwrap()),
            &bcast_a,
        );
        let mat_b = SealedPeerMaterial::from_local(
            Some("198.51.100.20:42000".parse().unwrap()),
            None,
            &bcast_b,
        );

        // Wrong PSK on responder side produces incompatible SPAKE2 transcript; initiator MUST reject
        // and responder MUST NOT decrypt any valid material.
        let (mut pending_a_bad, _hs_init_bad) = initiate_handshake(
            room,
            "peeraaaa",
            "peerbbbb",
            &id_a,
            pk_b,
            verified_nonce_b,
            Some(&psk_ok),
        );
        let (_pending_b_bad, hs_resp_bad) = respond_handshake(
            room,
            "peerbbbb",
            &nonce_b,
            &id_b,
            &id_a.public_key_bytes(),
            &_hs_init_bad,
            &mat_b,
            Some(&psk_bad),
        )
        .unwrap();
        assert!(
            finalize_initiator_handshake(
                room,
                "peeraaaa",
                &id_a,
                &mut pending_a_bad,
                &hs_resp_bad,
                &mat_a,
                Some(&psk_ok),
            )
            .is_err(),
            "SPAKE2 must reject responder with wrong passphrase"
        );

        let (pending_b, hs_resp) = respond_handshake(
            room,
            "peerbbbb",
            &nonce_b,
            &id_b,
            &id_a.public_key_bytes(),
            &hs_init,
            &mat_b,
            Some(&psk_ok),
        )
        .unwrap();

        // Signaling wire JSON never contains plaintext IP addresses
        let wire_resp = serde_json::to_string(&hs_resp).unwrap();
        assert!(!wire_resp.contains("198.51.100.20"));

        let mut pending_a = pending_a;
        let (sess_a, cands_b, hs_fin) = finalize_initiator_handshake(
            room,
            "peeraaaa",
            &id_a,
            &mut pending_a,
            &hs_resp,
            &mat_a,
            Some(&psk_ok),
        )
        .unwrap();
        assert_eq!(cands_b, vec!["198.51.100.20:42000".parse::<SocketAddr>().unwrap()]);

        let (sess_b, cands_a) =
            finalize_responder_handshake("peerbbbb", &pending_b, &hs_fin).unwrap();
        assert_eq!(cands_a.len(), 2);

        // Exchange encrypted unicast + broadcast frames
        let frame_ab = sess_a.seal_unicast("peeraaaa", b"hello-bob").unwrap();
        let hdr_ab = parse_osfe_header(&frame_ab).unwrap();
        assert_eq!(sess_b.open_incoming(&hdr_ab).unwrap(), b"hello-bob");

        let bcast_frame =
            seal_osfe_frame(&bcast_b, OsfeKind::Broadcast, "peerbbbb", 0, b"lan-bcast").unwrap();
        let hdr_bcast = parse_osfe_header(&bcast_frame).unwrap();
        assert_eq!(sess_a.open_incoming(&hdr_bcast).unwrap(), b"lan-bcast");

        // Authenticated OSFPv2 punch probes reject reflection to sender
        let probe = encode_authenticated_punch(
            sess_a.punch_key(),
            room,
            false,
            "peeraaaa",
            "peerbbbb",
            1,
            0xDEAD_BEEF,
        )
        .unwrap();
        assert!(verify_authenticated_punch(sess_a.punch_key(), room, "peeraaaa", &probe).is_none());
        let verified =
            verify_authenticated_punch(sess_b.punch_key(), room, "peerbbbb", &probe).unwrap();
        assert!(!verified.is_ack);
        assert_eq!(verified.sender_peer_id, "peeraaaa");
        assert_eq!(verified.counter, 1);
        assert_eq!(verified.challenge, 0xDEAD_BEEF);
        assert!(sess_b.check_and_mark_punch_replay(verified.counter));
        assert!(!sess_b.check_and_mark_punch_replay(verified.counter));
    }

    #[test]
    fn mandatory_manual_approval_enforced_when_unauthenticated() {
        let mut cfg = RoomSecurityConfig {
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: None,
            require_manual_approval: false,
            explicit_auto_approve_requested: true,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };
        assert!(cfg.effective_manual_approval());
        assert!(cfg.validate().is_err());

        cfg.passphrase = Some("strong-secret".to_string());
        assert!(!cfg.effective_manual_approval());
        assert!(cfg.validate().is_ok());

        cfg.encryption = EncryptionMode::Disabled;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn replay_window_handles_out_of_order_and_2048_packet_cutoff() {
        let mut win = ReplayWindow::default();
        assert!(win.is_fresh(10));
        win.record(10);

        assert!(win.is_fresh(5));
        win.record(5);
        assert!(win.is_fresh(0));
        win.record(0);

        // Duplicate rejected
        assert!(!win.is_fresh(5));

        // Advance to 2055: window covers 8..=2055 (2048 entries); 0..=7 are stale, while 10 stays recorded
        assert!(win.is_fresh(2055));
        win.record(2055);
        for stale in 0..=7 {
            assert!(!win.is_fresh(stale), "expected seq {stale} to be stale");
        }
        assert!(win.is_fresh(8));
        assert!(!win.is_fresh(10), "already recorded seq 10 must remain rejected");
        assert!(win.is_fresh(2000));
        assert!(!win.is_fresh(2055));

        // Large jump > REPLAY_WINDOW_SIZE clears old entries cleanly
        assert!(win.is_fresh(9000));
        win.record(9000);
        assert!(!win.is_fresh(6952));
        assert!(win.is_fresh(6953));
        assert!(!win.is_fresh(9000));
    }

    #[test]
    fn node_identity_load_or_create_persists_and_parse_pubkey_hex_variants() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("osf_crypto_id_test_{nanos}"));
        std::fs::create_dir_all(&root).unwrap();

        let id_path = root.join("vlan_identity.key");
        let id1 = NodeIdentity::load_or_create(&id_path).expect("creates identity");
        let id2 = NodeIdentity::load_or_create(&id_path).expect("reloads identity");
        assert_eq!(id1.public_key_hex(), id2.public_key_hex());
        assert_eq!(id1.fingerprint(), id2.fingerprint());

        let hex_pk = id1.public_key_hex();
        assert_eq!(parse_pubkey_hex(&hex_pk).unwrap(), id1.public_key_bytes());
        assert_eq!(
            parse_pubkey_hex(&format!("osf1:{hex_pk}")).unwrap(),
            id1.public_key_bytes()
        );
        assert_eq!(
            parse_pubkey_hex(&format!("  OSF1:{}  ", hex_pk.to_ascii_uppercase())).unwrap(),
            id1.public_key_bytes()
        );
        assert!(parse_pubkey_hex("abcd").is_err());
        assert!(parse_pubkey_hex(&"zz".repeat(32)).is_err());

        let bad_hex_path = root.join("bad_hex.key");
        std::fs::write(&bad_hex_path, "not-hex").unwrap();
        assert!(NodeIdentity::load_or_create(&bad_hex_path).is_err());

        let short_path = root.join("short.key");
        std::fs::write(&short_path, "aabbccdd").unwrap();
        assert!(NodeIdentity::load_or_create(&short_path).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn owner_proof_announce_and_relay_auth_verify_and_reject_tamper() {
        let room = "OWNERPROOF2026";
        let owner = NodeIdentity::generate();
        let co_host = NodeIdentity::generate();
        let owner_pk = owner.public_key_bytes();
        let challenge_nonce = [0x5au8; 16];

        let proof = sign_owner_proof(
            room,
            "co000001",
            &co_host,
            "peer9999",
            &challenge_nonce,
            &owner_pk,
        );
        let (auth_pk, claimed_owner) =
            verify_owner_proof(room, "peer9999", &challenge_nonce, &proof).unwrap();
        assert_eq!(auth_pk, co_host.public_key_bytes());
        assert_eq!(claimed_owner, owner_pk);

        // Wrong nonce / wrong challenger / tampered owner_pk rejected
        assert!(verify_owner_proof(room, "peer9999", &[0x99u8; 16], &proof).is_err());
        assert!(verify_owner_proof(room, "peer0000", &challenge_nonce, &proof).is_err());
        let mut tampered_proof = proof.clone();
        tampered_proof.owner_pk = co_host.public_key_hex();
        assert!(verify_owner_proof(room, "peer9999", &challenge_nonce, &tampered_proof).is_err());

        // Owner announce sign + verify + tamper rejection
        let ann_nonce = [0x7bu8; 16];
        let ann = sign_owner_announce(room, "own00001", &owner, &owner_pk, &ann_nonce);
        let (ann_auth, ann_owner) = verify_owner_announce(room, &ann).unwrap();
        assert_eq!(ann_auth, owner_pk);
        assert_eq!(ann_owner, owner_pk);
        assert!(verify_owner_announce("OTHERROOM", &ann).is_err());
        let mut bad_ann = ann.clone();
        bad_ann.authority_peer_id = "hijack01".to_string();
        assert!(verify_owner_announce(room, &bad_ann).is_err());

        // Relay auth v2 signature matches expected 128-hex-char Ed25519 sig
        let sig_hex = sign_relay_owner_auth(
            "join_or_create_room",
            room,
            "own00001",
            &hex::encode(ann_nonce),
            None,
            &owner,
        )
        .unwrap();
        assert_eq!(sig_hex.len(), 128);
        assert!(sign_relay_owner_auth(
            "join_or_create_room",
            room,
            "own00001",
            "short",
            None,
            &owner
        )
        .is_err());
    }

    #[test]
    fn peer_crypto_session_supports_concurrent_shared_tx_and_rx() {
        let tx_a = [0x11u8; 32];
        let rx_a = [0x22u8; 32];
        let bcast = [0x33u8; 32];
        let punch = [0x44u8; 32];
        let ctrl = [0x55u8; 32];
        let sess_a = std::sync::Arc::new(PeerCryptoSession::new(tx_a, rx_a, bcast, punch, ctrl));
        let sess_b = std::sync::Arc::new(PeerCryptoSession::new(rx_a, tx_a, bcast, punch, ctrl));

        let a_tx = std::sync::Arc::clone(&sess_a);
        let b_rx = std::sync::Arc::clone(&sess_b);
        let t_tx = std::thread::spawn(move || {
            let mut out = Vec::new();
            for i in 0..64u32 {
                let msg = format!("tx-pkt-{i}");
                a_tx.seal_unicast_into("peeraaaa", msg.as_bytes(), &mut out)
                    .unwrap();
                let hdr = parse_osfe_header(&out).unwrap();
                assert_eq!(b_rx.open_incoming(&hdr).unwrap(), msg.as_bytes());
            }
        });

        let a_rx = std::sync::Arc::clone(&sess_a);
        let b_tx = std::sync::Arc::clone(&sess_b);
        let t_rx = std::thread::spawn(move || {
            let mut out = Vec::new();
            for i in 0..64u32 {
                let msg = format!("rx-pkt-{i}");
                b_tx.seal_unicast_into("peerbbbb", msg.as_bytes(), &mut out)
                    .unwrap();
                let hdr = parse_osfe_header(&out).unwrap();
                assert_eq!(a_rx.open_incoming(&hdr).unwrap(), msg.as_bytes());
            }
        });

        t_tx.join().unwrap();
        t_rx.join().unwrap();
    }

    #[test]
    fn sealed_peer_material_roundtrips_extra_ipv6_and_legacy_json() {
        let v4_stun: SocketAddr = "203.0.113.10:40000".parse().unwrap();
        let v4_lan: SocketAddr = "192.168.1.20:40000".parse().unwrap();
        let v6_stun: SocketAddr = "[2606:4700::42]:40001".parse().unwrap();
        let bk = [0x5Au8; 32];

        let mat =
            SealedPeerMaterial::from_local_with_extra(Some(v4_stun), Some(v4_lan), &[v6_stun], &bk);
        let json = serde_json::to_string(&mat).unwrap();
        let decoded: SealedPeerMaterial = serde_json::from_str(&json).unwrap();
        let (cands, decoded_bk) = decoded.unpack().unwrap();
        assert_eq!(decoded_bk, bk);
        assert_eq!(cands, vec![v4_stun, v4_lan, v6_stun]);

        // Legacy JSON without extra_addrs still unpacks cleanly
        let legacy_json = serde_json::json!({
            "stun": v4_stun.to_string(),
            "lan": v4_lan.to_string(),
            "broadcast_key_hex": hex::encode(bk),
        })
        .to_string();
        let legacy: SealedPeerMaterial = serde_json::from_str(&legacy_json).unwrap();
        let (legacy_cands, legacy_bk) = legacy.unpack().unwrap();
        assert_eq!(legacy_bk, bk);
        assert_eq!(legacy_cands, vec![v4_stun, v4_lan]);
    }
}
