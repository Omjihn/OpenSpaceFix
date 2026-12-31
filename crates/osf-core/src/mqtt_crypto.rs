//! Shared v2 MQTT cryptography, topic hashing, TLS configuration (with optional
//! SHA-256 certificate pinning), and authenticated v3 UDP relay packet helpers.
//!
//! Wire formats in this module are mirrored 1:1 in `native/src/osf_wan_bridge.cpp`.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const MQTT_ENVELOPE_VERSION: u8 = 2;
pub const RELAY_V3_VERSION: u8 = 0x03;
pub const RELAY_V3_TAG_LEN: usize = 16;
pub const RELAY_V3_MIN_ROOM_LEN: usize = 6;
pub const RELAY_V3_MAX_ROOM_LEN: usize = 32;
pub const RELAY_V3_PEER_ID_LEN: usize = 8;
pub const RELAY_V3_COUNTER_LEN: usize = 8;

/// Derives a 32-byte room key from a room code and passphrase using Argon2id
/// with the same parameters as `osf-vlan` (`m=19456 KiB, t=2, p=1`).
pub fn derive_room_key_from_passphrase(room_code: &str, passphrase: &str) -> Result<[u8; 32], String> {
    let code = crate::rendezvous::normalize_room_code(room_code)?;
    let trimmed = passphrase.trim();
    if trimmed.is_empty() {
        return Err("passphrase must not be empty".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(b"osf-v2-room-key-salt:");
    hasher.update(code.as_bytes());
    let salt_full = hasher.finalize();
    let salt = &salt_full[..16];

    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| format!("invalid Argon2id params: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(trimmed.as_bytes(), salt, &mut out)
        .map_err(|e| format!("Argon2id derivation failed: {e}"))?;
    Ok(out)
}

/// Derives a 32-byte room key for manual `RoomPassphrase=` entries in `openspacefix.ini`
/// using the same Argon2id profile (`m=19456 KiB, t=2, p=1`) as `osf-vlan` so manual entries
/// and GUI-derived `RoomKey=` interoperate 1:1 while resisting offline GPU brute-forcing.
/// Mirrored in `native/include/osf_crypto_primitives.hpp`.
pub fn derive_manual_room_key(room_code: &str, passphrase: &str) -> Result<[u8; 32], String> {
    derive_room_key_from_passphrase(room_code, passphrase)
}

/// Parses an Ed25519 public key from 64 hex chars (optionally prefixed with `osf1:`).
pub fn parse_ed25519_pubkey_hex(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("osf1:")
        .or_else(|| trimmed.strip_prefix("OSF1:"))
        .unwrap_or(trimmed)
        .trim();
    let bytes = hex::decode(hex_part).map_err(|_| "public key must be 64 hex characters".to_string())?;
    if bytes.len() != 32 {
        return Err(format!(
            "Ed25519 public key must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| "invalid Ed25519 public key point".to_string())?;
    Ok(arr)
}

/// Domain-separated transcript hash for Ed25519-signed MQTT `hello`/`here` messages.
/// Mirrored 1:1 in `native/include/osf_crypto_primitives.hpp`.
pub fn mqtt_hello_transcript(
    room_code: &str,
    peer_id: &str,
    identity_pk: &[u8; 32],
    hello_nonce: &[u8; 16],
) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-bridge-hello-v2\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(identity_pk);
    hasher.update(hello_nonce);
    hasher.finalize().into()
}

/// Metadata fields bound into the v3 Ed25519-signed MQTT presence transcript.
/// Mirrored 1:1 in `native/include/osf_crypto_primitives.hpp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MqttPresenceFields<'a> {
    pub msg_type: &'a str,
    pub steam_id: u64,
    pub app_id: u32,
    pub direct: u8,
    pub ts_unix: u64,
    pub name: &'a str,
    pub status: &'a str,
    pub connect: &'a str,
    pub ids: &'a [u64],
}

/// Domain-separated v3 transcript hash for Ed25519-signed MQTT `hello`/`here`/`peer_ids`
/// messages, binding all presence metadata and a Unix timestamp against broker tampering
/// and stale replays. Mirrored 1:1 in `native/include/osf_crypto_primitives.hpp`.
pub fn mqtt_presence_v3_transcript(
    room_code: &str,
    peer_id: &str,
    identity_pk: &[u8; 32],
    hello_nonce: &[u8; 16],
    fields: &MqttPresenceFields<'_>,
) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-bridge-hello-v3\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(identity_pk);
    hasher.update(hello_nonce);
    hasher.update(fields.msg_type.as_bytes());
    hasher.update(b"\0");
    hasher.update(fields.steam_id.to_le_bytes());
    hasher.update(fields.app_id.to_le_bytes());
    hasher.update([fields.direct]);
    hasher.update(fields.ts_unix.to_le_bytes());
    for s in [fields.name, fields.status, fields.connect] {
        hasher.update((s.len() as u32).to_le_bytes());
        hasher.update(s.as_bytes());
    }
    hasher.update((fields.ids.len() as u32).to_le_bytes());
    for id in fields.ids {
        hasher.update(id.to_le_bytes());
    }
    hasher.finalize().into()
}

pub fn sign_mqtt_presence_v3(
    room_code: &str,
    peer_id: &str,
    identity_seed: &[u8; 32],
    hello_nonce: &[u8; 16],
    fields: &MqttPresenceFields<'_>,
) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from_bytes(identity_seed);
    let pk = sk.verifying_key().to_bytes();
    let digest = mqtt_presence_v3_transcript(room_code, peer_id, &pk, hello_nonce, fields);
    let sig = sk.sign(&digest).to_bytes();
    (pk, sig)
}

pub fn verify_mqtt_presence_v3(
    room_code: &str,
    peer_id: &str,
    identity_pk_hex: &str,
    hello_nonce_hex: &str,
    sig_hex: &str,
    fields: &MqttPresenceFields<'_>,
) -> Result<([u8; 32], [u8; 16]), String> {
    let pk = parse_ed25519_pubkey_hex(identity_pk_hex)?;
    let nonce_vec =
        hex::decode(hello_nonce_hex.trim()).map_err(|_| "invalid hello_nonce hex".to_string())?;
    if nonce_vec.len() != 16 {
        return Err("hello_nonce must be 16 bytes".to_string());
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid hello_sig hex".to_string())?;
    if sig_vec.len() != 64 {
        return Err("hello_sig must be 64 bytes".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);

    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid Ed25519 public key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = mqtt_presence_v3_transcript(room_code, peer_id, &pk, &nonce, fields);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| "Ed25519 signature verification failed on MQTT presence v3".to_string())?;
    Ok((pk, nonce))
}

/// Domain-separated transcript hash for Ed25519-signed MQTT `bye` messages.
/// Mirrored 1:1 in `native/include/osf_crypto_primitives.hpp`.
pub fn mqtt_bye_transcript(
    room_code: &str,
    peer_id: &str,
    identity_pk: &[u8; 32],
    bye_nonce: &[u8; 16],
) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-mqtt-bye-v2\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(identity_pk);
    hasher.update(bye_nonce);
    hasher.finalize().into()
}

pub fn sign_mqtt_hello(
    room_code: &str,
    peer_id: &str,
    identity_seed: &[u8; 32],
    hello_nonce: &[u8; 16],
) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from_bytes(identity_seed);
    let pk = sk.verifying_key().to_bytes();
    let digest = mqtt_hello_transcript(room_code, peer_id, &pk, hello_nonce);
    let sig = sk.sign(&digest).to_bytes();
    (pk, sig)
}

pub fn verify_mqtt_hello(
    room_code: &str,
    peer_id: &str,
    identity_pk_hex: &str,
    hello_nonce_hex: &str,
    sig_hex: &str,
) -> Result<([u8; 32], [u8; 16]), String> {
    let pk = parse_ed25519_pubkey_hex(identity_pk_hex)?;
    let nonce_vec =
        hex::decode(hello_nonce_hex.trim()).map_err(|_| "invalid hello_nonce hex".to_string())?;
    if nonce_vec.len() != 16 {
        return Err("hello_nonce must be 16 bytes".to_string());
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid hello_sig hex".to_string())?;
    if sig_vec.len() != 64 {
        return Err("hello_sig must be 64 bytes".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);

    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid Ed25519 public key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = mqtt_hello_transcript(room_code, peer_id, &pk, &nonce);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| "Ed25519 signature verification failed on MQTT hello".to_string())?;
    Ok((pk, nonce))
}

pub fn sign_mqtt_bye(
    room_code: &str,
    peer_id: &str,
    identity_seed: &[u8; 32],
    bye_nonce: &[u8; 16],
) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from_bytes(identity_seed);
    let pk = sk.verifying_key().to_bytes();
    let digest = mqtt_bye_transcript(room_code, peer_id, &pk, bye_nonce);
    let sig = sk.sign(&digest).to_bytes();
    (pk, sig)
}

pub fn verify_mqtt_bye(
    room_code: &str,
    peer_id: &str,
    identity_pk_hex: &str,
    bye_nonce_hex: &str,
    sig_hex: &str,
) -> Result<([u8; 32], [u8; 16]), String> {
    let pk = parse_ed25519_pubkey_hex(identity_pk_hex)?;
    let nonce_vec =
        hex::decode(bye_nonce_hex.trim()).map_err(|_| "invalid bye_nonce hex".to_string())?;
    if nonce_vec.len() != 16 {
        return Err("bye_nonce must be 16 bytes".to_string());
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid bye_sig hex".to_string())?;
    if sig_vec.len() != 64 {
        return Err("bye_sig must be 64 bytes".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);

    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid Ed25519 public key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = mqtt_bye_transcript(room_code, peer_id, &pk, &nonce);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| "Ed25519 signature verification failed on MQTT bye".to_string())?;
    Ok((pk, nonce))
}

/// Domain-separated v1 transcript hash for Ed25519-signed MQTT room chat messages.
pub fn mqtt_chat_v1_transcript(
    room_code: &str,
    peer_id: &str,
    identity_pk: &[u8; 32],
    chat_nonce: &[u8; 16],
    ts_unix: u64,
    from: &str,
    text: &str,
) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-mqtt-chat-v1\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(identity_pk);
    hasher.update(chat_nonce);
    hasher.update(ts_unix.to_le_bytes());
    for s in [from, text] {
        hasher.update((s.len() as u32).to_le_bytes());
        hasher.update(s.as_bytes());
    }
    hasher.finalize().into()
}

pub fn sign_mqtt_chat_v1(
    room_code: &str,
    peer_id: &str,
    identity_seed: &[u8; 32],
    chat_nonce: &[u8; 16],
    ts_unix: u64,
    from: &str,
    text: &str,
) -> ([u8; 32], [u8; 64]) {
    let sk = SigningKey::from_bytes(identity_seed);
    let pk = sk.verifying_key().to_bytes();
    let digest = mqtt_chat_v1_transcript(room_code, peer_id, &pk, chat_nonce, ts_unix, from, text);
    let sig = sk.sign(&digest).to_bytes();
    (pk, sig)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_mqtt_chat_v1(
    room_code: &str,
    peer_id: &str,
    identity_pk_hex: &str,
    chat_nonce_hex: &str,
    sig_hex: &str,
    ts_unix: u64,
    from: &str,
    text: &str,
) -> Result<([u8; 32], [u8; 16]), String> {
    let pk = parse_ed25519_pubkey_hex(identity_pk_hex)?;
    let nonce_vec =
        hex::decode(chat_nonce_hex.trim()).map_err(|_| "invalid chat_nonce hex".to_string())?;
    if nonce_vec.len() != 16 {
        return Err("chat_nonce must be 16 bytes".to_string());
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid chat_sig hex".to_string())?;
    if sig_vec.len() != 64 {
        return Err("chat_sig must be 64 bytes".to_string());
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);

    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| "invalid Ed25519 public key".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = mqtt_chat_v1_transcript(room_code, peer_id, &pk, &nonce, ts_unix, from, text);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| "Ed25519 signature verification failed on MQTT chat v1".to_string())?;
    Ok((pk, nonce))
}

/// Parses a 64-character hex string into a 32-byte room key.
pub fn parse_room_key_hex(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid RoomKey hex: {e}"))?;
    if bytes.len() != 32 {
        return Err("RoomKey must decode to exactly 32 bytes (64 hex chars)".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Returns a 32-char lowercase hex topic identifier derived from `(domain, room_code, room_key)`.
/// Mirrored 1:1 in `native/src/osf_wan_bridge.cpp`.
pub fn derive_mqtt_topic_id(domain: &str, room_code: &str, room_key: Option<&[u8; 32]>) -> String {
    let code = room_code.trim().to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"osf-v2-topic:");
    hasher.update(domain.as_bytes());
    hasher.update(b":");
    hasher.update(code.as_bytes());
    if let Some(k) = room_key {
        hasher.update(k);
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

pub fn mqtt_room_all_topic(room_code: &str, room_key: Option<&[u8; 32]>) -> String {
    let tid = derive_mqtt_topic_id("room", room_code, room_key);
    format!("osf/v2/r/{tid}/all")
}

pub fn mqtt_room_peer_topic(room_code: &str, room_key: Option<&[u8; 32]>, peer_id: &str) -> String {
    let tid = derive_mqtt_topic_id("room", room_code, room_key);
    format!("osf/v2/r/{tid}/peer/{peer_id}")
}

pub fn mqtt_vlan_all_topic(room_code: &str, room_key: Option<&[u8; 32]>) -> String {
    let tid = derive_mqtt_topic_id("vlan", room_code, room_key);
    format!("osf/v2/v/{tid}/all")
}

pub fn mqtt_vlan_peer_topic(room_code: &str, room_key: Option<&[u8; 32]>, peer_id: &str) -> String {
    let tid = derive_mqtt_topic_id("vlan", room_code, room_key);
    format!("osf/v2/v/{tid}/peer/{peer_id}")
}

/// Derives the 32-byte ChaCha20-Poly1305 MQTT envelope key for a room using HKDF-SHA256.
/// Mirrored 1:1 in `native/src/osf_wan_bridge.cpp`.
pub fn derive_mqtt_envelope_key(room_code: &str, room_key: Option<&[u8; 32]>) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let mut ikm = Vec::with_capacity(32 + code.len());
    if let Some(k) = room_key {
        ikm.extend_from_slice(k);
    }
    ikm.extend_from_slice(code.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(b"osf-v2-mqtt-env-salt"), &ikm);
    ikm.zeroize();
    let mut out = [0u8; 32];
    hk.expand(b"osf-v2-mqtt-envelope", &mut out)
        .expect("32-byte HKDF expand cannot fail");
    out
}

#[derive(Debug, Serialize, Deserialize)]
struct MqttEnvelopeWire {
    v: u8,
    n: String,
    ct: String,
}

/// Encrypts an MQTT payload into the v2 JSON envelope `{"v":2,"n":"<24-hex>","ct":"<hex>"}`,
/// binding `topic` as ChaCha20-Poly1305 AAD.
pub fn seal_mqtt_envelope(
    key: &[u8; 32],
    topic: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: topic.as_bytes(),
            },
        )
        .map_err(|_| "MQTT envelope encryption failed".to_string())?;
    let wire = MqttEnvelopeWire {
        v: MQTT_ENVELOPE_VERSION,
        n: hex::encode(nonce_bytes),
        ct: hex::encode(ct),
    };
    serde_json::to_vec(&wire).map_err(|e| format!("serialize MQTT envelope: {e}"))
}

/// Decrypts a v2 MQTT JSON envelope, verifying version `2`, fresh nonce length, and `topic` AAD,
/// returning both the decrypted plaintext and the 12-byte envelope nonce for replay tracking.
/// Plaintext v1 JSON payloads are strictly rejected.
pub fn open_mqtt_envelope_with_nonce(
    key: &[u8; 32],
    topic: &str,
    payload: &[u8],
) -> Result<(Vec<u8>, [u8; 12]), String> {
    let wire: MqttEnvelopeWire =
        serde_json::from_slice(payload).map_err(|_| "payload is not a v2 MQTT envelope".to_string())?;
    if wire.v != MQTT_ENVELOPE_VERSION {
        return Err(format!("unsupported MQTT envelope version {}", wire.v));
    }
    let nonce_vec = hex::decode(wire.n.trim()).map_err(|_| "invalid envelope nonce hex".to_string())?;
    if nonce_vec.len() != 12 {
        return Err("invalid envelope nonce length".to_string());
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_vec);
    let ct = hex::decode(wire.ct.trim()).map_err(|_| "invalid envelope ciphertext hex".to_string())?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: topic.as_bytes(),
            },
        )
        .map_err(|_| "MQTT envelope authentication failed".to_string())?;
    Ok((plain, nonce))
}

/// Decrypts a v2 MQTT JSON envelope, verifying version `2`, fresh nonce length, and `topic` AAD.
/// Plaintext v1 JSON payloads are strictly rejected.
pub fn open_mqtt_envelope(
    key: &[u8; 32],
    topic: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    open_mqtt_envelope_with_nonce(key, topic, payload).map(|(plain, _)| plain)
}

/// Bounded FIFO replay cache for authenticated 12-byte MQTT envelope nonces.
pub struct MqttNonceReplayCache {
    order: VecDeque<[u8; 12]>,
    seen: HashSet<[u8; 12]>,
    max_entries: usize,
}

impl Default for MqttNonceReplayCache {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl MqttNonceReplayCache {
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            order: VecDeque::with_capacity(cap.min(4096)),
            seen: HashSet::with_capacity(cap.min(4096)),
            max_entries: cap,
        }
    }

    /// Returns `true` if `nonce` has not been seen yet (and records it), or `false` on replay.
    pub fn check_and_insert(&mut self, nonce: [u8; 12]) -> bool {
        if self.seen.contains(&nonce) {
            return false;
        }
        if self.order.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(nonce);
        self.order.push_back(nonce);
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsEndpoint {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub pin_sha256: Option<[u8; 32]>,
    pub allow_insecure: bool,
}

/// Returns `true` if `host` refers to the local loopback interface (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim();
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Rejects resolved non-loopback addresses when plaintext signaling was not explicitly opted into.
pub fn verify_resolved_addr_security(ep: &TlsEndpoint, addr: SocketAddr) -> Result<(), String> {
    if !ep.use_tls && !ep.allow_insecure && !addr.ip().is_loopback() {
        return Err(format!(
            "plaintext signaling to non-loopback address '{addr}' is blocked; use tls:// / mqtts:// or append ?insecure=1"
        ));
    }
    Ok(())
}

/// Parses endpoints such as:
/// - `mqtts://broker.emqx.io:8883`
/// - `mqtt://127.0.0.1:1883`
/// - `tls://relay.example.com:39660?pin=<64-hex>`
/// - `tcp://relay.example.com:39660?insecure=1`
/// - `relay.example.com:39660` (uses `default_tls`)
///
/// Non-loopback plaintext endpoints are rejected unless `?insecure=1` / `?insecure=true`
/// or `allow_insecure_opt_in` is set.
pub fn parse_endpoint_with_policy(
    raw: &str,
    default_port: u16,
    default_tls: bool,
    allow_insecure_opt_in: bool,
) -> Result<TlsEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty endpoint".to_string());
    }
    let (use_tls, rest) = if let Some(idx) = trimmed.find("://") {
        let scheme = trimmed[..idx].to_ascii_lowercase();
        let after = &trimmed[idx + 3..];
        let tls = match scheme.as_str() {
            "tls" | "mqtts" | "ssl" | "tcps" | "wss" | "https" => true,
            "tcp" | "mqtt" | "ws" | "http" => false,
            other => return Err(format!("unsupported endpoint scheme '{other}'")),
        };
        (tls, after)
    } else {
        (default_tls, trimmed)
    };

    let (authority_and_path, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    let authority = authority_and_path.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err(format!("missing host in endpoint '{raw}'"));
    }

    let (host, port) = if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| format!("unterminated IPv6 host in '{raw}'"))?;
        let h = authority[1..close].to_string();
        let tail = &authority[close + 1..];
        let p = if let Some(port_s) = tail.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{raw}'"))?
        } else {
            default_port
        };
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in '{raw}'"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(format!("empty host in endpoint '{raw}'"));
    }

    let mut pin_sha256 = None;
    let mut query_insecure = false;
    if let Some(q) = query {
        for part in q.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                if k.eq_ignore_ascii_case("pin") {
                    let clean = v.trim().strip_prefix("sha256:").unwrap_or(v.trim());
                    let bytes =
                        hex::decode(clean).map_err(|_| "invalid TLS pin hex in query".to_string())?;
                    if bytes.len() != 32 {
                        return Err("TLS pin must be 32 bytes (64 hex chars)".to_string());
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    pin_sha256 = Some(arr);
                } else if k.eq_ignore_ascii_case("insecure") {
                    let vlow = v.trim().to_ascii_lowercase();
                    if vlow == "1" || vlow == "true" || vlow == "yes" {
                        query_insecure = true;
                    }
                }
            }
        }
    }

    let allow_insecure = query_insecure || allow_insecure_opt_in;
    if !use_tls && pin_sha256.is_some() {
        return Err(
            "certificate pinning (?pin=) requires a TLS scheme (tls:// or mqtts://)".to_string(),
        );
    }
    if !use_tls && !is_loopback_host(&host) && !allow_insecure {
        return Err(format!(
            "plaintext signaling to non-loopback host '{host}' is blocked; use tls:// / mqtts:// or append ?insecure=1"
        ));
    }

    Ok(TlsEndpoint {
        host,
        port,
        use_tls,
        pin_sha256,
        allow_insecure,
    })
}

pub fn parse_endpoint(
    raw: &str,
    default_port: u16,
    default_tls: bool,
) -> Result<TlsEndpoint, String> {
    parse_endpoint_with_policy(raw, default_port, default_tls, false)
}

/// Parses an `osf-relay` signaling endpoint where bare non-loopback `host:port` defaults to
/// TLS (`tls://`), while bare loopback (`127.0.0.1`, `::1`, `localhost`) remains plaintext TCP.
pub fn parse_relay_signaling_endpoint(
    raw: &str,
    default_port: u16,
    allow_insecure_opt_in: bool,
) -> Result<TlsEndpoint, String> {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        return parse_endpoint_with_policy(trimmed, default_port, true, allow_insecure_opt_in);
    }
    let probe = parse_endpoint_with_policy(trimmed, default_port, true, allow_insecure_opt_in)?;
    let default_tls = !is_loopback_host(&probe.host);
    parse_endpoint_with_policy(trimmed, default_port, default_tls, allow_insecure_opt_in)
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s = s.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if s.len() == 12 => {
            let yy: i64 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &s[2..])
        }
        0x18 if s.len() == 14 => {
            let year: i64 = s[0..4].parse().ok()?;
            (year, &s[4..])
        }
        _ => return None,
    };
    let month: i64 = rest[0..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let min: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days.checked_mul(86_400)?.checked_add(hour * 3600 + min * 60 + sec)?;
    u64::try_from(secs).ok()
}

fn parse_x509_validity_unix(cert_der: &[u8]) -> Option<(u64, u64)> {
    let (tag, cert_body, _) = read_der_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, tbs_body, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    let mut cur = tbs_body;
    // Optional [0] EXPLICIT version
    if cur.first() == Some(&0xA0) {
        let (_, _, rest) = read_der_tlv(cur)?;
        cur = rest;
    }
    // Skip serialNumber, signature, issuer
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(cur)?;
        cur = rest;
    }
    let (val_tag, val_body, _) = read_der_tlv(cur)?;
    if val_tag != 0x30 {
        return None;
    }
    let (nb_tag, nb_bytes, rest) = read_der_tlv(val_body)?;
    let (na_tag, na_bytes, _) = read_der_tlv(rest)?;
    let not_before = parse_asn1_time_unix(nb_tag, nb_bytes)?;
    let not_after = parse_asn1_time_unix(na_tag, na_bytes)?;
    Some((not_before, not_after))
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if !bool::from(digest.ct_eq(&self.expected_sha256)) {
            return Err(rustls::Error::General(
                "server certificate SHA-256 fingerprint does not match configured pin".to_string(),
            ));
        }
        let Some((not_before, not_after)) = parse_x509_validity_unix(end_entity.as_ref()) else {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadEncoding,
            ));
        };
        let now_secs = now.as_secs();
        if now_secs < not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// Builds a strict `rustls::ClientConfig` using `webpki-roots`, or leaf SHA-256 pinning
/// when `pin_sha256` is supplied.
pub fn build_rustls_client_config(
    pin_sha256: Option<[u8; 32]>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    #[allow(deprecated)] // ring avoids NASM/CMake build dependency on Windows
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();

    let cfg = if let Some(pin) = pin_sha256 {
        let verifier = Arc::new(PinnedCertVerifier {
            expected_sha256: pin,
            supported: provider.signature_verification_algorithms,
        });
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol version config failed: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol version config failed: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

/// Computes the 16-byte HMAC-SHA256 authentication tag for a v3 UDP relay packet.
/// Mirrored 1:1 in `crates/osf-relay/src/udp_relay.rs` and `native/src/osf_wan_bridge.cpp`.
pub fn compute_udp_relay_v3_tag(
    udp_token: &[u8; 16],
    header_prefix: &[u8],
    payload: &[u8],
) -> [u8; 16] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(udp_token).expect("16-byte key valid");
    mac.update(b"osf-relay-udp-v3:");
    mac.update(header_prefix);
    mac.update(payload);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; RELAY_V3_TAG_LEN];
    tag.copy_from_slice(&full[..RELAY_V3_TAG_LEN]);
    tag
}

/// Encodes an authenticated, replay-protected v3 UDP relay packet:
/// `[0x03][room_len: u8 (6..=32)][room_code][8B peer_id][8B counter LE][16B HMAC-SHA256 tag][payload]`.
/// `counter` must be strictly nonzero and monotonic per `(room_code, peer_id, udp_token)`.
pub fn encode_udp_relay_v3_packet(
    room_code: &str,
    peer_id: &str,
    udp_token: &[u8; 16],
    counter: u64,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if counter == 0 {
        return None;
    }
    let code = crate::rendezvous::normalize_room_code(room_code).ok()?;
    if peer_id.len() != RELAY_V3_PEER_ID_LEN || !peer_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let header_len = 2 + code.len() + RELAY_V3_PEER_ID_LEN + RELAY_V3_COUNTER_LEN;
    let mut out = Vec::with_capacity(header_len + RELAY_V3_TAG_LEN + payload.len());
    out.push(RELAY_V3_VERSION);
    out.push(code.len() as u8);
    out.extend_from_slice(code.as_bytes());
    out.extend_from_slice(peer_id.as_bytes());
    out.extend_from_slice(&counter.to_le_bytes());
    let tag = compute_udp_relay_v3_tag(udp_token, &out[..header_len], payload);
    out.extend_from_slice(&tag);
    out.extend_from_slice(payload);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mqtt_topic_id_and_envelope_roundtrip_and_reject_tamper_or_v1() {
        let key = derive_room_key_from_passphrase("A3F91C", "hunter2").unwrap();
        let tid1 = derive_mqtt_topic_id("room", "a3f91c", Some(&key));
        let tid2 = derive_mqtt_topic_id("room", "A3F91C", Some(&key));
        let tid_vlan = derive_mqtt_topic_id("vlan", "A3F91C", Some(&key));
        let tid_no_key = derive_mqtt_topic_id("room", "A3F91C", None);
        assert_eq!(tid1.len(), 32);
        assert_eq!(tid1, tid2);
        assert_ne!(tid1, tid_vlan);
        assert_ne!(tid1, tid_no_key);

        let env_key = derive_mqtt_envelope_key("A3F91C", Some(&key));
        let topic = mqtt_room_all_topic("A3F91C", Some(&key));
        let sealed = seal_mqtt_envelope(&env_key, &topic, br#"{"type":"chat","text":"hi"}"#).unwrap();
        let opened = open_mqtt_envelope(&env_key, &topic, &sealed).unwrap();
        assert_eq!(opened, br#"{"type":"chat","text":"hi"}"#);

        // Wrong topic AAD must fail.
        assert!(open_mqtt_envelope(&env_key, "osf/v2/r/wrong/all", &sealed).is_err());
        // Plaintext v1 JSON must be rejected.
        assert!(open_mqtt_envelope(&env_key, &topic, br#"{"type":"chat","text":"hi"}"#).is_err());
        // Wrong key must fail.
        let other_key = derive_mqtt_envelope_key("A3F91C", None);
        assert!(open_mqtt_envelope(&other_key, &topic, &sealed).is_err());
    }

    #[test]
    fn parse_endpoint_supports_tls_pin_and_plain_modes() {
        let ep = parse_endpoint(
            &format!("tls://relay.example.com:39660?pin={}", "ab".repeat(32)),
            39660,
            true,
        )
        .unwrap();
        assert_eq!(ep.host, "relay.example.com");
        assert_eq!(ep.port, 39660);
        assert!(ep.use_tls);
        assert_eq!(ep.pin_sha256, Some([0xabu8; 32]));
        assert!(!ep.allow_insecure);

        let local = parse_endpoint("mqtt://127.0.0.1:1883", 8883, true).unwrap();
        assert!(!local.use_tls);
        assert_eq!(local.port, 1883);
        assert_eq!(local.pin_sha256, None);

        let local_v6 = parse_endpoint("tcp://[::1]:39660", 39660, true).unwrap();
        assert!(!local_v6.use_tls);
        assert_eq!(local_v6.host, "::1");

        // Non-loopback plaintext rejected unless opted in
        assert!(parse_endpoint("mqtt://broker.emqx.io:1883", 8883, true).is_err());
        assert!(parse_endpoint("tcp://203.0.113.5:39660", 39660, false).is_err());
        let opted_in = parse_endpoint("mqtt://broker.emqx.io:1883?insecure=1", 8883, true).unwrap();
        assert!(!opted_in.use_tls);
        assert!(opted_in.allow_insecure);

        let opted_flag =
            parse_endpoint_with_policy("tcp://203.0.113.5:39660", 39660, false, true).unwrap();
        assert!(!opted_flag.use_tls);
        assert!(opted_flag.allow_insecure);

        // Bare relay host defaults: loopback = plaintext, non-loopback = TLS
        let bare_local = parse_relay_signaling_endpoint("127.0.0.1:39660", 39660, false).unwrap();
        assert!(!bare_local.use_tls);
        let bare_remote =
            parse_relay_signaling_endpoint("relay.example.com:39660", 39660, false).unwrap();
        assert!(bare_remote.use_tls);
        let bare_lan = parse_relay_signaling_endpoint("192.168.1.39", 39660, false).unwrap();
        assert!(bare_lan.use_tls);
        assert_eq!(bare_lan.port, 39660);

        assert!(verify_resolved_addr_security(&local, "203.0.113.1:1883".parse().unwrap()).is_err());
        assert!(verify_resolved_addr_security(&local, "127.0.0.1:1883".parse().unwrap()).is_ok());

        assert!(parse_endpoint("tls://bad.example.com?pin=short", 39660, true).is_err());
        // ?pin= on plaintext schemes must be rejected.
        assert!(parse_endpoint(
            &format!("mqtt://127.0.0.1:1883?pin={}", "ab".repeat(32)),
            8883,
            true,
        )
        .is_err());
        assert!(parse_endpoint_with_policy(
            &format!("tcp://relay.example.com:39660?pin={}", "ab".repeat(32)),
            39660,
            false,
            true,
        )
        .is_err());
        // ASN.1 time parsing supports UTCTime and GeneralizedTime (> 2099).
        assert_eq!(parse_asn1_time_unix(0x17, b"261222154159Z"), Some(1_797_954_119));
        assert!(parse_asn1_time_unix(0x18, b"21261128154159Z").unwrap() > 4_000_000_000);
    }

    #[test]
    fn udp_relay_v3_packet_has_expected_layout_and_tag() {
        let token = [0x42u8; 16];
        assert!(encode_udp_relay_v3_packet("a3f91c", "deadbeef", &token, 0, b"hello").is_none());
        let pkt = encode_udp_relay_v3_packet("a3f91c", "deadbeef", &token, 1, b"hello").unwrap();
        assert_eq!(pkt[0], RELAY_V3_VERSION);
        assert_eq!(pkt[1], 6);
        assert_eq!(&pkt[2..8], b"A3F91C");
        assert_eq!(&pkt[8..16], b"deadbeef");
        assert_eq!(&pkt[16..24], &1u64.to_le_bytes());
        assert_eq!(pkt.len(), 2 + 6 + 8 + 8 + 16 + 5);
        let expected_tag = compute_udp_relay_v3_tag(&token, &pkt[..24], b"hello");
        assert_eq!(&pkt[24..40], &expected_tag);
        assert_eq!(&pkt[40..], b"hello");
    }

    #[test]
    fn signed_mqtt_hello_and_bye_verify_and_reject_tamper() {
        let seed = [0x11u8; 32];
        let nonce = [0x22u8; 16];
        let (pk, sig) = sign_mqtt_hello("a3f91c", "deadbeef", &seed, &nonce);
        let (vpk, vnonce) = verify_mqtt_hello(
            "A3F91C",
            "deadbeef",
            &hex::encode(pk),
            &hex::encode(nonce),
            &hex::encode(sig),
        )
        .unwrap();
        assert_eq!(vpk, pk);
        assert_eq!(vnonce, nonce);
        assert!(verify_mqtt_hello(
            "A3F91C",
            "badpeer1",
            &hex::encode(pk),
            &hex::encode(nonce),
            &hex::encode(sig),
        )
        .is_err());

        let (bpk, bsig) = sign_mqtt_bye("a3f91c", "deadbeef", &seed, &nonce);
        assert_eq!(bpk, pk);
        assert!(verify_mqtt_bye(
            "A3F91C",
            "deadbeef",
            &hex::encode(bpk),
            &hex::encode(nonce),
            &hex::encode(bsig),
        )
        .is_ok());
        // Cross-domain hello sig must not verify as bye sig
        assert!(verify_mqtt_bye(
            "A3F91C",
            "deadbeef",
            &hex::encode(pk),
            &hex::encode(nonce),
            &hex::encode(sig),
        )
        .is_err());
    }

    #[test]
    fn signed_mqtt_presence_v3_verifies_and_rejects_metadata_tamper() {
        let seed = [0x11u8; 32];
        let nonce = [0x22u8; 16];
        let ids = [76561198000000001u64, 76561198000000002u64];
        let fields = MqttPresenceFields {
            msg_type: "hello",
            steam_id: 76561198000000001,
            app_id: 480,
            direct: 1,
            ts_unix: 1_700_000_000,
            name: "Alice",
            status: "In-Game",
            connect: "+connect 1",
            ids: &ids,
        };
        let (pk, sig) = sign_mqtt_presence_v3("a3f91c", "deadbeef", &seed, &nonce, &fields);
        let pk_hex = hex::encode(pk);
        let nonce_hex = hex::encode(nonce);
        let sig_hex = hex::encode(sig);
        assert!(verify_mqtt_presence_v3("A3F91C", "deadbeef", &pk_hex, &nonce_hex, &sig_hex, &fields).is_ok());

        // Tampering any metadata field must fail verification.
        let tampered_cases = [
            MqttPresenceFields { msg_type: "here", ..fields },
            MqttPresenceFields { steam_id: 76561198000000099, ..fields },
            MqttPresenceFields { app_id: 481, ..fields },
            MqttPresenceFields { direct: 0, ..fields },
            MqttPresenceFields { ts_unix: 1_700_000_001, ..fields },
            MqttPresenceFields { name: "Mallory", ..fields },
            MqttPresenceFields { status: "Spoofed", ..fields },
            MqttPresenceFields { connect: "+connect 2", ..fields },
            MqttPresenceFields { ids: &ids[..1], ..fields },
        ];
        for bad in &tampered_cases {
            assert!(
                verify_mqtt_presence_v3("A3F91C", "deadbeef", &pk_hex, &nonce_hex, &sig_hex, bad)
                    .is_err()
            );
        }
        assert!(
            verify_mqtt_presence_v3("A3F91C", "badpeer1", &pk_hex, &nonce_hex, &sig_hex, &fields)
                .is_err()
        );
    }

    #[test]
    fn mqtt_nonce_replay_cache_blocks_duplicates_and_bounds_size() {
        let mut cache = MqttNonceReplayCache::new(3);
        let n1 = [1u8; 12];
        let n2 = [2u8; 12];
        let n3 = [3u8; 12];
        let n4 = [4u8; 12];
        assert!(cache.check_and_insert(n1));
        assert!(!cache.check_and_insert(n1));
        assert!(cache.check_and_insert(n2));
        assert!(cache.check_and_insert(n3));
        assert!(!cache.check_and_insert(n2));
        // Inserting n4 evicts oldest (n1).
        assert!(cache.check_and_insert(n4));
        assert!(!cache.check_and_insert(n4));
        assert!(!cache.check_and_insert(n2));
        assert!(cache.check_and_insert(n1));
    }

    #[test]
    fn deterministic_cross_language_vectors() {
        // Exact vectors replicated in native/tests/bridge_crypto_test.cpp
        let room_key = derive_manual_room_key("A3F91C", "testpass").unwrap();
        let room_key_alt = derive_room_key_from_passphrase("a3f91c", "testpass").unwrap();
        assert_eq!(room_key, room_key_alt);
        let tid = derive_mqtt_topic_id("room", "A3F91C", Some(&room_key));
        let env_key = derive_mqtt_envelope_key("A3F91C", Some(&room_key));
        let token = [0x42u8; 16];
        let v3_pkt = encode_udp_relay_v3_packet("A3F91C", "deadbeef", &token, 1, b"hello").unwrap();
        let seed = [0x11u8; 32];
        let nonce = [0x22u8; 16];
        let (hpk, hsig) = sign_mqtt_hello("A3F91C", "deadbeef", &seed, &nonce);
        let (_, bsig) = sign_mqtt_bye("A3F91C", "deadbeef", &seed, &nonce);
        let v3_ids = [76561198000000001u64, 76561198000000002u64];
        let v3_fields = MqttPresenceFields {
            msg_type: "hello",
            steam_id: 76561198000000001,
            app_id: 480,
            direct: 1,
            ts_unix: 1_700_000_000,
            name: "Alice",
            status: "In-Game",
            connect: "+connect 1",
            ids: &v3_ids,
        };
        let (_, v3_sig) = sign_mqtt_presence_v3("A3F91C", "deadbeef", &seed, &nonce, &v3_fields);
        assert_eq!(tid.len(), 32);
        assert_eq!(env_key.len(), 32);
        assert_eq!(v3_pkt.len(), 45);
        assert_eq!(hpk.len(), 32);
        assert_eq!(hsig.len(), 64);
        assert_eq!(bsig.len(), 64);
        assert_eq!(v3_sig.len(), 64);
        assert_eq!(
            hex::encode(v3_sig),
            "dbe94685cc58cc525e631bec3af670322d8e008200e79707258c87200b48dc8b5c6848f67a98c629d884653e3e4e7e4c853848122e80ff5098472089f215bc03"
        );
        if std::env::var_os("OSF_PRINT_VECTORS").is_some() {
            println!("VEC_ROOM_KEY={}", hex::encode(room_key));
            println!("VEC_TOPIC_ID={tid}");
            println!("VEC_ENV_KEY={}", hex::encode(env_key));
            println!("VEC_RELAY_V3={}", hex::encode(v3_pkt));
            println!("VEC_ED_PK={}", hex::encode(hpk));
            println!("VEC_HELLO_SIG={}", hex::encode(hsig));
            println!("VEC_BYE_SIG={}", hex::encode(bsig));
            println!("VEC_PRESENCE_V3_SIG={}", hex::encode(v3_sig));
        }
    }

    #[test]
    fn mqtt_chat_v1_roundtrip_and_tamper_rejection() {
        let seed = [0x42u8; 32];
        let nonce = [0x7Au8; 16];
        let (pk, sig) = sign_mqtt_chat_v1(
            "TESTROOM",
            "gui12345",
            &seed,
            &nonce,
            1_700_000_000,
            "Alice",
            "hello world",
        );
        let pk_hex = hex::encode(pk);
        let nonce_hex = hex::encode(nonce);
        let sig_hex = hex::encode(sig);

        let (vpk, vnonce) = verify_mqtt_chat_v1(
            "testroom",
            "gui12345",
            &pk_hex,
            &nonce_hex,
            &sig_hex,
            1_700_000_000,
            "Alice",
            "hello world",
        )
        .unwrap();
        assert_eq!(vpk, pk);
        assert_eq!(vnonce, nonce);

        // Tampering sender name, text, room, or timestamp MUST fail verification
        assert!(verify_mqtt_chat_v1(
            "TESTROOM",
            "gui12345",
            &pk_hex,
            &nonce_hex,
            &sig_hex,
            1_700_000_000,
            "Bob",
            "hello world"
        )
        .is_err());
        assert!(verify_mqtt_chat_v1(
            "TESTROOM",
            "gui12345",
            &pk_hex,
            &nonce_hex,
            &sig_hex,
            1_700_000_000,
            "Alice",
            "tampered"
        )
        .is_err());
        assert!(verify_mqtt_chat_v1(
            "OTHERROOM",
            "gui12345",
            &pk_hex,
            &nonce_hex,
            &sig_hex,
            1_700_000_000,
            "Alice",
            "hello world"
        )
        .is_err());
        assert!(verify_mqtt_chat_v1(
            "TESTROOM",
            "gui12345",
            &pk_hex,
            &nonce_hex,
            &sig_hex,
            1_700_000_001,
            "Alice",
            "hello world"
        )
        .is_err());
    }
}
