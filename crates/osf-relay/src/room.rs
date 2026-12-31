use ed25519_dalek::{Signature, VerifyingKey};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::{mpsc, RwLock};

pub type SignalTx = mpsc::Sender<String>;
pub type RoomRegistry = Arc<RwLock<HashMap<String, Room>>>;

pub const SIGNAL_CHANNEL_CAPACITY: usize = 256;
pub const MAX_OWNERSHIP_STORE_ENTRIES: usize = 10_000;
pub const MAX_ROOMS: usize = 4_096;
pub const MAX_PEERS_PER_ROOM: usize = 32;
pub const MAX_CO_HOSTS: usize = 16;
pub const MAX_CO_HOST_ENTRY_LEN: usize = 128;

pub const MIN_ROOM_CODE_LEN: usize = 6;
pub const MAX_ROOM_CODE_LEN: usize = 32;
pub const DEFAULT_ROOM_CODE_LEN: usize = 16;

/// 2048-packet sliding replay window for authenticated v3 UDP relay packets.
/// Enforces strictly nonzero counters and allows requiring strictly increasing
/// counters before migrating a peer's NAT-bound `udp_addr`.
#[derive(Debug, Default)]
pub struct UdpReplayWindow {
    highest: u64,
    bits: [u64; 32],
}

impl UdpReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_fresh(&self, seq: u64, require_strictly_newer: bool) -> bool {
        if seq == 0 {
            return false;
        }
        if self.highest == 0 {
            return true;
        }
        if seq > self.highest {
            return true;
        }
        if require_strictly_newer {
            return false;
        }
        let delta = self.highest - seq;
        if delta >= 2048 {
            return false;
        }
        let word = (delta / 64) as usize;
        let bit = delta % 64;
        (self.bits[word] & (1u64 << bit)) == 0
    }

    pub fn accept_and_mark(&mut self, seq: u64, require_strictly_newer: bool) -> bool {
        if !self.check_fresh(seq, require_strictly_newer) {
            return false;
        }
        if self.highest == 0 {
            self.highest = seq;
            self.bits[0] = 1u64;
            return true;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= 2048 {
                self.bits = [0u64; 32];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for i in (0..32).rev() {
                    let mut val = 0u64;
                    if i >= word_shift {
                        val = self.bits[i - word_shift] << bit_shift;
                        if bit_shift != 0 && i >= word_shift + 1 {
                            val |= self.bits[i - word_shift - 1] >> (64 - bit_shift);
                        }
                    }
                    self.bits[i] = val;
                }
            }
            self.highest = seq;
            self.bits[0] |= 1u64;
            return true;
        }
        let delta = self.highest - seq;
        let word = (delta / 64) as usize;
        let bit = delta % 64;
        self.bits[word] |= 1u64 << bit;
        true
    }
}

#[derive(Debug, Clone)]
pub struct PeerEntry {
    pub signal_tx: SignalTx,
    pub signal_ip: IpAddr,
    pub udp_addr: Option<SocketAddr>,
    pub udp_token: [u8; 16],
    pub udp_replay: Arc<Mutex<UdpReplayWindow>>,
    pub steam_id: u64,
    pub player_name: String,
    pub app_id: u32,
    pub pubkey_hex: Option<String>,
    pub pubkey_verified: bool,
    pub metadata_authorized: bool,
    pub joined_at: Instant,
}

#[derive(Debug, Default)]
pub struct Room {
    pub peers: HashMap<String, PeerEntry>,
    pub reserved_until: Option<Instant>,
    pub reserved_by_peer_id: Option<String>,
    pub host_peer_id: Option<String>,
    /// Optional canonical lowercase 64-hex Ed25519 public key binding a Permanent Room.
    pub owner_pubkey: Option<String>,
    /// Ordered priority list of trusted co-host public keys (hex) or peer IDs.
    pub co_hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRoomOwnership {
    pub owner_pubkey: String,
    #[serde(default)]
    pub co_hosts: Vec<String>,
}

#[derive(Debug)]
struct OwnershipStoreInner {
    path: PathBuf,
    entries: HashMap<String, PersistedRoomOwnership>,
}

#[derive(Debug, Clone)]
pub struct OwnershipStore {
    inner: Arc<Mutex<OwnershipStoreInner>>,
}

impl OwnershipStore {
    pub async fn load_into_registry(path: PathBuf, registry: &RoomRegistry) -> anyhow::Result<Self> {
        let mut entries: HashMap<String, PersistedRoomOwnership> = HashMap::new();
        if path.is_file() {
            let raw = fs::read_to_string(&path)?;
            if !raw.trim().is_empty() {
                let loaded: HashMap<String, PersistedRoomOwnership> = serde_json::from_str(&raw)?;
                let mut guard = registry.write().await;
                for (raw_code, record) in loaded {
                    let Ok(code) = normalize_room_code(&raw_code) else {
                        continue;
                    };
                    let Ok((_, canonical_owner)) =
                        parse_and_validate_ed25519_pubkey(&record.owner_pubkey)
                    else {
                        continue;
                    };
                    let room = guard.entry(code.clone()).or_default();
                    room.owner_pubkey = Some(canonical_owner.clone());
                    let clean_co = sanitize_co_hosts(&record.co_hosts, true).unwrap_or_else(|_| {
                        record
                            .co_hosts
                            .into_iter()
                            .filter_map(|raw| parse_and_validate_ed25519_pubkey(&raw).ok().map(|(_, c)| c))
                            .take(MAX_CO_HOSTS)
                            .collect()
                    });
                    room.set_co_hosts(clean_co);
                    entries.insert(
                        code,
                        PersistedRoomOwnership {
                            owner_pubkey: canonical_owner,
                            co_hosts: room.co_hosts.clone(),
                        },
                    );
                }
            }
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(OwnershipStoreInner { path, entries })),
        })
    }

    pub fn save_room(
        &self,
        code: &str,
        owner_pubkey: &str,
        co_hosts: &[String],
    ) -> anyhow::Result<()> {
        let normalized_code =
            normalize_room_code(code).map_err(|e| anyhow::anyhow!(e))?;
        let (_, canonical_owner) = parse_and_validate_ed25519_pubkey(owner_pubkey)
            .map_err(|e| anyhow::anyhow!(e))?;
        let clean_co_hosts =
            sanitize_co_hosts(co_hosts, true).map_err(|e| anyhow::anyhow!(e))?;

        let mut guard = self.inner.lock().unwrap();
        if !guard.entries.contains_key(&normalized_code)
            && guard.entries.len() >= MAX_OWNERSHIP_STORE_ENTRIES
        {
            anyhow::bail!(
                "ownership store reached maximum capacity ({MAX_OWNERSHIP_STORE_ENTRIES})"
            );
        }
        guard.entries.insert(
            normalized_code,
            PersistedRoomOwnership {
                owner_pubkey: canonical_owner,
                co_hosts: clean_co_hosts,
            },
        );
        let json = serde_json::to_vec_pretty(&guard.entries)?;
        if let Some(parent) = guard.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let tmp_path = guard.path.with_extension("tmp");
        write_private_file(&tmp_path, &json)?;
        if fs::rename(&tmp_path, &guard.path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            write_private_file(&guard.path, &json)?;
        }
        Ok(())
    }
}

fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents)?;
        f.sync_all()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

pub fn sanitize_co_hosts(
    co_hosts: &[String],
    bound_room: bool,
) -> Result<Vec<String>, &'static str> {
    if co_hosts.len() > MAX_CO_HOSTS {
        return Err("too many co_hosts entries");
    }
    let mut normalized = Vec::with_capacity(co_hosts.len());
    for raw in co_hosts {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > MAX_CO_HOST_ENTRY_LEN {
            return Err("co_host entry exceeds maximum length");
        }
        let canonical = if bound_room {
            let (_, pk_hex) = parse_and_validate_ed25519_pubkey(trimmed)?;
            pk_hex
        } else if let Ok((_, pk_hex)) = parse_and_validate_ed25519_pubkey(trimmed) {
            pk_hex
        } else if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
            trimmed.to_ascii_lowercase()
        } else {
            return Err("co_host entry must be a valid Ed25519 public key or 8-char peer_id");
        };
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

pub async fn reap_expired_reservations(registry: &RoomRegistry) -> usize {
    let now = Instant::now();
    let mut guard = registry.write().await;
    let before = guard.len();
    for room in guard.values_mut() {
        if room.reserved_until.is_some_and(|until| now >= until) {
            room.reserved_until = None;
            room.reserved_by_peer_id = None;
        }
    }
    guard.retain(|_, room| {
        !room.peers.is_empty()
            || room.owner_pubkey.is_some()
            || room.reserved_until.is_some_and(|until| now < until)
    });
    before.saturating_sub(guard.len())
}

pub fn parse_and_validate_ed25519_pubkey(raw: &str) -> Result<([u8; 32], String), &'static str> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("osf1:")
        .or_else(|| trimmed.strip_prefix("OSF1:"))
        .unwrap_or(trimmed)
        .trim();
    let bytes = hex::decode(hex_part).map_err(|_| "public key must be valid hex")?;
    if bytes.len() != 32 {
        return Err("Ed25519 public key must be 32 bytes (64 hex chars)");
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    if VerifyingKey::from_bytes(&arr).is_err() {
        return Err("invalid Ed25519 public key point");
    }
    Ok((arr, hex::encode(arr)))
}

/// Canonical SHA-256 digest of a relay `co_hosts` list.
/// Mirrored 1:1 in `crates/osf-vlan/src/crypto.rs` and `native/include/osf_crypto_primitives.hpp`.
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

pub fn relay_owner_auth_transcript(
    action: &str,
    room_code: &str,
    peer_id: &str,
    conn_nonce: &[u8; 16],
    pubkey: &[u8; 32],
    co_hosts: Option<&[String]>,
) -> [u8; 32] {
    let code = room_code.trim().to_ascii_uppercase();
    let co_digest = relay_co_hosts_digest(co_hosts);
    let mut hasher = Sha256::new();
    hasher.update(b"osf-relay-owner-auth-v2\0");
    hasher.update(action.as_bytes());
    hasher.update(b"\0");
    hasher.update(code.as_bytes());
    hasher.update(b"\0");
    hasher.update(peer_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(conn_nonce);
    hasher.update(pubkey);
    hasher.update(co_digest);
    hasher.finalize().into()
}

pub fn verify_relay_owner_auth(
    action: &str,
    room_code: &str,
    peer_id: &str,
    conn_nonce_hex: &str,
    pubkey_hex: &str,
    sig_hex: &str,
    co_hosts: Option<&[String]>,
) -> Result<String, &'static str> {
    let (pk_bytes, canonical_pk) = parse_and_validate_ed25519_pubkey(pubkey_hex)?;
    let nonce_vec =
        hex::decode(conn_nonce_hex.trim()).map_err(|_| "invalid challenge nonce hex")?;
    if nonce_vec.len() != 16 {
        return Err("challenge nonce must be 16 bytes");
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_vec);

    let sig_vec = hex::decode(sig_hex.trim()).map_err(|_| "invalid auth signature hex")?;
    if sig_vec.len() != 64 {
        return Err("auth signature must be 64 bytes");
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_vec);

    let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid Ed25519 public key")?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = relay_owner_auth_transcript(action, room_code, peer_id, &nonce, &pk_bytes, co_hosts);
    if vk.verify_strict(&digest, &sig).is_err() {
        return Err("Ed25519 ownership proof signature verification failed");
    }
    Ok(canonical_pk)
}

impl Room {
    /// Deterministically maps a peer_id to a virtual IPv4 in `10.66.0.2..=10.66.0.254`.
    pub fn virtual_ip_for_peer(peer_id: &str) -> Ipv4Addr {
        let hash = peer_id
            .bytes()
            .fold(0u32, |acc, b| acc.wrapping_mul(31).wrapping_add(b as u32));
        let host = ((hash % 253) + 2) as u8;
        Ipv4Addr::new(10, 66, 0, host)
    }

    /// Updates the ordered co-host priority list (normalizing to lowercase, deduplicating, capped).
    pub fn set_co_hosts(&mut self, co_hosts: Vec<String>) {
        let mut normalized = Vec::with_capacity(co_hosts.len().min(MAX_CO_HOSTS));
        for raw in co_hosts {
            if normalized.len() >= MAX_CO_HOSTS {
                break;
            }
            let trimmed = raw.trim().to_ascii_lowercase();
            if !trimmed.is_empty()
                && trimmed.len() <= MAX_CO_HOST_ENTRY_LEN
                && !normalized.contains(&trimmed)
            {
                normalized.push(trimmed);
            }
        }
        self.co_hosts = normalized;
    }

    /// Ensures `host_peer_id` points to an active peer in `self.peers`.
    /// For owner-bound rooms, only cryptographically verified owner or co-host peers
    /// may ever hold `host_peer_id` (and the owner always reclaims host on reconnect).
    /// For unbound rooms, falls back to the earliest-joined peer.
    pub fn ensure_host(&mut self) -> Option<String> {
        if let Some(ref owner_pk) = self.owner_pubkey {
            let mut owner_matches: Vec<&String> = self
                .peers
                .iter()
                .filter(|(_, entry)| {
                    entry.pubkey_verified
                        && entry.pubkey_hex.as_deref() == Some(owner_pk.as_str())
                })
                .map(|(pid, _)| pid)
                .collect();
            owner_matches.sort();
            if let Some(elected) = owner_matches.into_iter().next() {
                let next = elected.clone();
                self.host_peer_id = Some(next.clone());
                return Some(next);
            }

            for candidate in &self.co_hosts {
                let mut matches: Vec<&String> = self
                    .peers
                    .iter()
                    .filter(|(_, entry)| {
                        entry.pubkey_verified
                            && entry
                                .pubkey_hex
                                .as_deref()
                                .is_some_and(|pk| pk.eq_ignore_ascii_case(candidate))
                    })
                    .map(|(pid, _)| pid)
                    .collect();
                matches.sort();
                if let Some(elected) = matches.into_iter().next() {
                    let next = elected.clone();
                    self.host_peer_id = Some(next.clone());
                    return Some(next);
                }
            }

            self.host_peer_id = None;
            return None;
        }

        if let Some(ref current) = self.host_peer_id {
            if self.peers.contains_key(current) {
                return Some(current.clone());
            }
        }
        for candidate in &self.co_hosts {
            let mut matches: Vec<&String> = self
                .peers
                .iter()
                .filter(|(pid, entry)| {
                    pid.eq_ignore_ascii_case(candidate)
                        || (entry.pubkey_verified
                            && entry
                                .pubkey_hex
                                .as_deref()
                                .is_some_and(|pk| pk.eq_ignore_ascii_case(candidate)))
                })
                .map(|(pid, _)| pid)
                .collect();
            matches.sort();
            if let Some(elected) = matches.into_iter().next() {
                let next = elected.clone();
                self.host_peer_id = Some(next.clone());
                return Some(next);
            }
        }
        let next = self
            .peers
            .iter()
            .min_by(|(id_a, e_a), (id_b, e_b)| {
                e_a.joined_at
                    .cmp(&e_b.joined_at)
                    .then_with(|| id_a.cmp(id_b))
            })
            .map(|(pid, _)| pid.clone());
        self.host_peer_id = next.clone();
        next
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoomMemberInfo {
    pub peer_id: String,
    pub steam_id: u64,
    pub name: String,
    pub app_id: u32,
    pub udp_active: bool,
    #[serde(default)]
    pub is_host: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub virtual_ip: Option<Ipv4Addr>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage<'a> {
    Challenge {
        peer_id: &'a str,
        nonce: &'a str,
    },
    OwnershipClaimed {
        code: &'a str,
        owner_pubkey: &'a str,
    },
    RoomCreated {
        code: &'a str,
        peer_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        udp_token: Option<&'a str>,
        is_host: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_peer_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner_pubkey: Option<&'a str>,
    },
    JoinedRoom {
        code: &'a str,
        peer_id: &'a str,
        udp_token: &'a str,
        existing_peers: Vec<&'a str>,
        is_host: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_peer_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner_pubkey: Option<&'a str>,
    },
    PeerJoined {
        peer_id: &'a str,
    },
    PeerUpdated {
        peer_id: &'a str,
        steam_id: u64,
        name: &'a str,
        app_id: u32,
    },
    PeerLeft {
        peer_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_peer_id: Option<&'a str>,
    },
    RoomStatus {
        code: &'a str,
        exists: bool,
        member_count: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_peer_id: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner_pubkey: Option<&'a str>,
        members: Vec<RoomMemberInfo>,
    },
    Signal {
        from_peer: &'a str,
        payload: &'a serde_json::Value,
    },
    Pong,
    Error {
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        code: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owner_pubkey: Option<&'a str>,
    },
}

pub fn new_registry() -> RoomRegistry {
    Arc::new(RwLock::new(HashMap::new()))
}

pub fn normalize_room_code(raw: &str) -> Result<String, &'static str> {
    let normalized = raw.trim().to_ascii_uppercase();
    if !(MIN_ROOM_CODE_LEN..=MAX_ROOM_CODE_LEN).contains(&normalized.len()) {
        return Err("room code must be 6..=32 characters");
    }
    if !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("room code must contain only ASCII letters and digits");
    }
    Ok(normalized)
}

pub fn generate_room_code_with_len(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let clamped = len.clamp(MIN_ROOM_CODE_LEN, MAX_ROOM_CODE_LEN);
    let mut rng = rand::thread_rng();
    (0..clamped)
        .map(|_| CHARSET[rng.gen_range(0..CHARSET.len())] as char)
        .collect()
}

pub fn generate_room_code() -> String {
    generate_room_code_with_len(DEFAULT_ROOM_CODE_LEN)
}

pub fn generate_peer_id() -> String {
    let id: u32 = rand::thread_rng().gen();
    format!("{id:08x}")
}

pub fn send_json(tx: &SignalTx, msg: &ServerMessage<'_>) {
    if let Ok(line) = serde_json::to_string(msg) {
        if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(line) {
            tracing::debug!("Dropping outbound signaling message for slow client");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn dummy_peer(joined_offset_ms: u64, pubkey_hex: Option<&str>) -> PeerEntry {
        dummy_peer_verified(joined_offset_ms, pubkey_hex, false)
    }

    fn dummy_peer_verified(
        joined_offset_ms: u64,
        pubkey_hex: Option<&str>,
        pubkey_verified: bool,
    ) -> PeerEntry {
        let (tx, _rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        PeerEntry {
            signal_tx: tx,
            signal_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            udp_addr: None,
            udp_token: [0u8; 16],
            udp_replay: Arc::new(Mutex::new(UdpReplayWindow::new())),
            steam_id: 0,
            player_name: String::new(),
            app_id: 0,
            pubkey_hex: pubkey_hex.map(ToString::to_string),
            pubkey_verified,
            metadata_authorized: true,
            joined_at: Instant::now() + Duration::from_millis(joined_offset_ms),
        }
    }

    #[test]
    fn ensure_host_prefers_co_host_priority_order() {
        let mut room = Room::default();
        room.peers
            .insert("p_early".into(), dummy_peer(10, Some("aaaa")));
        room.peers
            .insert("p_spoof".into(), dummy_peer_verified(15, Some("cccc"), false));
        room.peers
            .insert("p_second_co".into(), dummy_peer_verified(20, Some("bbbb"), true));
        room.peers
            .insert("p_first_co".into(), dummy_peer_verified(30, Some("cccc"), true));
        room.host_peer_id = Some("p_gone".into());
        room.set_co_hosts(vec![
            "CCCC".into(),
            "bbbb".into(),
            "p_early".into(),
        ]);

        assert_eq!(room.ensure_host().as_deref(), Some("p_first_co"));

        // Removing the verified co-host must NOT promote the unverified spoofer p_spoof.
        room.peers.remove("p_first_co");
        assert_eq!(room.ensure_host().as_deref(), Some("p_second_co"));

        room.peers.remove("p_second_co");
        assert_eq!(room.ensure_host().as_deref(), Some("p_early"));
    }

    #[test]
    fn ensure_host_falls_back_to_earliest_joined_when_no_co_host_online() {
        let mut room = Room::default();
        room.peers.insert("p_late".into(), dummy_peer(100, None));
        room.peers.insert("p_first".into(), dummy_peer(10, None));
        room.set_co_hosts(vec!["deadbeef".into()]);

        assert_eq!(room.ensure_host().as_deref(), Some("p_first"));
    }

    #[test]
    fn bound_room_ensure_host_never_promotes_stranger_and_owner_reclaims_host() {
        let owner_pk = "aa".repeat(32);
        let co_pk = "bb".repeat(32);
        let stranger_pk = "cc".repeat(32);

        let mut room = Room::default();
        room.owner_pubkey = Some(owner_pk.clone());
        room.set_co_hosts(vec![co_pk.clone()]);

        // Stranger (even with unverified matching pubkey or verified different pubkey) is never host
        room.peers.insert(
            "p_stranger".into(),
            dummy_peer_verified(1, Some(&stranger_pk), true),
        );
        room.peers.insert(
            "p_spoof".into(),
            dummy_peer_verified(2, Some(&owner_pk), false),
        );
        assert_eq!(room.ensure_host(), None);

        // Verified co-host becomes host while owner is offline
        room.peers
            .insert("p_cohost".into(), dummy_peer_verified(10, Some(&co_pk), true));
        assert_eq!(room.ensure_host().as_deref(), Some("p_cohost"));

        // Verified owner reconnects and immediately reclaims host over co-host
        room.peers.insert(
            "p_owner".into(),
            dummy_peer_verified(20, Some(&owner_pk), true),
        );
        assert_eq!(room.ensure_host().as_deref(), Some("p_owner"));
    }

    #[tokio::test]
    async fn ownership_store_persists_and_reloads_into_registry() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let co_hex = hex::encode(SigningKey::from_bytes(&[9u8; 32]).verifying_key().to_bytes());

        let tmp_dir = std::env::temp_dir().join(format!(
            "osf_relay_store_test_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        let store_path = tmp_dir.join("ownership.json");
        let _ = fs::remove_file(&store_path);

        let reg1 = new_registry();
        let store1 = OwnershipStore::load_into_registry(store_path.clone(), &reg1)
            .await
            .unwrap();
        store1
            .save_room("permroom2026", &pk_hex, &[co_hex.to_ascii_uppercase()])
            .unwrap();

        let reg2 = new_registry();
        let _store2 = OwnershipStore::load_into_registry(store_path.clone(), &reg2)
            .await
            .unwrap();
        let guard = reg2.read().await;
        let room = guard.get("PERMROOM2026").expect("reloaded bound room");
        assert_eq!(room.owner_pubkey.as_deref(), Some(pk_hex.as_str()));
        assert_eq!(room.co_hosts, vec![co_hex.clone()]);

        // Also test relay auth v2 signature verification (action + co_hosts binding)
        let nonce = [0x42u8; 16];
        let nonce_hex = hex::encode(nonce);
        let pk_bytes = sk.verifying_key().to_bytes();
        let co_list = vec![co_hex.clone()];
        let digest = relay_owner_auth_transcript(
            "join_or_create_room",
            "PERMROOM2026",
            "deadbeef",
            &nonce,
            &pk_bytes,
            Some(&co_list),
        );
        let sig_hex = hex::encode(sk.sign(&digest).to_bytes());
        assert_eq!(
            verify_relay_owner_auth(
                "join_or_create_room",
                "PERMROOM2026",
                "deadbeef",
                &nonce_hex,
                &pk_hex,
                &sig_hex,
                Some(&co_list),
            ),
            Ok(pk_hex.clone())
        );
        assert!(verify_relay_owner_auth(
            "join_or_create_room",
            "OTHERROOM",
            "deadbeef",
            &nonce_hex,
            &pk_hex,
            &sig_hex,
            Some(&co_list),
        )
        .is_err());
        assert!(verify_relay_owner_auth(
            "claim_room_ownership",
            "PERMROOM2026",
            "deadbeef",
            &nonce_hex,
            &pk_hex,
            &sig_hex,
            Some(&co_list),
        )
        .is_err());
        assert!(verify_relay_owner_auth(
            "join_or_create_room",
            "PERMROOM2026",
            "deadbeef",
            &nonce_hex,
            &pk_hex,
            &sig_hex,
            None,
        )
        .is_err());

        // Cross-language deterministic vector replicated in native/tests/bridge_crypto_test.cpp
        let vec_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vec_pk = vec_sk.verifying_key().to_bytes();
        let vec_nonce = [0x22u8; 16];
        let vec_digest = relay_owner_auth_transcript(
            "join_or_create_room",
            "A3F91C",
            "deadbeef",
            &vec_nonce,
            &vec_pk,
            None,
        );
        let vec_sig = hex::encode(vec_sk.sign(&vec_digest).to_bytes());
        if std::env::var_os("OSF_PRINT_VECTORS").is_some() {
            println!("VEC_RELAY_OWNER_AUTH_V2_SIG={vec_sig}");
        }
        assert_eq!(
            vec_sig,
            "14e76c4d4ecca5d49958fd1a2bf5aae2eb1fe10c0efc1d5baed5a019cfa1d356d13e8b2c4a9853a3941c08189631783b4fadffa4fea568bc16fbad711005c703"
        );

        let _ = fs::remove_file(&store_path);
        let _ = fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn ownership_store_enforces_max_capacity() {
        use ed25519_dalek::SigningKey;
        let tmp_dir = std::env::temp_dir().join(format!(
            "osf_owner_cap_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();
        let store = OwnershipStore {
            inner: Arc::new(Mutex::new(OwnershipStoreInner {
                path: tmp_dir.join("rooms.json"),
                entries: HashMap::new(),
            })),
        };
        let sk = SigningKey::from_bytes(&[0x19u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        {
            let mut guard = store.inner.lock().unwrap();
            for i in 0..MAX_OWNERSHIP_STORE_ENTRIES {
                guard.entries.insert(
                    format!("ROOM{i:06}"),
                    PersistedRoomOwnership {
                        owner_pubkey: pk_hex.clone(),
                        co_hosts: Vec::new(),
                    },
                );
            }
        }
        let err = store.save_room("OVERCAP1", &pk_hex, &[]).unwrap_err();
        assert!(err.to_string().contains("maximum capacity"));
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn sanitize_co_hosts_enforces_cap_and_format() {
        use ed25519_dalek::SigningKey;
        let pk1 = hex::encode(SigningKey::from_bytes(&[1u8; 32]).verifying_key().to_bytes());
        let pk2 = hex::encode(SigningKey::from_bytes(&[2u8; 32]).verifying_key().to_bytes());

        // Bound room accepts valid pubkeys, rejects peer_ids and junk.
        let cleaned = sanitize_co_hosts(&[pk1.to_ascii_uppercase(), pk1.clone(), pk2.clone()], true)
            .unwrap();
        assert_eq!(cleaned, vec![pk1.clone(), pk2.clone()]);
        assert!(sanitize_co_hosts(&["deadbeef".to_string()], true).is_err());
        assert!(sanitize_co_hosts(&["not-a-key".to_string()], true).is_err());

        // Unbound room accepts valid pubkeys or 8-char alphanumeric peer_ids.
        let unbound = sanitize_co_hosts(&["DeadBeef".to_string(), pk1.clone()], false).unwrap();
        assert_eq!(unbound, vec!["deadbeef".to_string(), pk1.clone()]);
        assert!(sanitize_co_hosts(&["bad!".to_string()], false).is_err());

        // Cap enforced.
        let too_many: Vec<String> = (0..=MAX_CO_HOSTS)
            .map(|i| hex::encode(SigningKey::from_bytes(&[i as u8; 32]).verifying_key().to_bytes()))
            .collect();
        assert!(sanitize_co_hosts(&too_many, true).is_err());
        assert!(sanitize_co_hosts(&["a".repeat(MAX_CO_HOST_ENTRY_LEN + 1)], false).is_err());
    }

    #[tokio::test]
    async fn reap_expired_reservations_removes_only_expired_empty_unbound_rooms() {
        let reg = new_registry();
        {
            let mut g = reg.write().await;
            // Expired empty unbound -> should be reaped.
            g.insert(
                "EXPIRED1".into(),
                Room {
                    reserved_until: Some(Instant::now() - Duration::from_secs(1)),
                    ..Room::default()
                },
            );
            // Active reservation -> kept.
            g.insert(
                "ACTIVE01".into(),
                Room {
                    reserved_until: Some(Instant::now() + Duration::from_secs(60)),
                    ..Room::default()
                },
            );
            // Bound empty room -> kept.
            g.insert(
                "BOUND001".into(),
                Room {
                    owner_pubkey: Some("aa".repeat(32)),
                    reserved_until: Some(Instant::now() - Duration::from_secs(1)),
                    ..Room::default()
                },
            );
            // Occupied unbound room -> kept.
            let mut occ = Room {
                reserved_until: Some(Instant::now() - Duration::from_secs(1)),
                ..Room::default()
            };
            occ.peers.insert("peer1111".into(), dummy_peer(0, None));
            g.insert("OCCUP001".into(), occ);
        }

        let reaped = reap_expired_reservations(&reg).await;
        assert_eq!(reaped, 1);
        let g = reg.read().await;
        assert!(!g.contains_key("EXPIRED1"));
        assert!(g.contains_key("ACTIVE01"));
        assert!(g.contains_key("BOUND001"));
        assert!(g.contains_key("OCCUP001"));
    }
}
