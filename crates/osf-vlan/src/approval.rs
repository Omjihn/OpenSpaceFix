//! Host peer approval state machine, host-signed roster distribution, and
//! Noise-style pairwise session establishment coordinator for `osf-vlan`.
//!
//! Security guarantee: `stun` and `lan` `IP:port` endpoints (`SealedPeerMaterial`)
//! are NEVER transmitted in `vlan_hello` or in cleartext, and are ONLY released
//! encrypted inside `VlanHsResp` / `VlanHsFin` after:
//! 1. Cryptographic authentication succeeds (passphrase HMAC + Ed25519 signature + allowlist), AND
//! 2. Peer approval is granted (mandatory manual host approval when no passphrase/allowlist
//!    is configured; optional manual host approval when strong auth is enabled).

use crate::crypto::{
    build_vlan_hello, encode_authenticated_punch, finalize_initiator_handshake,
    finalize_responder_handshake, initiate_handshake, parse_osfe_header, parse_pubkey_hex,
    pubkey_fingerprint, respond_handshake, seal_headless_osfe_frame, seal_osfe_frame,
    sign_approval_voucher_for_epoch, sign_owner_announce, sign_owner_proof, sign_vlan_roster,
    verify_approval_voucher, verify_authenticated_punch, verify_owner_announce, verify_owner_proof,
    verify_vlan_hello, verify_vlan_roster, ApprovalVoucher, EncryptionMode, NodeIdentity, OsfeKind,
    PeerCryptoSession, PendingInitiatorHandshake, PendingResponderHandshake, RoomPsk,
    RoomSecurityConfig, SealedPeerMaterial, VerifiedAuthPunch, VlanBroadcastKeyRotate, VlanHello,
    VlanHsFin, VlanHsInit, VlanHsResp, VlanOwnerAnnounce, VlanOwnerChallenge, VlanOwnerProof,
    VlanRoster, VlanSealedBridgeAnnounce,
};
use anyhow::{anyhow, bail, Result};
use osf_core::rendezvous::normalize_room_code;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Strict peer ID validator preventing MQTT wildcard (`#`, `+`, `/`) and transcript delimiter (`\0`) injection.
pub fn is_valid_peer_id(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

const HANDSHAKE_RETRY_COOLDOWN: Duration = Duration::from_secs(4);
const MAX_TRACKED_PEERS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerApprovalState {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPeerInfo {
    pub peer_id: String,
    pub name: String,
    pub pubkey_hex: String,
    pub fingerprint: String,
    pub in_allowlist: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedPeerInfo {
    pub peer_id: String,
    pub name: String,
    pub virtual_ip: std::net::Ipv4Addr,
    pub direct: bool,
    pub fingerprint: String,
    #[serde(default)]
    pub pubkey_hex: String,
}

#[derive(Debug, Clone)]
pub enum VlanControlCommand {
    /// Host approves a peer by Ed25519 public key (and optionally adds it to the room allowlist).
    ApprovePeer {
        pubkey: [u8; 32],
        add_to_allowlist: bool,
    },
    /// Host rejects/revokes a peer by Ed25519 public key, blocking endpoint & packet exchange.
    RejectPeer { pubkey: [u8; 32] },
    /// Primary host updates the ordered co-host priority list.
    SetCoHosts { co_hosts: Vec<[u8; 32]> },
    /// Live-update the active packet filter preset/port range without restarting the session.
    UpdateFilter(crate::presets::VlanFilterConfig),
    /// Live-update the local Host-to-LAN bridge configuration and re-announce to approved peers.
    UpdateBridge(crate::bridge::LanBridgeConfig),
    /// Live-update client-side opt-in split-tunnel routes accepted from trusted bridge peers.
    UpdateAcceptedBridgeRoutes(Vec<crate::bridge::AcceptedBridgeRoute>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipState {
    /// No `expected_owner_pubkey` configured (e.g., ephemeral Quick Room).
    Unbound,
    /// Waiting for `expected_owner_pubkey` (or an allowlisted co-host) to prove ownership.
    /// Zero `IP:port` endpoints or sessions are released in this state.
    AwaitingOwner { expected_owner_hex: String },
    /// Room ownership was cryptographically verified.
    Verified {
        owner_hex: String,
        verified_by_peer_id: String,
        verified_by_pk_hex: String,
    },
    /// A stranger or mismatched host occupied the room code; connection blocked with zero IP leak.
    Mismatch {
        expected_owner_hex: String,
        observed_pubkey_hex: Option<String>,
        observed_peer_id: Option<String>,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum VlanEvent {
    HostStatusChanged {
        is_host: bool,
        host_peer_id: Option<String>,
    },
    OwnershipVerified {
        owner_pubkey_hex: String,
        verified_by_peer_id: String,
        verified_by_pubkey_hex: String,
    },
    OwnershipMismatch {
        expected_owner_hex: String,
        observed_pubkey_hex: Option<String>,
        observed_peer_id: Option<String>,
        reason: String,
    },
    PeerPendingApproval(PendingPeerInfo),
    PeerApproved {
        peer_id: String,
        name: String,
        pubkey_hex: String,
        added_to_allowlist: bool,
    },
    PeerRejected {
        peer_id: String,
        #[serde(default)]
        pubkey_hex: String,
    },
    PeerAuthFailed {
        peer_id: String,
        reason: String,
    },
    PeerSessionEstablished {
        peer_id: String,
        candidates: Vec<SocketAddr>,
    },
    PeerLeft {
        peer_id: String,
    },
}

#[derive(Debug, Clone)]
pub struct OutboundSignal {
    pub target_peer: String,
    pub payload: Value,
}

#[derive(Debug, Default)]
pub struct CoordinatorActions {
    pub signals: Vec<OutboundSignal>,
    pub events: Vec<VlanEvent>,
    /// Newly approved `(peer_id, approved)` updates for `PeerTable`.
    pub approval_updates: Vec<(String, bool)>,
    /// Newly unlocked `(peer_id, candidates)` from completed E2EE handshakes.
    pub candidate_updates: Vec<(String, Vec<SocketAddr>)>,
    /// Stale `peer_id`s evicted when an authenticated peer reconnected with a new `peer_id`.
    pub removed_peers: Vec<String>,
}

impl CoordinatorActions {
    fn merge(&mut self, other: Self) {
        self.signals.extend(other.signals);
        self.events.extend(other.events);
        self.approval_updates.extend(other.approval_updates);
        self.candidate_updates.extend(other.candidate_updates);
        self.removed_peers.extend(other.removed_peers);
    }
}

struct KnownPeerState {
    name: String,
    identity_pk: [u8; 32],
    hello_nonce: [u8; 16],
    approval: PeerApprovalState,
    first_seen: Instant,
    last_hs_attempt: Option<Instant>,
    last_hs_init_rx: Option<Instant>,
    deferred_hs_init: Option<VlanHsInit>,
}

fn vlan_endpoints_digest(
    room_code: &str,
    from_peer: &str,
    to_peer: &str,
    target_hello_nonce: &[u8; 16],
    stun: Option<&str>,
    lan: Option<&str>,
    extra: &[String],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"osf-vlan-endpoints-v1\0");
    hasher.update(room_code.trim().to_ascii_uppercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(from_peer.as_bytes());
    hasher.update(b"\0");
    hasher.update(to_peer.as_bytes());
    hasher.update(b"\0");
    hasher.update(target_hello_nonce);
    hasher.update(b"\0");
    hasher.update(stun.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(lan.unwrap_or("").as_bytes());
    for e in extra {
        hasher.update(b"\0");
        hasher.update(e.as_bytes());
    }
    hasher.finalize().into()
}

pub struct RoomAccessCoordinator {
    room_code: String,
    local_peer_id: String,
    local_name: String,
    identity: NodeIdentity,
    local_hello_nonce: [u8; 16],
    local_broadcast_key: [u8; 32],
    local_broadcast_epoch: u64,
    broadcast_tx_counter: AtomicU64,
    local_roster_epoch: u64,
    peer_roster_epochs: HashMap<[u8; 32], u64>,
    seen_hello_nonces: HashMap<[u8; 32], VecDeque<[u8; 16]>>,
    seen_hs_init_nonces: HashSet<([u8; 32], [u8; 16])>,
    seen_hs_init_order: VecDeque<([u8; 32], [u8; 16])>,
    stun_addr: Option<SocketAddr>,
    lan_addr: Option<SocketAddr>,
    extra_addrs: Vec<SocketAddr>,

    psk: Option<RoomPsk>,
    headless_static_psk_enabled: bool,
    headless_session_epoch: u64,
    allowed_pubkeys: HashSet<[u8; 32]>,
    approved_pubkeys: HashSet<[u8; 32]>,
    rejected_pubkeys: HashSet<[u8; 32]>,
    primary_revoked_pubkeys: HashSet<[u8; 32]>,
    co_host_pubkeys: Vec<[u8; 32]>,
    expected_owner_pubkey: Option<[u8; 32]>,
    ownership_state: OwnershipState,
    pending_owner_challenges: HashMap<String, [u8; 16]>,
    pending_owner_challenge_sent_at: HashMap<String, Instant>,
    verified_authority_peers: HashSet<String>,
    manual_approval_required: bool,
    encryption_mode: EncryptionMode,

    is_host: bool,
    host_peer_id: Option<String>,
    pinned_host_pk: Option<[u8; 32]>,
    /// Vouchers received before `pinned_host_pk` was observed via host's `VlanHello`.
    deferred_roster: Option<VlanRoster>,

    peers: HashMap<String, KnownPeerState>,
    /// Pre-approved Ed25519 public keys from valid host/co-host vouchers.
    vouchered_pubkeys: HashSet<[u8; 32]>,
    pending_init: HashMap<String, PendingInitiatorHandshake>,
    pending_resp: HashMap<String, PendingResponderHandshake>,
    sessions: HashMap<String, PeerCryptoSession>,
    /// Local Host-to-LAN bridge config advertised to approved peers.
    local_bridge_config: crate::bridge::LanBridgeConfig,
    local_bridge_epoch: u64,
    /// Verified remote bridge advertisements keyed by `peer_id` -> `(last_epoch, routes)`.
    peer_bridge_routes: HashMap<String, (u64, Vec<crate::bridge::BridgeAdvertisedEntry>)>,
    /// Headless static-relay (`--signal ""`) replay windows keyed by `(peer_id, kind, session_epoch)`.
    headless_rx_windows: Mutex<HashMap<(String, u8, u64), crate::crypto::ReplayWindow>>,
}

impl Drop for RoomAccessCoordinator {
    fn drop(&mut self) {
        self.local_broadcast_key.zeroize();
    }
}

impl RoomAccessCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        room_code: &str,
        local_peer_id: String,
        local_name: String,
        identity: NodeIdentity,
        security: &RoomSecurityConfig,
        is_host: bool,
        host_peer_id: Option<String>,
        stun_addr: Option<SocketAddr>,
        lan_addr: Option<SocketAddr>,
    ) -> Result<Self> {
        security.validate()?;
        let normalized_room = normalize_room_code(room_code).map_err(|e| anyhow!(e))?;
        let psk = match security.passphrase.as_deref() {
            Some(pass) if !pass.trim().is_empty() => {
                Some(RoomPsk::derive(&normalized_room, pass)?)
            }
            _ => None,
        };

        let mut local_hello_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut local_hello_nonce);
        let mut local_broadcast_key = [0u8; 32];
        OsRng.fill_bytes(&mut local_broadcast_key);
        let headless_session_epoch = OsRng.next_u64();

        let allowed_pubkeys: HashSet<[u8; 32]> = security.allowed_pubkeys.iter().copied().collect();
        let approved_pubkeys: HashSet<[u8; 32]> = security.approved_pubkeys.iter().copied().collect();
        let co_host_pubkeys = security.co_host_pubkeys.clone();
        let expected_owner_pubkey = security.expected_owner_pubkey;
        let manual_approval_required = security.effective_manual_approval();

        let local_pk = identity.public_key_bytes();
        let (ownership_state, effective_is_host, pinned_host_pk) =
            if let Some(owner_pk) = expected_owner_pubkey {
                let owner_hex = hex::encode(owner_pk);
                let is_local_auth = local_pk == owner_pk || co_host_pubkeys.contains(&local_pk);
                if is_local_auth {
                    let st = OwnershipState::Verified {
                        owner_hex,
                        verified_by_peer_id: local_peer_id.clone(),
                        verified_by_pk_hex: hex::encode(local_pk),
                    };
                    let pinned = if is_host { Some(local_pk) } else { None };
                    (st, is_host, pinned)
                } else {
                    (
                        OwnershipState::AwaitingOwner {
                            expected_owner_hex: owner_hex,
                        },
                        false,
                        None,
                    )
                }
            } else {
                let pinned = if is_host { Some(local_pk) } else { None };
                (OwnershipState::Unbound, is_host, pinned)
            };

        Ok(Self {
            room_code: normalized_room,
            local_peer_id,
            local_name,
            identity,
            local_hello_nonce,
            local_broadcast_key,
            local_broadcast_epoch: 0,
            broadcast_tx_counter: AtomicU64::new(0),
            local_roster_epoch: 0,
            peer_roster_epochs: HashMap::new(),
            seen_hello_nonces: HashMap::new(),
            seen_hs_init_nonces: HashSet::new(),
            seen_hs_init_order: VecDeque::new(),
            stun_addr,
            lan_addr,
            extra_addrs: Vec::new(),
            psk,
            headless_static_psk_enabled: false,
            headless_session_epoch,
            allowed_pubkeys,
            approved_pubkeys,
            rejected_pubkeys: HashSet::new(),
            primary_revoked_pubkeys: HashSet::new(),
            co_host_pubkeys,
            expected_owner_pubkey,
            ownership_state,
            pending_owner_challenges: HashMap::new(),
            pending_owner_challenge_sent_at: HashMap::new(),
            verified_authority_peers: HashSet::new(),
            manual_approval_required,
            encryption_mode: security.encryption,
            is_host: effective_is_host,
            host_peer_id,
            pinned_host_pk,
            deferred_roster: None,
            peers: HashMap::new(),
            vouchered_pubkeys: HashSet::new(),
            pending_init: HashMap::new(),
            pending_resp: HashMap::new(),
            sessions: HashMap::new(),
            local_bridge_config: crate::bridge::LanBridgeConfig::default(),
            local_bridge_epoch: 0,
            peer_bridge_routes: HashMap::new(),
            headless_rx_windows: Mutex::new(HashMap::new()),
        })
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    /// Explicitly enables headless static-PSK mode (`--signal ""`).
    /// Mutually exclusive with allowlists, `expected_owner_pubkey`, and `manual_approval_required`.
    pub fn set_headless_static_psk_enabled(&mut self, enabled: bool) -> Result<()> {
        if enabled {
            if self.psk.is_none() {
                bail!("headless static-PSK mode requires a room passphrase");
            }
            if !self.allowed_pubkeys.is_empty()
                || self.expected_owner_pubkey.is_some()
                || !self.co_host_pubkeys.is_empty()
                || self.manual_approval_required
            {
                bail!("headless static-PSK mode cannot be combined with allowlists, owner_pubkey, co-hosts, or manual approval");
            }
        }
        self.headless_static_psk_enabled = enabled;
        Ok(())
    }

    pub fn is_headless_static_psk_enabled(&self) -> bool {
        self.headless_static_psk_enabled
    }

    pub fn headless_session_epoch(&self) -> u64 {
        self.headless_session_epoch
    }

    fn next_roster_epoch(&mut self) -> u64 {
        self.local_roster_epoch = self.local_roster_epoch.saturating_add(1);
        self.local_roster_epoch
    }

    fn rotate_local_broadcast_key(&mut self) -> Vec<OutboundSignal> {
        self.local_broadcast_key.zeroize();
        OsRng.fill_bytes(&mut self.local_broadcast_key);
        self.broadcast_tx_counter.store(0, std::sync::atomic::Ordering::Relaxed);
        self.local_broadcast_epoch = self.local_broadcast_epoch.saturating_add(1);
        let key_epoch = self.local_broadcast_epoch;
        let new_key = self.local_broadcast_key;
        let mut signals = Vec::new();
        for (pid, sess) in &self.sessions {
            if self
                .peers
                .get(pid)
                .is_some_and(|p| p.approval == PeerApprovalState::Approved)
            {
                if let Ok(msg) = sess.seal_broadcast_key_rotate(
                    &self.room_code,
                    &self.local_peer_id,
                    pid,
                    key_epoch,
                    &new_key,
                ) {
                    signals.push(OutboundSignal {
                        target_peer: pid.clone(),
                        payload: serde_json::json!({
                            "kind": "vlan_bcast_key_rotate",
                            "msg": msg,
                        }),
                    });
                }
            }
        }
        signals
    }

    pub fn is_host(&self) -> bool {
        self.is_host
    }

    pub fn is_co_host(&self) -> bool {
        self.co_host_pubkeys
            .contains(&self.identity.public_key_bytes())
    }

    pub fn can_approve_peers(&self) -> bool {
        self.is_host || self.is_co_host()
    }

    pub fn co_host_pubkeys(&self) -> &[[u8; 32]] {
        &self.co_host_pubkeys
    }

    pub fn host_peer_id(&self) -> Option<&str> {
        self.host_peer_id.as_deref()
    }

    pub fn manual_approval_required(&self) -> bool {
        self.manual_approval_required
    }

    pub fn encryption_mode(&self) -> EncryptionMode {
        self.encryption_mode
    }

    pub fn ownership_state(&self) -> &OwnershipState {
        &self.ownership_state
    }

    pub fn expected_owner_pubkey(&self) -> Option<&[u8; 32]> {
        self.expected_owner_pubkey.as_ref()
    }

    pub fn is_ownership_satisfied(&self) -> bool {
        matches!(
            self.ownership_state,
            OwnershipState::Unbound | OwnershipState::Verified { .. }
        )
    }

    pub fn is_ownership_mismatched(&self) -> bool {
        matches!(self.ownership_state, OwnershipState::Mismatch { .. })
    }

    pub fn is_local_authority(&self) -> bool {
        let local_pk = self.identity.public_key_bytes();
        self.is_trusted_authority_pk(&local_pk)
    }

    fn is_trusted_authority_pk(&self, pk: &[u8; 32]) -> bool {
        self.expected_owner_pubkey
            .is_some_and(|owner_pk| *pk == owner_pk || self.co_host_pubkeys.contains(pk))
    }

    fn is_designated_host_peer(&self, peer_id: &str) -> bool {
        self.host_peer_id.as_deref() == Some(peer_id)
    }

    pub fn pending_peers_snapshot(&self) -> Vec<PendingPeerInfo> {
        let mut list: Vec<PendingPeerInfo> = self
            .peers
            .iter()
            .filter(|(_, p)| p.approval == PeerApprovalState::Pending)
            .map(|(pid, p)| PendingPeerInfo {
                peer_id: pid.clone(),
                name: p.name.clone(),
                pubkey_hex: hex::encode(p.identity_pk),
                fingerprint: pubkey_fingerprint(&p.identity_pk),
                in_allowlist: self.allowed_pubkeys.contains(&p.identity_pk),
            })
            .collect();
        list.sort_by(|a, b| a.peer_id.cmp(&b.peer_id));
        list
    }

    pub fn has_active_session(&self, peer_id: &str) -> bool {
        self.sessions.contains_key(peer_id)
    }

    pub fn peer_identity_info(&self, peer_id: &str) -> Option<(String, String)> {
        self.peers
            .get(peer_id)
            .map(|p| (p.name.clone(), pubkey_fingerprint(&p.identity_pk)))
    }

    pub fn peer_pubkey_hex(&self, peer_id: &str) -> Option<String> {
        self.peers.get(peer_id).map(|p| hex::encode(p.identity_pk))
    }

    pub fn peer_pubkey_bytes(&self, peer_id: &str) -> Option<[u8; 32]> {
        self.peers.get(peer_id).map(|p| p.identity_pk)
    }

    /// Updates local Host-to-LAN bridge configuration and emits pairwise E2EE-sealed
    /// `vlan_bridge_announce_v2` signals filtered per peer's `allowed_peer` policy.
    pub fn set_local_bridge_config(
        &mut self,
        cfg: crate::bridge::LanBridgeConfig,
    ) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        self.local_bridge_config = cfg;
        self.local_bridge_epoch = self.local_bridge_epoch.saturating_add(1).max(1);
        let mut target_peers: Vec<(String, [u8; 32])> = self
            .sessions
            .keys()
            .filter_map(|pid| self.peers.get(pid).map(|p| (pid.clone(), p.identity_pk)))
            .collect();
        target_peers.sort_by(|a, b| a.0.cmp(&b.0));
        for (pid, pk) in target_peers {
            let routes = self.local_bridge_config.advertised_entries_for_peer(&pk);
            if let Some(sess) = self.sessions.get(&pid) {
                if let Ok(msg) = sess.seal_bridge_announce(
                    &self.room_code,
                    &self.local_peer_id,
                    &pid,
                    self.local_bridge_epoch,
                    &routes,
                ) {
                    out.signals.push(OutboundSignal {
                        target_peer: pid,
                        payload: serde_json::json!({
                            "kind": "vlan_bridge_announce_v2",
                            "msg": msg,
                        }),
                    });
                }
            }
        }
        out
    }

    fn maybe_announce_bridge_to_peer(&mut self, peer_id: &str) -> Option<OutboundSignal> {
        if !self.local_bridge_config.enabled {
            return None;
        }
        let pk = self.peers.get(peer_id)?.identity_pk;
        let routes = self.local_bridge_config.advertised_entries_for_peer(&pk);
        if routes.is_empty() {
            return None;
        }
        if self.local_bridge_epoch == 0 {
            self.local_bridge_epoch = 1;
        }
        let sess = self.sessions.get(peer_id)?;
        let msg = sess
            .seal_bridge_announce(
                &self.room_code,
                &self.local_peer_id,
                peer_id,
                self.local_bridge_epoch,
                &routes,
            )
            .ok()?;
        Some(OutboundSignal {
            target_peer: peer_id.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_bridge_announce_v2",
                "msg": msg,
            }),
        })
    }

    /// Returns verified remote bridge routes enriched with peer metadata for UI/telemetry.
    pub fn advertised_bridge_routes_snapshot(
        &self,
        peer_table: &crate::transport::PeerTable,
    ) -> Vec<crate::bridge::AdvertisedBridgeRoute> {
        let mut out = Vec::new();
        for (pid, (_, entries)) in &self.peer_bridge_routes {
            let Some(peer) = self.peers.get(pid) else {
                continue;
            };
            if peer.approval != PeerApprovalState::Approved {
                continue;
            }
            let pk_hex = hex::encode(peer.identity_pk);
            let vip = peer_table.virtual_ip_for(pid);
            for e in entries {
                out.push(crate::bridge::AdvertisedBridgeRoute {
                    bridge_peer_id: pid.clone(),
                    bridge_peer_name: peer.name.clone(),
                    bridge_pubkey_hex: pk_hex.clone(),
                    bridge_virtual_ip: vip,
                    label: e.label.clone(),
                    target_cidr: e.target_cidr,
                    protocol: e.protocol,
                    port_range: e.port_range,
                    virtual_port: e.virtual_port,
                    routable: e.routable,
                });
            }
        }
        out.sort_by(|a, b| {
            a.bridge_peer_name
                .cmp(&b.bridge_peer_name)
                .then_with(|| a.target_cidr.network.cmp(&b.target_cidr.network))
                .then_with(|| a.port_range.start.cmp(&b.port_range.start))
        });
        out
    }

    /// Resolves a client-side outbound packet destined for a non-subnet RFC1918 IP to an
    /// approved, actively-advertising bridge peer that the client explicitly accepted.
    pub fn lookup_accepted_bridge_peer(
        &self,
        peer_table: &crate::transport::PeerTable,
        accepted: &[crate::bridge::AcceptedBridgeRoute],
        dst_ip: std::net::Ipv4Addr,
        proto: crate::packet::TransportProto,
        dst_port: Option<u16>,
    ) -> Option<(String, std::net::Ipv4Addr)> {
        let dp = dst_port?;
        for acc in accepted {
            if !acc.target_cidr.contains(dst_ip) || acc.target_cidr.is_loopback_host() {
                continue;
            }
            for (pid, (_, entries)) in &self.peer_bridge_routes {
                let Some(peer) = self.peers.get(pid) else {
                    continue;
                };
                if peer.approval != PeerApprovalState::Approved
                    || !self.sessions.contains_key(pid)
                    || !crate::presets::hex_matches_pubkey(&acc.bridge_pubkey_hex, &peer.identity_pk)
                {
                    continue;
                }
                let matches_entry = entries.iter().any(|e| {
                    e.routable
                        && e.target_cidr == acc.target_cidr
                        && e.target_cidr.contains(dst_ip)
                        && e.protocol.matches(proto)
                        && e.port_range.contains(dp)
                });
                if matches_entry {
                    return Some((pid.clone(), peer_table.virtual_ip_for(pid)));
                }
            }
        }
        None
    }

    /// Returns true if an inbound packet from non-subnet `src_ip` originated from an approved
    /// bridge peer whose matching routable CIDR the client explicitly accepted.
    pub fn is_accepted_bridge_source(
        &self,
        sender_peer_id: &str,
        accepted: &[crate::bridge::AcceptedBridgeRoute],
        src_ip: std::net::Ipv4Addr,
    ) -> bool {
        let Some(peer) = self.peers.get(sender_peer_id) else {
            return false;
        };
        if peer.approval != PeerApprovalState::Approved {
            return false;
        }
        let Some((_, entries)) = self.peer_bridge_routes.get(sender_peer_id) else {
            return false;
        };
        accepted.iter().any(|acc| {
            !acc.target_cidr.is_loopback_host()
                && acc.target_cidr.contains(src_ip)
                && crate::presets::hex_matches_pubkey(&acc.bridge_pubkey_hex, &peer.identity_pk)
                && entries
                    .iter()
                    .any(|e| e.routable && e.target_cidr == acc.target_cidr)
        })
    }

    /// Returns the list of accepted split-tunnel CIDRs currently backed by an active approved peer.
    pub fn active_accepted_bridge_cidrs(
        &self,
        accepted: &[crate::bridge::AcceptedBridgeRoute],
    ) -> Vec<crate::bridge::Ipv4Cidr> {
        let mut out = Vec::new();
        for acc in accepted {
            if acc.target_cidr.is_loopback_host() {
                continue;
            }
            let backed = self.peer_bridge_routes.iter().any(|(pid, (_, entries))| {
                self.peers
                    .get(pid)
                    .is_some_and(|p| {
                        p.approval == PeerApprovalState::Approved
                            && self.sessions.contains_key(pid)
                            && crate::presets::hex_matches_pubkey(
                                &acc.bridge_pubkey_hex,
                                &p.identity_pk,
                            )
                    })
                    && entries
                        .iter()
                        .any(|e| e.routable && e.target_cidr == acc.target_cidr)
            });
            if backed && !out.contains(&acc.target_cidr) {
                out.push(acc.target_cidr);
            }
        }
        out
    }

    pub fn approved_pubkeys_snapshot(&self) -> Vec<String> {
        let mut keys: Vec<String> = self.approved_pubkeys.iter().map(hex::encode).collect();
        keys.sort();
        keys
    }

    /// Builds the initial `vlan_hello` broadcast (`target_peer = "*"`), containing
    /// ZERO `IP:port` endpoints.
    pub fn initial_actions(&self) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() {
            return out;
        }
        out.events.push(VlanEvent::HostStatusChanged {
            is_host: self.is_host,
            host_peer_id: self.host_peer_id.clone(),
        });
        out.signals.push(self.build_hello_signal("*"));
        if let Some(owner_pk) = self.expected_owner_pubkey {
            if self.is_local_authority() {
                out.signals
                    .push(self.build_owner_announce_signal("*", &owner_pk));
            }
        }
        out
    }

    /// Refreshes local NAT/LAN/IPv6 candidates after a network interface switch or NAT rebind,
    /// rotates `local_hello_nonce`, resets stale E2EE sessions and handshake timers while keeping
    /// known peer records intact (so peers' unchanged reply `hello_nonce` values are not dropped
    /// as replays), and emits fresh `initial_actions()` to re-handshake across the new path.
    pub fn refresh_local_network_endpoints(
        &mut self,
        stun_addr: Option<SocketAddr>,
        lan_addr: Option<SocketAddr>,
        extra_addrs: Vec<SocketAddr>,
    ) -> CoordinatorActions {
        self.stun_addr = stun_addr;
        self.lan_addr = lan_addr;
        self.set_extra_candidates(extra_addrs);
        OsRng.fill_bytes(&mut self.local_hello_nonce);

        self.sessions.clear();
        self.pending_init.clear();
        self.pending_resp.clear();
        self.peer_bridge_routes.clear();

        let mut out = CoordinatorActions::default();
        let mut peer_ids: Vec<String> = self.peers.keys().cloned().collect();
        peer_ids.sort();
        let psk_required = self.psk.is_some();
        for pid in peer_ids {
            if let Some(p) = self.peers.get_mut(&pid) {
                p.last_hs_attempt = None;
                p.last_hs_init_rx = None;
                p.deferred_hs_init = None;
                if psk_required && p.approval == PeerApprovalState::Approved {
                    p.approval = PeerApprovalState::Pending;
                    out.approval_updates.push((pid, false));
                }
            }
        }

        out.merge(self.initial_actions());
        out
    }

    /// Called when `osf-relay` notifies us that `peer_id` joined the room.
    /// Sends our endpoint-free `vlan_hello` directly to `peer_id`.
    pub fn on_peer_joined(&self, peer_id: &str) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() {
            return out;
        }
        if peer_id != self.local_peer_id {
            out.signals.push(self.build_hello_signal(peer_id));
            if let Some(owner_pk) = self.expected_owner_pubkey {
                if self.is_local_authority() {
                    out.signals
                        .push(self.build_owner_announce_signal(peer_id, &owner_pk));
                }
            }
        }
        out
    }

    /// Called when `osf-relay` notifies us that `peer_id` left (with optional new `host_peer_id`).
    pub fn on_peer_left(
        &mut self,
        peer_id: &str,
        new_host_peer_id: Option<&str>,
    ) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        let was_approved = self
            .peers
            .get(peer_id)
            .is_some_and(|p| p.approval == PeerApprovalState::Approved);
        let left_pk = self.peers.get(peer_id).map(|p| p.identity_pk);
        self.peers.remove(peer_id);
        self.pending_init.remove(peer_id);
        self.pending_resp.remove(peer_id);
        self.sessions.remove(peer_id);
        self.peer_bridge_routes.remove(peer_id);
        self.pending_owner_challenges.remove(peer_id);
        self.verified_authority_peers.remove(peer_id);
        if let Some(pk) = left_pk {
            self.peer_roster_epochs.remove(&pk);
        }
        out.events.push(VlanEvent::PeerLeft {
            peer_id: peer_id.to_string(),
        });

        if self.is_ownership_mismatched() {
            return out;
        }

        if let Some(nh) = new_host_peer_id {
            if self.expected_owner_pubkey.is_some() {
                if nh == self.local_peer_id && !self.is_local_authority() {
                    return self.trigger_ownership_mismatch(
                        Some(self.identity.public_key_hex()),
                        Some(self.local_peer_id.clone()),
                        "non-authority peer promoted to host in owner-bound room",
                    );
                }
                if let Some(p) = self.peers.get(nh) {
                    if !self.is_trusted_authority_pk(&p.identity_pk) {
                        let obs_pk = hex::encode(p.identity_pk);
                        return self.trigger_ownership_mismatch(
                            Some(obs_pk),
                            Some(nh.to_string()),
                            "new room host public key does not match expected room owner or co-hosts",
                        );
                    }
                }
            }
            let became_host = nh == self.local_peer_id;
            self.host_peer_id = Some(nh.to_string());
            self.is_host = became_host;
            self.pinned_host_pk = if became_host {
                Some(self.identity.public_key_bytes())
            } else {
                self.peers.get(nh).map(|p| p.identity_pk)
            };
            out.events.push(VlanEvent::HostStatusChanged {
                is_host: self.is_host,
                host_peer_id: self.host_peer_id.clone(),
            });
            if self.is_host {
                if was_approved {
                    out.signals.extend(self.rotate_local_broadcast_key());
                }
                let signals = self.build_roster_signals_for_approved();
                out.signals.extend(signals);
            }
        } else {
            if self.host_peer_id.as_deref() == Some(peer_id) {
                self.host_peer_id = None;
                self.pinned_host_pk = None;
            }
            if self.is_host && was_approved {
                out.signals.extend(self.rotate_local_broadcast_key());
                let signals = self.build_roster_signals_for_approved();
                out.signals.extend(signals);
            }
        }
        out
    }

    /// Processes a host/co-host control command (`ApprovePeer`, `RejectPeer`, or `SetCoHosts`).
    pub fn handle_command(&mut self, cmd: VlanControlCommand) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        match cmd {
            VlanControlCommand::ApprovePeer {
                pubkey,
                add_to_allowlist,
            } => {
                if !self.can_approve_peers() {
                    return out;
                }
                self.rejected_pubkeys.remove(&pubkey);
                self.approved_pubkeys.insert(pubkey);
                if add_to_allowlist {
                    self.allowed_pubkeys.insert(pubkey);
                }
                let mut matching_pids: Vec<String> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.identity_pk == pubkey)
                    .map(|(pid, _)| pid.clone())
                    .collect();
                matching_pids.sort();
                let pubkey_hex = hex::encode(pubkey);
                let psk_required = self.psk.is_some();
                for pid in matching_pids {
                    if psk_required {
                        let is_already_approved = self
                            .peers
                            .get(&pid)
                            .is_some_and(|p| p.approval == PeerApprovalState::Approved);
                        if !is_already_approved {
                            out.merge(self.start_or_flush_handshake(&pid));
                        }
                        continue;
                    }
                    let peer_name = if let Some(p) = self.peers.get_mut(&pid) {
                        p.approval = PeerApprovalState::Approved;
                        p.name.clone()
                    } else {
                        String::new()
                    };
                    out.approval_updates.push((pid.clone(), true));
                    out.events.push(VlanEvent::PeerApproved {
                        peer_id: pid.clone(),
                        name: peer_name,
                        pubkey_hex: pubkey_hex.clone(),
                        added_to_allowlist: add_to_allowlist,
                    });
                    let hs = self.start_or_flush_handshake(&pid);
                    out.merge(hs);
                }
            }
            VlanControlCommand::RejectPeer { pubkey } => {
                if !self.can_approve_peers() {
                    return out;
                }
                self.approved_pubkeys.remove(&pubkey);
                self.vouchered_pubkeys.remove(&pubkey);
                self.rejected_pubkeys.insert(pubkey);
                let mut matching_pids: Vec<String> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.identity_pk == pubkey)
                    .map(|(pid, _)| pid.clone())
                    .collect();
                matching_pids.sort();
                let pubkey_hex = hex::encode(pubkey);
                if matching_pids.is_empty() {
                    out.events.push(VlanEvent::PeerRejected {
                        peer_id: String::new(),
                        pubkey_hex,
                    });
                } else {
                    for pid in &matching_pids {
                        if let Some(p) = self.peers.get_mut(pid) {
                            p.approval = PeerApprovalState::Rejected;
                            p.deferred_hs_init = None;
                        }
                        self.pending_init.remove(pid);
                        self.pending_resp.remove(pid);
                        self.sessions.remove(pid);
                        self.peer_bridge_routes.remove(pid);
                        out.approval_updates.push((pid.clone(), false));
                        out.events.push(VlanEvent::PeerRejected {
                            peer_id: pid.clone(),
                            pubkey_hex: pubkey_hex.clone(),
                        });
                    }
                }
                if !matching_pids.is_empty() {
                    out.signals.extend(self.rotate_local_broadcast_key());
                }
                let signals = self.build_roster_signals_for_approved();
                out.signals.extend(signals);
            }
            VlanControlCommand::SetCoHosts { co_hosts } => {
                if !self.is_host {
                    return out;
                }
                for pk in &co_hosts {
                    self.rejected_pubkeys.remove(pk);
                }
                self.co_host_pubkeys = co_hosts;
                let psk_required = self.psk.is_some();
                let mut newly_approved = Vec::new();
                for (pid, p) in &mut self.peers {
                    if p.approval == PeerApprovalState::Pending
                        && self.co_host_pubkeys.contains(&p.identity_pk)
                    {
                        if psk_required {
                            newly_approved.push(pid.clone());
                        } else {
                            p.approval = PeerApprovalState::Approved;
                            out.approval_updates.push((pid.clone(), true));
                            out.events.push(VlanEvent::PeerApproved {
                                peer_id: pid.clone(),
                                name: p.name.clone(),
                                pubkey_hex: hex::encode(p.identity_pk),
                                added_to_allowlist: false,
                            });
                            newly_approved.push(pid.clone());
                        }
                    }
                }
                for pid in newly_approved {
                    out.merge(self.start_or_flush_handshake(&pid));
                }
            }
            VlanControlCommand::UpdateFilter(_)
            | VlanControlCommand::UpdateBridge(_)
            | VlanControlCommand::UpdateAcceptedBridgeRoutes(_) => {}
        }
        out
    }

    /// Handles an incoming `"type": "signal"` JSON payload from `from_peer`.
    pub fn on_signal(&mut self, from_peer: &str, payload: &Value) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if !is_valid_peer_id(from_peer)
            || from_peer == self.local_peer_id
            || self.is_ownership_mismatched()
        {
            return out;
        }
        let Some(kind) = payload.get("kind").and_then(Value::as_str) else {
            return out;
        };
        match kind {
            "vlan_hello" => {
                if let Some(hello_val) = payload.get("hello") {
                    if let Ok(hello) = serde_json::from_value::<VlanHello>(hello_val.clone()) {
                        if hello.peer_id == from_peer {
                            out.merge(self.handle_hello(hello));
                        }
                    }
                }
            }
            "vlan_owner_challenge" => {
                if let Some(val) = payload.get("challenge") {
                    if let Ok(ch) = serde_json::from_value::<VlanOwnerChallenge>(val.clone()) {
                        if ch.challenger_peer_id == from_peer {
                            out.merge(self.handle_owner_challenge(from_peer, ch));
                        }
                    }
                }
            }
            "vlan_owner_proof" => {
                if let Some(val) = payload.get("proof") {
                    if let Ok(proof) = serde_json::from_value::<VlanOwnerProof>(val.clone()) {
                        if proof.authority_peer_id == from_peer {
                            out.merge(self.handle_owner_proof(from_peer, proof));
                        }
                    }
                }
            }
            "vlan_owner_announce" => {
                if let Some(val) = payload.get("announce") {
                    if let Ok(ann) = serde_json::from_value::<VlanOwnerAnnounce>(val.clone()) {
                        if ann.authority_peer_id == from_peer {
                            out.merge(self.handle_owner_announce(from_peer, ann));
                        }
                    }
                }
            }
            "vlan_roster" => {
                if let Some(roster_val) = payload.get("roster") {
                    if let Ok(roster) = serde_json::from_value::<VlanRoster>(roster_val.clone()) {
                        if roster.host_peer_id == from_peer {
                            out.merge(self.handle_roster(roster));
                        }
                    }
                }
            }
            "vlan_bridge_announce_v2" => {
                if let Some(val) = payload.get("msg") {
                    if let Ok(msg) = serde_json::from_value::<VlanSealedBridgeAnnounce>(val.clone())
                    {
                        if msg.from_peer == from_peer {
                            if let Some(sess) = self.sessions.get(from_peer) {
                                if let Ok(routes) = sess.open_bridge_announce(
                                    &self.room_code,
                                    &self.local_peer_id,
                                    &msg,
                                ) {
                                    let prev_epoch = self
                                        .peer_bridge_routes
                                        .get(from_peer)
                                        .map(|(e, _)| *e)
                                        .unwrap_or(0);
                                    if msg.bridge_epoch > prev_epoch {
                                        if routes.is_empty() {
                                            self.peer_bridge_routes.remove(from_peer);
                                        } else {
                                            self.peer_bridge_routes.insert(
                                                from_peer.to_string(),
                                                (msg.bridge_epoch, routes),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "vlan_bcast_key_rotate" => {
                if let Some(v) = payload.get("msg") {
                    if let Ok(msg) = serde_json::from_value::<VlanBroadcastKeyRotate>(v.clone()) {
                        if msg.from_peer == from_peer {
                            if let Some(sess) = self.sessions.get(from_peer) {
                                if let Ok(new_key) = sess.open_broadcast_key_rotate(
                                    &self.room_code,
                                    &self.local_peer_id,
                                    &msg,
                                ) {
                                    let _ = sess.update_remote_broadcast_key(msg.key_epoch, new_key);
                                }
                            }
                        }
                    }
                }
            }
            "vlan_ready" => {
                if self.is_ownership_satisfied()
                    && self
                        .peers
                        .get(from_peer)
                        .is_some_and(|p| self.can_handshake_peer(p))
                    && !self.sessions.contains_key(from_peer)
                    && self.local_peer_id.as_str() < from_peer
                {
                    out.merge(self.initiate_to_peer(from_peer, true));
                }
            }
            "vlan_hs_init" => {
                if let Some(v) = payload.get("msg") {
                    if let Ok(msg) = serde_json::from_value::<VlanHsInit>(v.clone()) {
                        if msg.from_peer == from_peer {
                            out.merge(self.handle_hs_init(msg));
                        }
                    }
                }
            }
            "vlan_hs_resp" => {
                if let Some(v) = payload.get("msg") {
                    if let Ok(msg) = serde_json::from_value::<VlanHsResp>(v.clone()) {
                        if msg.from_peer == from_peer {
                            out.merge(self.handle_hs_resp(msg));
                        }
                    }
                }
            }
            "vlan_hs_fin" => {
                if let Some(v) = payload.get("msg") {
                    if let Ok(msg) = serde_json::from_value::<VlanHsFin>(v.clone()) {
                        if msg.from_peer == from_peer {
                            out.merge(self.handle_hs_fin(msg));
                        }
                    }
                }
            }
            "vlan_endpoints" if self.encryption_mode == EncryptionMode::Disabled => {
                // Legacy plaintext endpoint exchange is ONLY honored when encryption is explicitly
                // disabled, room ownership is satisfied, the sender is already approved, AND the
                // Ed25519 signature over the endpoints matches the sender's verified identity key.
                if self.is_ownership_satisfied() {
                    if let Some(peer) = self
                        .peers
                        .get(from_peer)
                        .filter(|p| p.approval == PeerApprovalState::Approved)
                    {
                        let stun_opt = payload.get("stun").and_then(Value::as_str);
                        let lan_opt = payload.get("lan").and_then(Value::as_str);
                        let extra_vec: Vec<String> = payload
                            .get("extra")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .take(crate::transport::MAX_CANDIDATE_ADDRS)
                                    .filter_map(Value::as_str)
                                    .map(ToString::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let sig_ok = (|| -> bool {
                            let Some(sig_hex) = payload.get("sig").and_then(Value::as_str) else {
                                return false;
                            };
                            let Some(tn_hex) =
                                payload.get("target_hello_nonce").and_then(Value::as_str)
                            else {
                                return false;
                            };
                            let Ok(tn_bytes) = hex::decode(tn_hex.trim()) else {
                                return false;
                            };
                            if tn_bytes.as_slice() != self.local_hello_nonce {
                                return false;
                            }
                            let Ok(sig_bytes) = hex::decode(sig_hex.trim()) else {
                                return false;
                            };
                            let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
                                return false;
                            };
                            let digest = vlan_endpoints_digest(
                                &self.room_code,
                                from_peer,
                                &self.local_peer_id,
                                &self.local_hello_nonce,
                                stun_opt,
                                lan_opt,
                                &extra_vec,
                            );
                            ed25519_dalek::VerifyingKey::from_bytes(&peer.identity_pk)
                                .ok()
                                .is_some_and(|vk| {
                                    vk.verify_strict(
                                        &digest,
                                        &ed25519_dalek::Signature::from_bytes(&sig_arr),
                                    )
                                    .is_ok()
                                })
                        })();
                        if sig_ok {
                            let mut cands = Vec::new();
                            if let Some(s) = stun_opt {
                                if let Ok(a) = s.parse::<SocketAddr>() {
                                    cands.push(a);
                                }
                            }
                            if let Some(s) = lan_opt {
                                if let Ok(a) = s.parse::<SocketAddr>() {
                                    if !cands.contains(&a) {
                                        cands.push(a);
                                    }
                                }
                            }
                            for raw in &extra_vec {
                                if cands.len() >= crate::transport::MAX_CANDIDATE_ADDRS {
                                    break;
                                }
                                if let Ok(a) = raw.parse::<SocketAddr>() {
                                    if !cands.contains(&a) {
                                        cands.push(a);
                                    }
                                }
                            }
                            if !cands.is_empty() {
                                out.candidate_updates.push((from_peer.to_string(), cands));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        out
    }

    /// Periodic tick to retry pending handshakes for approved peers without active sessions,
    /// and to retry unanswered owner verification challenges while `AwaitingOwner`.
    pub fn retry_pending_handshakes(&mut self) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() {
            return out;
        }
        if self.expected_owner_pubkey.is_some() && !self.is_ownership_satisfied() {
            let challenge_targets: Vec<String> = self
                .peers
                .iter()
                .filter(|(pid, p)| {
                    self.is_trusted_authority_pk(&p.identity_pk)
                        && self
                            .pending_owner_challenge_sent_at
                            .get(*pid)
                            .map_or(true, |t| t.elapsed() >= Duration::from_secs(3))
                })
                .map(|(pid, _)| pid.clone())
                .collect();
            for pid in challenge_targets {
                out.signals.push(self.issue_owner_challenge(&pid));
            }
            return out;
        }
        if !self.is_ownership_satisfied() {
            return out;
        }
        let targets: Vec<String> = self
            .peers
            .iter()
            .filter(|(pid, p)| {
                self.can_handshake_peer(p)
                    && !self.sessions.contains_key(*pid)
                    && self.local_peer_id.as_str() < pid.as_str()
                    && p.last_hs_attempt
                        .map_or(true, |t| t.elapsed() >= HANDSHAKE_RETRY_COOLDOWN)
            })
            .map(|(pid, _)| pid.clone())
            .collect();
        for pid in targets {
            out.merge(self.initiate_to_peer(&pid, false));
        }
        out
    }

    fn next_broadcast_counter(&self, err_msg: &str) -> Result<u64> {
        crate::crypto::checked_increment_atomic(&self.broadcast_tx_counter)
            .ok_or_else(|| anyhow!("{err_msg}"))
    }

    /// Encrypts an outbound unicast IPv4 packet into `out` as an `OSFE` frame without heap allocations
    /// on established sessions.
    pub fn seal_unicast_into(
        &self,
        target_peer_id: &str,
        ipv4_pkt: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        if !self.is_ownership_satisfied() {
            return Err(anyhow!(
                "cannot transmit packet while room ownership is unverified or mismatched"
            ));
        }
        if let Some(sess) = self.sessions.get(target_peer_id) {
            return sess.seal_unicast_into(&self.local_peer_id, ipv4_pkt, out);
        }
        // Headless static-relay mode (`--signal ""`) — strictly gated by explicit opt-in flag
        if self.headless_static_psk_enabled {
            if let Some(ref psk) = self.psk {
                let mut key = psk.derive_headless_sender_key(
                    &self.room_code,
                    &self.local_peer_id,
                    self.headless_session_epoch,
                );
                let cnt = self.next_broadcast_counter("OSFE counter overflow")?;
                let res = seal_headless_osfe_frame(
                    &key,
                    OsfeKind::HeadlessUnicast,
                    &self.local_peer_id,
                    self.headless_session_epoch,
                    cnt,
                    ipv4_pkt,
                );
                key.zeroize();
                let frame = res?;
                out.clear();
                out.extend_from_slice(&frame);
                return Ok(());
            }
        }
        Err(anyhow!(
            "no established E2EE session for peer {target_peer_id}"
        ))
    }

    /// Encrypts an outbound unicast IPv4 packet to `target_peer_id` as an `OSFE` frame.
    pub fn seal_unicast(&self, target_peer_id: &str, ipv4_pkt: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.seal_unicast_into(target_peer_id, ipv4_pkt, &mut out)?;
        Ok(out)
    }

    /// Encrypts an outbound broadcast/multicast IPv4 packet under our `local_broadcast_key`
    /// (distributed encrypted inside `HsResp`/`HsFin` exclusively to approved peers).
    pub fn seal_broadcast(&self, ipv4_pkt: &[u8]) -> Result<Vec<u8>> {
        if !self.is_ownership_satisfied() {
            return Err(anyhow!(
                "cannot transmit broadcast while room ownership is unverified or mismatched"
            ));
        }
        let has_approved = self
            .peers
            .values()
            .any(|p| p.approval == PeerApprovalState::Approved);
        if !has_approved {
            if self.headless_static_psk_enabled {
                if let Some(ref psk) = self.psk {
                    let mut key = psk.derive_headless_sender_key(
                        &self.room_code,
                        &self.local_peer_id,
                        self.headless_session_epoch,
                    );
                    let cnt = self.next_broadcast_counter("OSFE broadcast counter overflow")?;
                    let res = seal_headless_osfe_frame(
                        &key,
                        OsfeKind::HeadlessBroadcast,
                        &self.local_peer_id,
                        self.headless_session_epoch,
                        cnt,
                        ipv4_pkt,
                    );
                    key.zeroize();
                    return res;
                }
            }
            return Err(anyhow!("no approved peers available for broadcast"));
        }
        let cnt = self.next_broadcast_counter("OSFE broadcast counter overflow")?;
        seal_osfe_frame(
            &self.local_broadcast_key,
            OsfeKind::Broadcast,
            &self.local_peer_id,
            cnt,
            ipv4_pkt,
        )
    }

    /// Authenticates and decrypts an incoming `OSFE` frame in place into `out`.
    /// Returns `(sender_peer_id, frame_kind)`.
    pub fn open_osfe_into<'a>(
        &self,
        osfe_bytes: &'a [u8],
        out: &mut Vec<u8>,
    ) -> Result<(&'a str, OsfeKind)> {
        let hdr =
            parse_osfe_header(osfe_bytes).ok_or_else(|| anyhow!("malformed OSFE frame header"))?;
        if hdr.sender_peer_id == self.local_peer_id {
            return Err(anyhow!("ignoring loopback OSFE frame"));
        }
        if let Some(peer) = self.peers.get(hdr.sender_peer_id) {
            if peer.approval != PeerApprovalState::Approved {
                return Err(anyhow!(
                    "dropping OSFE packet from unapproved peer {}",
                    hdr.sender_peer_id
                ));
            }
        }
        if let Some(sess) = self.sessions.get(hdr.sender_peer_id) {
            sess.open_incoming_into(&hdr, out)?;
            return Ok((hdr.sender_peer_id, hdr.kind));
        }
        // Headless static-relay PSK mode — strictly gated by explicit opt-in flag
        if self.headless_static_psk_enabled && hdr.kind.is_headless() {
            if let (Some(ref psk), Some(session_epoch)) = (&self.psk, hdr.session_epoch) {
                const MAX_HEADLESS_RX_WINDOWS: usize = 256;
                let mut key = psk.derive_headless_sender_key(
                    &self.room_code,
                    hdr.sender_peer_id,
                    session_epoch,
                );
                let map_key = (hdr.sender_peer_id.to_string(), hdr.kind as u8, session_epoch);
                let mut windows = self.headless_rx_windows.lock().unwrap();
                let res = if let Some(win) = windows.get_mut(&map_key) {
                    crate::crypto::open_osfe_frame(&key, &hdr, win)
                } else {
                    // Verify AEAD before inserting a replay window so unauthenticated
                    // packets cannot exhaust memory by allocating map entries.
                    let mut tmp_win = crate::crypto::ReplayWindow::default();
                    let r = crate::crypto::open_osfe_frame(&key, &hdr, &mut tmp_win);
                    if r.is_ok() {
                        if windows.len() >= MAX_HEADLESS_RX_WINDOWS {
                            if let Some(evict_key) = windows.keys().next().cloned() {
                                windows.remove(&evict_key);
                            }
                        }
                        windows.insert(map_key, tmp_win);
                    }
                    r
                };
                drop(windows);
                key.zeroize();
                let pt = res?;
                out.clear();
                out.extend_from_slice(&pt);
                return Ok((hdr.sender_peer_id, hdr.kind));
            }
        }
        Err(anyhow!(
            "no active E2EE session for sender {}",
            hdr.sender_peer_id
        ))
    }

    /// Returns peer IDs of all approved peers with active pairwise E2EE sessions.
    pub fn approved_session_peer_ids(&self) -> Vec<String> {
        self.sessions
            .keys()
            .filter(|pid| {
                self.peers
                    .get(*pid)
                    .is_some_and(|p| p.approval == PeerApprovalState::Approved)
            })
            .cloned()
            .collect()
    }

    /// Authenticates and decrypts an incoming `OSFE` frame. Returns `(sender_peer_id, ipv4_bytes)`.
    pub fn open_osfe<'a>(&self, osfe_bytes: &'a [u8]) -> Result<(&'a str, Vec<u8>)> {
        let mut out = Vec::new();
        let (sender, _) = self.open_osfe_into(osfe_bytes, &mut out)?;
        Ok((sender, out))
    }

    /// Builds an authenticated `OSFPv2` NAT-punching probe with a specific challenge for `target_peer_id`.
    pub fn encode_punch_with_challenge(
        &self,
        target_peer_id: &str,
        is_ack: bool,
        challenge: u64,
    ) -> Option<Vec<u8>> {
        if !self.is_ownership_satisfied() {
            return None;
        }
        let sess = self.sessions.get(target_peer_id)?;
        let counter = sess.next_punch_counter()?;
        encode_authenticated_punch(
            sess.punch_key(),
            &self.room_code,
            is_ack,
            &self.local_peer_id,
            target_peer_id,
            counter,
            challenge,
        )
    }

    /// Issues an authenticated `OSFPv2` Ping carrying a path-validation challenge bound to `addr`.
    pub fn issue_punch_ping_for_addr(
        &self,
        target_peer_id: &str,
        addr: SocketAddr,
    ) -> Option<Vec<u8>> {
        if !self.is_ownership_satisfied() {
            return None;
        }
        let sess = self.sessions.get(target_peer_id)?;
        let challenge = sess.issue_path_challenge_for(addr);
        let counter = sess.next_punch_counter()?;
        encode_authenticated_punch(
            sess.punch_key(),
            &self.room_code,
            false,
            &self.local_peer_id,
            target_peer_id,
            counter,
            challenge,
        )
    }

    /// Verifies and consumes a pending path-validation challenge echoed in an `OSFPv2` Ack from `addr`.
    pub fn verify_punch_ack_for_addr(
        &self,
        sender_peer_id: &str,
        addr: SocketAddr,
        challenge: u64,
    ) -> bool {
        self.sessions
            .get(sender_peer_id)
            .is_some_and(|sess| sess.consume_path_challenge(addr, challenge))
    }

    /// Builds an authenticated `OSFPv2` NAT-punching probe for `target_peer_id`.
    pub fn encode_punch_for_peer(&self, target_peer_id: &str, is_ack: bool) -> Option<Vec<u8>> {
        let challenge = if is_ack { 0 } else { OsRng.next_u64() };
        self.encode_punch_with_challenge(target_peer_id, is_ack, challenge)
    }

    /// Returns this node's session `hello_nonce` (used to sign `bye` messages on MQTT).
    pub fn local_hello_nonce(&self) -> [u8; 16] {
        self.local_hello_nonce
    }

    /// Verifies an incoming MQTT `bye` against the peer's verified Ed25519 identity key
    /// and session `hello_nonce` so spoofed/unauthenticated `bye` messages cannot evict peers.
    pub fn verify_peer_mqtt_bye(
        &self,
        peer_id: &str,
        identity_pk_hex: Option<&str>,
        bye_nonce_hex: Option<&str>,
        bye_sig_hex: Option<&str>,
    ) -> bool {
        let Some(peer) = self.peers.get(peer_id) else {
            return false;
        };
        let (Some(pk_hex), Some(nonce_hex), Some(sig_hex)) =
            (identity_pk_hex, bye_nonce_hex, bye_sig_hex)
        else {
            return false;
        };
        let Ok((vpk, vnonce)) = osf_core::mqtt_crypto::verify_mqtt_bye(
            &self.room_code,
            peer_id,
            pk_hex,
            nonce_hex,
            sig_hex,
        ) else {
            return false;
        };
        vpk == peer.identity_pk && vnonce == peer.hello_nonce
    }

    /// Verifies an incoming `OSFPv2` NAT-punching probe against the sender's established session
    /// and enforces monotonic replay protection.
    pub fn verify_incoming_punch(&self, data: &[u8]) -> Option<VerifiedAuthPunch> {
        let (_, sender, _, _, _, _) = crate::crypto::parse_authenticated_punch_header(data)?;
        if sender == self.local_peer_id {
            return None;
        }
        let peer = self.peers.get(sender)?;
        if peer.approval != PeerApprovalState::Approved {
            return None;
        }
        let sess = self.sessions.get(sender)?;
        let verified = verify_authenticated_punch(
            sess.punch_key(),
            &self.room_code,
            &self.local_peer_id,
            data,
        )?;
        if !sess.check_and_mark_punch_replay(verified.counter) {
            return None;
        }
        Some(verified)
    }

    // ------------------------------------------------------------------------
    // Internal Signaling & Handshake Helpers
    // ------------------------------------------------------------------------

    fn build_hello_signal(&self, target_peer: &str) -> OutboundSignal {
        let hello = build_vlan_hello(
            &self.room_code,
            &self.local_peer_id,
            &self.local_name,
            &self.identity,
            &self.local_hello_nonce,
            self.psk.as_ref(),
        );
        OutboundSignal {
            target_peer: target_peer.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_hello",
                "hello": hello,
            }),
        }
    }

    pub fn set_extra_candidates(&mut self, addrs: Vec<SocketAddr>) {
        self.extra_addrs.clear();
        for addr in addrs {
            if self.extra_addrs.len() >= crate::transport::MAX_CANDIDATE_ADDRS {
                break;
            }
            if crate::transport::is_valid_peer_candidate(addr) && !self.extra_addrs.contains(&addr)
            {
                self.extra_addrs.push(addr);
            }
        }
    }

    fn local_sealed_material(&self) -> SealedPeerMaterial {
        SealedPeerMaterial::from_local_with_extra(
            self.stun_addr,
            self.lan_addr,
            &self.extra_addrs,
            &self.local_broadcast_key,
        )
    }

    fn build_owner_announce_signal(&self, target_peer: &str, owner_pk: &[u8; 32]) -> OutboundSignal {
        let mut announce_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut announce_nonce);
        let ann = sign_owner_announce(
            &self.room_code,
            &self.local_peer_id,
            &self.identity,
            owner_pk,
            &announce_nonce,
        );
        OutboundSignal {
            target_peer: target_peer.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_owner_announce",
                "announce": ann,
            }),
        }
    }

    fn issue_owner_challenge(&mut self, target_peer: &str) -> OutboundSignal {
        let mut challenge_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut challenge_nonce);
        self.pending_owner_challenges
            .insert(target_peer.to_string(), challenge_nonce);
        self.pending_owner_challenge_sent_at
            .insert(target_peer.to_string(), Instant::now());
        let ch = VlanOwnerChallenge {
            room_code: self.room_code.clone(),
            challenger_peer_id: self.local_peer_id.clone(),
            target_peer_id: target_peer.to_string(),
            challenge_nonce: hex::encode(challenge_nonce),
        };
        OutboundSignal {
            target_peer: target_peer.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_owner_challenge",
                "challenge": ch,
            }),
        }
    }

    fn trigger_ownership_mismatch(
        &mut self,
        observed_pubkey_hex: Option<String>,
        observed_peer_id: Option<String>,
        reason: impl Into<String>,
    ) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() {
            return out;
        }
        let reason = reason.into();
        let expected_owner_hex = self
            .expected_owner_pubkey
            .map(hex::encode)
            .unwrap_or_default();
        self.ownership_state = OwnershipState::Mismatch {
            expected_owner_hex: expected_owner_hex.clone(),
            observed_pubkey_hex: observed_pubkey_hex.clone(),
            observed_peer_id: observed_peer_id.clone(),
            reason: reason.clone(),
        };
        self.sessions.clear();
        self.pending_init.clear();
        self.pending_resp.clear();
        self.pending_owner_challenges.clear();
        self.deferred_roster = None;
        for (pid, p) in &mut self.peers {
            p.deferred_hs_init = None;
            p.approval = PeerApprovalState::Rejected;
            out.approval_updates.push((pid.clone(), false));
        }
        out.events.push(VlanEvent::OwnershipMismatch {
            expected_owner_hex,
            observed_pubkey_hex,
            observed_peer_id,
            reason,
        });
        out
    }

    fn handle_owner_challenge(
        &self,
        from_peer: &str,
        ch: VlanOwnerChallenge,
    ) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if ch.room_code != self.room_code
            || ch.challenger_peer_id != from_peer
            || ch.target_peer_id != self.local_peer_id
        {
            return out;
        }
        let Ok(nonce_vec) = hex::decode(ch.challenge_nonce.trim()) else {
            return out;
        };
        if nonce_vec.len() != 16 {
            return out;
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nonce_vec);

        let owner_pk_to_claim = if let Some(expected_owner) = self.expected_owner_pubkey {
            if !self.is_local_authority() {
                return out;
            }
            expected_owner
        } else if self.is_host {
            // An unbound/Quick Room host responds with its own key so a Permanent Room
            // reconnecter immediately detects a stranger holding the code.
            self.identity.public_key_bytes()
        } else {
            return out;
        };

        let proof = sign_owner_proof(
            &self.room_code,
            &self.local_peer_id,
            &self.identity,
            from_peer,
            &nonce,
            &owner_pk_to_claim,
        );
        out.signals.push(OutboundSignal {
            target_peer: from_peer.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_owner_proof",
                "proof": proof,
            }),
        });
        out
    }

    fn handle_owner_proof(&mut self, from_peer: &str, proof: VlanOwnerProof) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() || proof.authority_peer_id != from_peer {
            return out;
        }
        let Some(expected_owner) = self.expected_owner_pubkey else {
            return out;
        };
        let Some(&expected_nonce) = self.pending_owner_challenges.get(from_peer) else {
            return out;
        };
        let nonce_matches = hex::decode(proof.challenge_nonce.trim())
            .is_ok_and(|bytes| bytes.as_slice() == expected_nonce);
        if !nonce_matches {
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: from_peer.to_string(),
                reason: "stale or mismatched challenge nonce on vlan_owner_proof".to_string(),
            });
            return out;
        }

        let (authority_pk, claimed_owner_pk) = match verify_owner_proof(
            &self.room_code,
            &self.local_peer_id,
            &expected_nonce,
            &proof,
        ) {
            Ok(res) => res,
            Err(err) => {
                // Do not consume pending challenge or latch permanent room mismatch from an unverified/forged proof.
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer.to_string(),
                    reason: format!("invalid owner challenge proof: {err}"),
                });
                return out;
            }
        };

        self.pending_owner_challenges.remove(from_peer);
        self.pending_owner_challenge_sent_at.remove(from_peer);

        if let Some(known) = self.peers.get(from_peer) {
            if known.identity_pk != authority_pk {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer.to_string(),
                    reason: "owner proof public key does not match peer hello key".to_string(),
                });
                return out;
            }
        }

        if claimed_owner_pk != expected_owner || !self.is_trusted_authority_pk(&authority_pk) {
            if self.is_designated_host_peer(from_peer) {
                return self.trigger_ownership_mismatch(
                    Some(hex::encode(claimed_owner_pk)),
                    Some(from_peer.to_string()),
                    "remote host public key does not match expected Permanent Room owner",
                );
            }
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: from_peer.to_string(),
                reason: "ignored owner proof from non-authority peer".to_string(),
            });
            return out;
        }

        let was_satisfied = self.is_ownership_satisfied();
        self.verified_authority_peers.insert(from_peer.to_string());
        let owner_hex = hex::encode(expected_owner);
        let authority_pk_hex = hex::encode(authority_pk);

        if !was_satisfied {
            self.ownership_state = OwnershipState::Verified {
                owner_hex: owner_hex.clone(),
                verified_by_peer_id: from_peer.to_string(),
                verified_by_pk_hex: authority_pk_hex.clone(),
            };
            if !self.is_local_authority()
                && (self.host_peer_id.is_none()
                    || self.host_peer_id.as_deref() == Some(from_peer))
            {
                self.host_peer_id = Some(from_peer.to_string());
                self.pinned_host_pk = Some(authority_pk);
            }
            out.events.push(VlanEvent::OwnershipVerified {
                owner_pubkey_hex: owner_hex,
                verified_by_peer_id: from_peer.to_string(),
                verified_by_pubkey_hex: authority_pk_hex,
            });
        }

        if let Some(roster) = self.deferred_roster.take() {
            out.merge(self.handle_roster(roster));
        }

        let has_allowlist = !self.allowed_pubkeys.is_empty();
        let mut peer_ids: Vec<String> = self.peers.keys().cloned().collect();
        peer_ids.sort();
        let mut to_flush = Vec::new();
        for pid in peer_ids {
            let Some(p) = self.peers.get_mut(&pid) else {
                continue;
            };
            let pk = p.identity_pk;
            if p.approval == PeerApprovalState::Rejected || self.rejected_pubkeys.contains(&pk) {
                continue;
            }
            let is_auth = self.expected_owner_pubkey == Some(pk)
                || self.co_host_pubkeys.contains(&pk);
            let in_allowlist = !has_allowlist || self.allowed_pubkeys.contains(&pk) || is_auth;
            let approved_key = self.approved_pubkeys.contains(&pk);
            let vouchered = self.vouchered_pubkeys.contains(&pk);

            if p.approval == PeerApprovalState::Pending
                && ((!self.manual_approval_required && in_allowlist)
                    || approved_key
                    || vouchered
                    || is_auth)
            {
                if self.psk.is_some() {
                    // Defer Approved transition & PeerApproved event until SPAKE2 succeeds.
                    to_flush.push(pid);
                } else {
                    p.approval = PeerApprovalState::Approved;
                    let pname = p.name.clone();
                    out.approval_updates.push((pid.clone(), true));
                    out.events.push(VlanEvent::PeerApproved {
                        peer_id: pid.clone(),
                        name: pname,
                        pubkey_hex: hex::encode(pk),
                        added_to_allowlist: false,
                    });
                    to_flush.push(pid);
                }
            } else if p.approval == PeerApprovalState::Approved {
                to_flush.push(pid);
            }
        }
        for pid in to_flush {
            out.merge(self.start_or_flush_handshake(&pid));
        }
        out
    }

    fn handle_owner_announce(
        &mut self,
        from_peer: &str,
        ann: VlanOwnerAnnounce,
    ) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() || ann.authority_peer_id != from_peer {
            return out;
        }
        let Some(expected_owner) = self.expected_owner_pubkey else {
            return out;
        };
        let (authority_pk, announced_owner_pk) = match verify_owner_announce(&self.room_code, &ann) {
            Ok(res) => res,
            Err(err) => {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer.to_string(),
                    reason: format!("invalid owner announce: {err}"),
                });
                return out;
            }
        };
        if announced_owner_pk != expected_owner || !self.is_trusted_authority_pk(&authority_pk) {
            if self.is_local_authority()
                || self.is_ownership_satisfied()
                || !self.is_designated_host_peer(from_peer)
            {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer.to_string(),
                    reason: "ignored peer announcement claiming a different room owner".to_string(),
                });
                return out;
            }
            return self.trigger_ownership_mismatch(
                Some(hex::encode(announced_owner_pk)),
                Some(from_peer.to_string()),
                "peer announced a different room owner public key",
            );
        }
        if !self.is_local_authority()
            && !self.verified_authority_peers.contains(from_peer)
            && !self.pending_owner_challenges.contains_key(from_peer)
        {
            out.signals.push(self.issue_owner_challenge(from_peer));
        }
        out
    }

    fn handle_hello(&mut self, hello: VlanHello) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() || !is_valid_peer_id(&hello.peer_id) {
            return out;
        }
        if !self.peers.contains_key(&hello.peer_id) && self.peers.len() >= MAX_TRACKED_PEERS {
            // Evict the oldest unapproved Pending peer (with no active session or authority role)
            // so spoofing floods cannot starve legitimate peers from joining.
            let evict_pid = self
                .peers
                .iter()
                .filter(|(pid, p)| {
                    p.approval == PeerApprovalState::Pending
                        && !self.sessions.contains_key(*pid)
                        && self.host_peer_id.as_deref() != Some(pid.as_str())
                        && !self.is_trusted_authority_pk(&p.identity_pk)
                })
                .min_by_key(|(_, p)| p.first_seen)
                .map(|(pid, _)| pid.clone());
            let Some(evict_id) = evict_pid else {
                return out;
            };
            self.peers.remove(&evict_id);
            self.pending_init.remove(&evict_id);
            self.pending_resp.remove(&evict_id);
            self.pending_owner_challenges.remove(&evict_id);
            self.pending_owner_challenge_sent_at.remove(&evict_id);
            out.removed_peers.push(evict_id);
        }

        let (peer_pk, peer_nonce) = match verify_vlan_hello(&self.room_code, &hello, self.psk.as_ref())
        {
            Ok(res) => res,
            Err(err) => {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: hello.peer_id,
                    reason: err.to_string(),
                });
                return out;
            }
        };

        // Replay protection: drop previously seen hello_nonce values per sender identity key.
        {
            const MAX_SEEN_HELLO_KEYS: usize = 512;
            const MAX_SEEN_HELLO_NONCES_PER_KEY: usize = 32;
            let is_existing_same_peer = self
                .peers
                .get(&hello.peer_id)
                .is_some_and(|p| p.identity_pk == peer_pk && p.hello_nonce == peer_nonce);
            if !is_existing_same_peer {
                if self.seen_hello_nonces.len() >= MAX_SEEN_HELLO_KEYS
                    && !self.seen_hello_nonces.contains_key(&peer_pk)
                {
                    if let Some(evict_k) = self.seen_hello_nonces.keys().next().copied() {
                        self.seen_hello_nonces.remove(&evict_k);
                    }
                }
                let q = self.seen_hello_nonces.entry(peer_pk).or_default();
                if q.contains(&peer_nonce) {
                    out.events.push(VlanEvent::PeerAuthFailed {
                        peer_id: hello.peer_id,
                        reason: "replayed vlan_hello nonce".to_string(),
                    });
                    return out;
                }
                if q.len() >= MAX_SEEN_HELLO_NONCES_PER_KEY {
                    q.pop_front();
                }
                q.push_back(peer_nonce);
            }
        }

        let has_allowlist = !self.allowed_pubkeys.is_empty();
        let is_expected_owner = self.expected_owner_pubkey == Some(peer_pk);
        let is_designated_co_host = self.co_host_pubkeys.contains(&peer_pk);
        let in_allowlist = !has_allowlist
            || self.allowed_pubkeys.contains(&peer_pk)
            || is_designated_co_host
            || is_expected_owner;

        // If manual approval is OFF (allowed only when strong auth is configured), reject
        // peers not in the configured Ed25519 allowlist immediately.
        if !self.manual_approval_required && !in_allowlist {
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: hello.peer_id,
                reason: "peer Ed25519 public key is not in room allowlist".to_string(),
            });
            return out;
        }

        // Pin host's public key when the designated room host announces itself
        if !self.is_host && self.host_peer_id.as_deref() == Some(hello.peer_id.as_str()) {
            if self.expected_owner_pubkey.is_some() && !self.is_trusted_authority_pk(&peer_pk) {
                return self.trigger_ownership_mismatch(
                    Some(hex::encode(peer_pk)),
                    Some(hello.peer_id),
                    "designated room host public key does not match expected room owner or co-hosts",
                );
            }
            if has_allowlist && !in_allowlist {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: hello.peer_id,
                    reason: "designated room host public key is not in local allowlist".to_string(),
                });
                return out;
            }
            if self.pinned_host_pk.is_none() {
                self.pinned_host_pk = Some(peer_pk);
            } else if self.pinned_host_pk != Some(peer_pk) {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: hello.peer_id,
                    reason: "host Ed25519 identity key changed unexpectedly".to_string(),
                });
                return out;
            }
        }

        let is_rejected_key = self.rejected_pubkeys.contains(&peer_pk);
        let is_approved_key = self.approved_pubkeys.contains(&peer_pk);
        let vouchered = self.vouchered_pubkeys.contains(&peer_pk);
        let awaiting_owner = self.expected_owner_pubkey.is_some() && !self.is_ownership_satisfied();

        // If an authenticated (non-rejected) peer abruptly switched networks without sending `bye`
        // and reconnected under a new ephemeral `peer_id` with the same Ed25519 key, evict the
        // superseded `peer_id` immediately when no PSK is configured. With SPAKE2 PSK mode, defer
        // eviction until the new `peer_id` proves knowledge of the passphrase in HsResp/HsFin so a
        // wrong-passphrase hello cannot kick an active authenticated session.
        if !is_rejected_key && self.psk.is_none() {
            self.evict_superseded_peers(&hello.peer_id, peer_pk, &mut out);
        }

        // Whenever a room passphrase (PSK) is configured, NEVER mark a peer Approved on
        // `vlan_hello` — defer approval, roster/voucher emission, and `PeerApproved` events
        // until SPAKE2 succeeds in `handle_hs_resp` / `handle_hs_fin`.
        let psk_required = self.psk.is_some();
        let auto_approve_hello = !self.manual_approval_required && in_allowlist && !psk_required;
        let nonce_changed = self
            .peers
            .get(&hello.peer_id)
            .is_some_and(|p| p.hello_nonce != peer_nonce);

        let initial_approval = if let Some(existing) = self.peers.get(&hello.peer_id) {
            if existing.identity_pk != peer_pk {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: hello.peer_id,
                    reason: "peer Ed25519 public key changed mid-session".to_string(),
                });
                return out;
            }
            if is_rejected_key || existing.approval == PeerApprovalState::Rejected {
                PeerApprovalState::Rejected
            } else if awaiting_owner {
                PeerApprovalState::Pending
            } else if psk_required {
                if nonce_changed {
                    PeerApprovalState::Pending
                } else {
                    existing.approval
                }
            } else if (is_approved_key
                || vouchered
                || is_designated_co_host
                || is_expected_owner
                || auto_approve_hello)
                && existing.approval == PeerApprovalState::Pending
            {
                PeerApprovalState::Approved
            } else {
                existing.approval
            }
        } else if is_rejected_key {
            PeerApprovalState::Rejected
        } else if awaiting_owner || psk_required {
            PeerApprovalState::Pending
        } else if auto_approve_hello {
            PeerApprovalState::Approved
        } else if is_approved_key || vouchered || is_designated_co_host || is_expected_owner {
            PeerApprovalState::Approved
        } else {
            PeerApprovalState::Pending
        };

        let is_new_peer = !self.peers.contains_key(&hello.peer_id);

        let peer_id = hello.peer_id.clone();
        let peer_name = hello.name.clone();
        let entry = self
            .peers
            .entry(peer_id.clone())
            .or_insert_with(|| KnownPeerState {
                name: peer_name.clone(),
                identity_pk: peer_pk,
                hello_nonce: peer_nonce,
                approval: initial_approval,
                first_seen: Instant::now(),
                last_hs_attempt: None,
                last_hs_init_rx: None,
                deferred_hs_init: None,
            });
        entry.name = peer_name.clone();
        entry.hello_nonce = peer_nonce;
        entry.approval = initial_approval;
        if nonce_changed {
            entry.deferred_hs_init = None;
            entry.last_hs_attempt = None;
            entry.last_hs_init_rx = None;
        }

        if nonce_changed {
            // Peer restarted its session with a fresh nonce; clear stale session state
            self.sessions.remove(&peer_id);
            self.pending_init.remove(&peer_id);
            self.pending_resp.remove(&peer_id);
            self.pending_owner_challenges.remove(&peer_id);
            self.verified_authority_peers.remove(&peer_id);
            self.peer_roster_epochs.remove(&peer_pk);
        }

        // Reply with our own endpoint-free hello when we first discover a non-rejected peer or
        // when it restarts with a fresh `hello_nonce` so both sides always hold current nonces.
        if (is_new_peer || nonce_changed) && initial_approval != PeerApprovalState::Rejected {
            out.signals.push(self.build_hello_signal(&peer_id));
            if let Some(owner_pk) = self.expected_owner_pubkey {
                if self.is_local_authority() {
                    out.signals
                        .push(self.build_owner_announce_signal(&peer_id, &owner_pk));
                }
            }
        }

        if awaiting_owner
            && (self.is_designated_host_peer(&peer_id) || self.is_trusted_authority_pk(&peer_pk))
            && (is_new_peer || nonce_changed || !self.pending_owner_challenges.contains_key(&peer_id))
        {
            out.signals.push(self.issue_owner_challenge(&peer_id));
        }

        // If we just pinned the host's public key and had a deferred roster from the host, process it now
        if self.is_ownership_satisfied()
            && !self.is_host
            && self.host_peer_id.as_deref() == Some(peer_id.as_str())
        {
            if let Some(roster) = self.deferred_roster.take() {
                out.merge(self.handle_roster(roster));
            }
        }

        if awaiting_owner {
            out.approval_updates.push((peer_id, false));
            return out;
        }

        match self.peers.get(&peer_id).map(|p| p.approval) {
            Some(PeerApprovalState::Approved) => {
                out.approval_updates.push((peer_id.clone(), true));
                if is_new_peer {
                    out.events.push(VlanEvent::PeerApproved {
                        peer_id: peer_id.clone(),
                        name: peer_name,
                        pubkey_hex: hex::encode(peer_pk),
                        added_to_allowlist: false,
                    });
                }
                out.merge(self.start_or_flush_handshake(&peer_id));
            }
            Some(PeerApprovalState::Pending) => {
                out.approval_updates.push((peer_id.clone(), false));
                if self.is_psk_handshake_eligible(&peer_pk) {
                    out.merge(self.start_or_flush_handshake(&peer_id));
                } else if self.can_approve_peers() && is_new_peer {
                    out.events.push(VlanEvent::PeerPendingApproval(PendingPeerInfo {
                        peer_id,
                        name: peer_name,
                        pubkey_hex: hex::encode(peer_pk),
                        fingerprint: pubkey_fingerprint(&peer_pk),
                        in_allowlist,
                    }));
                }
            }
            Some(PeerApprovalState::Rejected) | None => {
                out.approval_updates.push((peer_id, false));
            }
        }

        out
    }

    fn evict_superseded_peers(
        &mut self,
        new_peer_id: &str,
        peer_pk: [u8; 32],
        out: &mut CoordinatorActions,
    ) {
        let mut superseded: Vec<String> = self
            .peers
            .iter()
            .filter(|(old_pid, p)| old_pid.as_str() != new_peer_id && p.identity_pk == peer_pk)
            .map(|(old_pid, _)| old_pid.clone())
            .collect();
        superseded.sort();
        let evicted_any = !superseded.is_empty();
        for old_pid in superseded {
            self.peers.remove(&old_pid);
            self.sessions.remove(&old_pid);
            self.peer_bridge_routes.remove(&old_pid);
            self.pending_init.remove(&old_pid);
            self.pending_resp.remove(&old_pid);
            self.pending_owner_challenges.remove(&old_pid);
            self.verified_authority_peers.remove(&old_pid);
            if self.host_peer_id.as_deref() == Some(old_pid.as_str()) {
                self.host_peer_id = Some(new_peer_id.to_string());
            }
            out.removed_peers.push(old_pid.clone());
            out.events.push(VlanEvent::PeerLeft { peer_id: old_pid });
        }
        if evicted_any {
            self.peer_roster_epochs.remove(&peer_pk);
        }
    }

    fn build_roster_signals_for_approved(&mut self) -> Vec<OutboundSignal> {
        if !self.can_approve_peers() {
            return Vec::new();
        }
        let roster_epoch = self.next_roster_epoch();
        let host_nonce = self.local_hello_nonce;
        let mut vouchers: Vec<ApprovalVoucher> = Vec::new();
        vouchers.push(sign_approval_voucher_for_epoch(
            &self.room_code,
            &self.local_peer_id,
            &self.identity,
            &host_nonce,
            &self.local_peer_id,
            &self.identity.public_key_bytes(),
            roster_epoch,
        ));
        let mut approved_targets = Vec::new();
        for (pid, p) in &self.peers {
            if p.approval == PeerApprovalState::Approved {
                approved_targets.push(pid.clone());
                vouchers.push(sign_approval_voucher_for_epoch(
                    &self.room_code,
                    &self.local_peer_id,
                    &self.identity,
                    &host_nonce,
                    pid,
                    &p.identity_pk,
                    roster_epoch,
                ));
            }
        }
        let roster = sign_vlan_roster(
            &self.room_code,
            &self.local_peer_id,
            &self.identity,
            &host_nonce,
            roster_epoch,
            vouchers,
        );
        let payload = serde_json::json!({
            "kind": "vlan_roster",
            "roster": roster,
        });
        approved_targets
            .into_iter()
            .map(|target_peer| OutboundSignal {
                target_peer,
                payload: payload.clone(),
            })
            .collect()
    }

    fn store_verified_deferred_roster(&mut self, roster: VlanRoster) -> Result<(), String> {
        let spk = parse_pubkey_hex(&roster.host_identity_pk)
            .map_err(|e| format!("invalid deferred roster host_identity_pk: {e}"))?;
        if self.expected_owner_pubkey.is_some() && !self.is_trusted_authority_pk(&spk) {
            return Err("deferred roster signer is not a trusted room authority".to_string());
        }
        if let Some(pinned) = self.pinned_host_pk {
            if pinned != spk {
                return Err("deferred roster signer does not match pinned host key".to_string());
            }
        }
        verify_vlan_roster(&self.room_code, &spk, None, &roster)
            .map_err(|e| format!("invalid deferred roster signature: {e}"))?;

        if let Some(ref prev) = self.deferred_roster {
            let same_session = prev
                .host_identity_pk
                .eq_ignore_ascii_case(&roster.host_identity_pk)
                && prev
                    .host_hello_nonce
                    .eq_ignore_ascii_case(&roster.host_hello_nonce);
            if same_session && roster.roster_epoch <= prev.roster_epoch {
                return Ok(());
            }
        }
        self.deferred_roster = Some(roster);
        Ok(())
    }

    fn handle_roster(&mut self, roster: VlanRoster) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if roster.host_peer_id == self.local_peer_id || self.is_ownership_mismatched() {
            return out;
        }

        if self.expected_owner_pubkey.is_some() {
            let sender_pk = self
                .peers
                .get(&roster.host_peer_id)
                .map(|p| p.identity_pk)
                .or_else(|| parse_pubkey_hex(&roster.host_identity_pk).ok());
            if let Some(spk) = sender_pk {
                if !self.is_trusted_authority_pk(&spk) {
                    // Verify signature before ever latching OwnershipMismatch.
                    let sig_valid =
                        verify_vlan_roster(&self.room_code, &spk, None, &roster).is_ok();
                    if !sig_valid
                        || self.is_local_authority()
                        || self.is_ownership_satisfied()
                        || !self.is_designated_host_peer(&roster.host_peer_id)
                    {
                        out.events.push(VlanEvent::PeerAuthFailed {
                            peer_id: roster.host_peer_id,
                            reason: "ignored room roster from untrusted peer".to_string(),
                        });
                        return out;
                    }
                    return self.trigger_ownership_mismatch(
                        Some(hex::encode(spk)),
                        Some(roster.host_peer_id),
                        "received room roster from untrusted host public key",
                    );
                }
            }
            if !self.is_local_authority()
                && !self.verified_authority_peers.contains(&roster.host_peer_id)
            {
                let host_pid = roster.host_peer_id.clone();
                if let Err(reason) = self.store_verified_deferred_roster(roster) {
                    out.events.push(VlanEvent::PeerAuthFailed {
                        peer_id: host_pid,
                        reason,
                    });
                    return out;
                }
                if !self.pending_owner_challenges.contains_key(&host_pid) {
                    out.signals.push(self.issue_owner_challenge(&host_pid));
                }
                return out;
            }
        }

        // Never adopt host_peer_id from an untrusted incoming roster.
        let is_primary_host_roster = self
            .host_peer_id
            .as_deref()
            .is_some_and(|expected| expected == roster.host_peer_id);
        let co_host_peer_info = self
            .peers
            .get(&roster.host_peer_id)
            .filter(|p| self.co_host_pubkeys.contains(&p.identity_pk))
            .map(|p| (p.identity_pk, p.hello_nonce));

        if is_primary_host_roster && !self.is_host {
            let (Some(host_pk), Some(active_host_nonce)) = (
                self.pinned_host_pk,
                self.peers
                    .get(&roster.host_peer_id)
                    .map(|p| p.hello_nonce),
            ) else {
                // Defer only after verifying self-contained Ed25519 signature.
                let host_pid = roster.host_peer_id.clone();
                if let Err(reason) = self.store_verified_deferred_roster(roster) {
                    out.events.push(VlanEvent::PeerAuthFailed {
                        peer_id: host_pid,
                        reason,
                    });
                }
                return out;
            };
            if let Err(err) =
                verify_vlan_roster(&self.room_code, &host_pk, Some(&active_host_nonce), &roster)
            {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: roster.host_peer_id,
                    reason: format!("invalid roster signature: {err}"),
                });
                return out;
            }
            if self
                .peer_roster_epochs
                .get(&host_pk)
                .is_some_and(|&prev| roster.roster_epoch <= prev)
            {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: roster.host_peer_id,
                    reason: "replayed or stale vlan_roster epoch".to_string(),
                });
                return out;
            }
            self.peer_roster_epochs.insert(host_pk, roster.roster_epoch);

            let mut valid_approved: HashSet<[u8; 32]> = HashSet::new();
            for v in &roster.vouchers {
                if let Ok((_approved_pid, approved_pk)) = verify_approval_voucher(
                    &self.room_code,
                    &roster.host_peer_id,
                    &host_pk,
                    &active_host_nonce,
                    roster.roster_epoch,
                    v,
                ) {
                    if !self.allowed_pubkeys.is_empty()
                        && !self.allowed_pubkeys.contains(&approved_pk)
                        && !self.co_host_pubkeys.contains(&approved_pk)
                    {
                        continue;
                    }
                    valid_approved.insert(approved_pk);
                }
            }

            // Only accept a roster that includes our own approval voucher
            let local_pk = self.identity.public_key_bytes();
            if !valid_approved.contains(&local_pk) {
                return out;
            }

            for pk in &valid_approved {
                self.primary_revoked_pubkeys.remove(pk);
            }
            self.vouchered_pubkeys = valid_approved.clone();

            // Revoke any previously approved peer that was removed by the host
            let known_ids: Vec<String> = self.peers.keys().cloned().collect();
            let mut newly_approved = Vec::new();
            let mut revoked_any = false;
            for pid in known_ids {
                let Some(p) = self.peers.get_mut(&pid) else {
                    continue;
                };
                if valid_approved.contains(&p.identity_pk)
                    && !self.rejected_pubkeys.contains(&p.identity_pk)
                {
                    if p.approval != PeerApprovalState::Approved {
                        if self.psk.is_some() {
                            newly_approved.push(pid);
                        } else {
                            p.approval = PeerApprovalState::Approved;
                            let pname = p.name.clone();
                            let pk_hex = hex::encode(p.identity_pk);
                            out.approval_updates.push((pid.clone(), true));
                            out.events.push(VlanEvent::PeerApproved {
                                peer_id: pid.clone(),
                                name: pname,
                                pubkey_hex: pk_hex,
                                added_to_allowlist: false,
                            });
                            newly_approved.push(pid);
                        }
                    }
                } else if p.approval == PeerApprovalState::Approved
                    && !self.co_host_pubkeys.contains(&p.identity_pk)
                    && self.expected_owner_pubkey != Some(p.identity_pk)
                {
                    p.approval = PeerApprovalState::Pending;
                    self.primary_revoked_pubkeys.insert(p.identity_pk);
                    self.sessions.remove(&pid);
                    self.pending_init.remove(&pid);
                    self.pending_resp.remove(&pid);
                    revoked_any = true;
                    out.approval_updates.push((pid, false));
                }
            }
            if revoked_any {
                out.signals.extend(self.rotate_local_broadcast_key());
            }

            for pid in newly_approved {
                out.merge(self.start_or_flush_handshake(&pid));
            }
            return out;
        }

        // Co-host additive roster: verify enclosing roster signature, live hello_nonce, and
        // monotonic epoch before trusting individual vouchers, and never re-approve primary-host revocations.
        let Some((signer_pk, active_co_nonce)) = co_host_peer_info else {
            return out;
        };
        if let Err(err) =
            verify_vlan_roster(&self.room_code, &signer_pk, Some(&active_co_nonce), &roster)
        {
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: roster.host_peer_id,
                reason: format!("invalid co-host roster signature: {err}"),
            });
            return out;
        }
        if self
            .peer_roster_epochs
            .get(&signer_pk)
            .is_some_and(|&prev| roster.roster_epoch <= prev)
        {
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: roster.host_peer_id,
                reason: "replayed or stale co-host vlan_roster epoch".to_string(),
            });
            return out;
        }
        self.peer_roster_epochs.insert(signer_pk, roster.roster_epoch);
        let mut valid_approved: HashSet<[u8; 32]> = HashSet::new();
        for v in &roster.vouchers {
            if let Ok((_approved_pid, approved_pk)) = verify_approval_voucher(
                &self.room_code,
                &roster.host_peer_id,
                &signer_pk,
                &active_co_nonce,
                roster.roster_epoch,
                v,
            ) {
                if !self.allowed_pubkeys.is_empty()
                    && !self.allowed_pubkeys.contains(&approved_pk)
                    && !self.co_host_pubkeys.contains(&approved_pk)
                {
                    continue;
                }
                if self.primary_revoked_pubkeys.contains(&approved_pk) {
                    continue;
                }
                valid_approved.insert(approved_pk);
            }
        }
        let local_pk = self.identity.public_key_bytes();
        if !valid_approved.contains(&local_pk) {
            return out;
        }
        for pk in &valid_approved {
            if !self.rejected_pubkeys.contains(pk) {
                self.vouchered_pubkeys.insert(*pk);
                if self.can_approve_peers() && *pk != local_pk {
                    self.approved_pubkeys.insert(*pk);
                }
            }
        }
        let known_ids: Vec<String> = self.peers.keys().cloned().collect();
        let mut newly_approved = Vec::new();
        for pid in known_ids {
            let Some(p) = self.peers.get_mut(&pid) else {
                continue;
            };
            if valid_approved.contains(&p.identity_pk)
                && !self.rejected_pubkeys.contains(&p.identity_pk)
                && p.approval == PeerApprovalState::Pending
            {
                if self.psk.is_some() {
                    newly_approved.push(pid);
                } else {
                    p.approval = PeerApprovalState::Approved;
                    let pname = p.name.clone();
                    let pk_hex = hex::encode(p.identity_pk);
                    out.approval_updates.push((pid.clone(), true));
                    out.events.push(VlanEvent::PeerApproved {
                        peer_id: pid.clone(),
                        name: pname,
                        pubkey_hex: pk_hex,
                        added_to_allowlist: false,
                    });
                    newly_approved.push(pid);
                }
            }
        }
        for pid in newly_approved {
            out.merge(self.start_or_flush_handshake(&pid));
        }
        out
    }

    fn is_psk_handshake_eligible(&self, peer_pk: &[u8; 32]) -> bool {
        if self.psk.is_none()
            || self.rejected_pubkeys.contains(peer_pk)
            || !self.is_ownership_satisfied()
        {
            return false;
        }
        if self.approved_pubkeys.contains(peer_pk)
            || self.vouchered_pubkeys.contains(peer_pk)
            || self.co_host_pubkeys.contains(peer_pk)
            || self.expected_owner_pubkey.is_some_and(|o| o == *peer_pk)
        {
            return true;
        }
        !self.manual_approval_required
            && (self.allowed_pubkeys.is_empty() || self.allowed_pubkeys.contains(peer_pk))
    }

    fn can_handshake_peer(&self, peer: &KnownPeerState) -> bool {
        peer.approval == PeerApprovalState::Approved
            || (peer.approval == PeerApprovalState::Pending
                && self.is_psk_handshake_eligible(&peer.identity_pk))
    }

    fn record_hs_init_nonce(&mut self, pk: [u8; 32], nonce: [u8; 16]) -> bool {
        const MAX_SEEN_HS_INIT_NONCES: usize = 2048;
        let key = (pk, nonce);
        if self.seen_hs_init_nonces.contains(&key) {
            return false;
        }
        if self.seen_hs_init_order.len() >= MAX_SEEN_HS_INIT_NONCES {
            if let Some(oldest) = self.seen_hs_init_order.pop_front() {
                self.seen_hs_init_nonces.remove(&oldest);
            }
        }
        self.seen_hs_init_nonces.insert(key);
        self.seen_hs_init_order.push_back(key);
        true
    }

    fn promote_psk_peer_if_pending(&mut self, peer_id: &str, out: &mut CoordinatorActions) {
        let should_promote = self.peers.get(peer_id).is_some_and(|p| {
            p.approval == PeerApprovalState::Pending && self.can_handshake_peer(p)
        });
        if !should_promote {
            return;
        }
        let Some((name, pk)) = self.peers.get_mut(peer_id).map(|p| {
            p.approval = PeerApprovalState::Approved;
            (p.name.clone(), p.identity_pk)
        }) else {
            return;
        };
        out.approval_updates.push((peer_id.to_string(), true));
        out.events.push(VlanEvent::PeerApproved {
            peer_id: peer_id.to_string(),
            name,
            pubkey_hex: hex::encode(pk),
            added_to_allowlist: false,
        });
        if self.can_approve_peers() {
            out.signals.extend(self.build_roster_signals_for_approved());
        }
    }

    fn start_or_flush_handshake(&mut self, peer_id: &str) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if !self.is_ownership_satisfied() {
            return out;
        }
        if self.can_approve_peers()
            && self
                .peers
                .get(peer_id)
                .is_some_and(|p| p.approval == PeerApprovalState::Approved)
        {
            out.signals.extend(self.build_roster_signals_for_approved());
        }

        if self.encryption_mode == EncryptionMode::Disabled {
            let Some(target_nonce) = self.peers.get(peer_id).map(|p| p.hello_nonce) else {
                return out;
            };
            let stun_s = self.stun_addr.map(|a| a.to_string());
            let lan_s = self.lan_addr.map(|a| a.to_string());
            let extra_s: Vec<String> = self.extra_addrs.iter().map(|a| a.to_string()).collect();
            let digest = vlan_endpoints_digest(
                &self.room_code,
                &self.local_peer_id,
                peer_id,
                &target_nonce,
                stun_s.as_deref(),
                lan_s.as_deref(),
                &extra_s,
            );
            let sig = hex::encode(self.identity.sign(&digest));
            let mut payload = serde_json::json!({
                "kind": "vlan_endpoints",
                "stun": stun_s,
                "lan": lan_s,
                "target_hello_nonce": hex::encode(target_nonce),
                "sig": sig,
            });
            if !extra_s.is_empty() {
                payload["extra"] = serde_json::json!(extra_s);
            }
            out.signals.push(OutboundSignal {
                target_peer: peer_id.to_string(),
                payload,
            });
            return out;
        }

        if let Some(deferred) = self
            .peers
            .get_mut(peer_id)
            .and_then(|p| p.deferred_hs_init.take())
        {
            out.merge(self.handle_hs_init(deferred));
            return out;
        }

        if self.sessions.contains_key(peer_id) {
            return out;
        }

        if self.local_peer_id.as_str() < peer_id {
            out.merge(self.initiate_to_peer(peer_id, true));
        } else {
            // Nudge the deterministic initiator that we now see them as ready
            out.signals.push(OutboundSignal {
                target_peer: peer_id.to_string(),
                payload: serde_json::json!({ "kind": "vlan_ready" }),
            });
        }
        out
    }

    fn initiate_to_peer(&mut self, peer_id: &str, force: bool) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if !self.is_ownership_satisfied() {
            return out;
        }
        let in_flight = self.pending_init.contains_key(peer_id);
        let can_hs = self
            .peers
            .get(peer_id)
            .is_some_and(|p| self.can_handshake_peer(p));
        if !can_hs {
            return out;
        }
        let Some(peer) = self.peers.get_mut(peer_id) else {
            return out;
        };
        if (in_flight || !force)
            && peer
                .last_hs_attempt
                .is_some_and(|t| t.elapsed() < HANDSHAKE_RETRY_COOLDOWN)
        {
            return out;
        }
        peer.last_hs_attempt = Some(Instant::now());
        let target_pk = peer.identity_pk;
        let target_nonce = peer.hello_nonce;

        let (pending, init_msg) = initiate_handshake(
            &self.room_code,
            &self.local_peer_id,
            peer_id,
            &self.identity,
            target_pk,
            target_nonce,
            self.psk.as_ref(),
        );
        self.pending_init.insert(peer_id.to_string(), pending);
        out.signals.push(OutboundSignal {
            target_peer: peer_id.to_string(),
            payload: serde_json::json!({
                "kind": "vlan_hs_init",
                "msg": init_msg,
            }),
        });
        out
    }

    fn handle_hs_init(&mut self, msg: VlanHsInit) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if self.is_ownership_mismatched() {
            return out;
        }
        let from_peer = msg.from_peer.clone();
        if !self.is_ownership_satisfied() {
            let sender_is_auth = self
                .peers
                .get(&from_peer)
                .is_some_and(|p| self.is_trusted_authority_pk(&p.identity_pk));
            if sender_is_auth {
                if let Some(peer) = self.peers.get_mut(&from_peer) {
                    if peer.approval != PeerApprovalState::Rejected {
                        peer.deferred_hs_init = Some(msg);
                    }
                }
                return out;
            }
            if let Some(peer) = self.peers.get_mut(&from_peer) {
                if peer.approval != PeerApprovalState::Rejected {
                    peer.deferred_hs_init = Some(msg);
                }
            }
            out.events.push(VlanEvent::PeerAuthFailed {
                peer_id: from_peer,
                reason: "ignored session handshake before owner verification".to_string(),
            });
            return out;
        }
        if self.sessions.contains_key(&from_peer) {
            return out;
        }
        let Some((expected_pk, peer_approval, can_hs, last_rx)) = self.peers.get(&from_peer).map(|p| {
            (
                p.identity_pk,
                p.approval,
                self.can_handshake_peer(p),
                p.last_hs_init_rx,
            )
        }) else {
            return out;
        };
        if peer_approval == PeerApprovalState::Rejected {
            return out;
        }
        if !can_hs {
            if let Some(peer) = self.peers.get_mut(&from_peer) {
                peer.deferred_hs_init = Some(msg);
            }
            return out;
        }
        if last_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return out;
        }
        if self.pending_resp.contains_key(&from_peer)
            && last_rx.is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            return out;
        }

        let init_nonce_opt = hex::decode(msg.init_nonce.trim())
            .ok()
            .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok());
        if let Some(init_nonce) = init_nonce_opt {
            if self.seen_hs_init_nonces.contains(&(expected_pk, init_nonce)) {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer,
                    reason: "replayed HsInit nonce".to_string(),
                });
                return out;
            }
        }

        let material = self.local_sealed_material();
        match respond_handshake(
            &self.room_code,
            &self.local_peer_id,
            &self.local_hello_nonce,
            &self.identity,
            &expected_pk,
            &msg,
            &material,
            self.psk.as_ref(),
        ) {
            Ok((pending_resp, resp_msg)) => {
                if let Some(init_nonce) = init_nonce_opt {
                    self.record_hs_init_nonce(expected_pk, init_nonce);
                }
                if let Some(peer) = self.peers.get_mut(&from_peer) {
                    peer.last_hs_init_rx = Some(Instant::now());
                }
                self.pending_resp.insert(from_peer.clone(), pending_resp);
                out.signals.push(OutboundSignal {
                    target_peer: from_peer,
                    payload: serde_json::json!({
                        "kind": "vlan_hs_resp",
                        "msg": resp_msg,
                    }),
                });
            }
            Err(err) => {
                if let Some(peer) = self.peers.get_mut(&from_peer) {
                    peer.last_hs_init_rx = Some(Instant::now());
                }
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer,
                    reason: format!("HsInit rejected: {err}"),
                });
            }
        }
        out
    }

    fn handle_hs_resp(&mut self, msg: VlanHsResp) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if !self.is_ownership_satisfied() {
            return out;
        }
        let from_peer = msg.from_peer.clone();
        if !self
            .peers
            .get(&from_peer)
            .is_some_and(|p| self.can_handshake_peer(p))
        {
            return out;
        }
        let matches_in_flight = match (
            self.pending_init.get(&from_peer),
            hex::decode(msg.init_eph_pk.trim()),
        ) {
            (Some(p), Ok(echoed)) => echoed.as_slice() == p.init_eph_pk,
            _ => false,
        };
        if !matches_in_flight {
            return out;
        }
        let material = self.local_sealed_material();
        let verify_res = {
            let Some(pending) = self.pending_init.get_mut(&from_peer) else {
                return out;
            };
            finalize_initiator_handshake(
                &self.room_code,
                &self.local_peer_id,
                &self.identity,
                pending,
                &msg,
                &material,
                self.psk.as_ref(),
            )
        };
        match verify_res {
            Ok((session, candidates, fin_msg)) => {
                self.pending_init.remove(&from_peer);
                self.promote_psk_peer_if_pending(&from_peer, &mut out);
                if let Some(peer_pk) = self.peers.get(&from_peer).map(|p| p.identity_pk) {
                    self.evict_superseded_peers(&from_peer, peer_pk, &mut out);
                }
                self.sessions.insert(from_peer.clone(), session);
                out.candidate_updates
                    .push((from_peer.clone(), candidates.clone()));
                out.events.push(VlanEvent::PeerSessionEstablished {
                    peer_id: from_peer.clone(),
                    candidates,
                });
                out.signals.push(OutboundSignal {
                    target_peer: from_peer.clone(),
                    payload: serde_json::json!({
                        "kind": "vlan_hs_fin",
                        "msg": fin_msg,
                    }),
                });
                if let Some(b_sig) = self.maybe_announce_bridge_to_peer(&from_peer) {
                    out.signals.push(b_sig);
                }
            }
            Err(err) => {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer,
                    reason: format!("HsResp rejected: {err}"),
                });
            }
        }
        out
    }

    fn handle_hs_fin(&mut self, msg: VlanHsFin) -> CoordinatorActions {
        let mut out = CoordinatorActions::default();
        if !self.is_ownership_satisfied() {
            return out;
        }
        let from_peer = msg.from_peer.clone();
        if !self
            .peers
            .get(&from_peer)
            .is_some_and(|p| self.can_handshake_peer(p))
        {
            return out;
        }
        let matches_in_flight = match (
            self.pending_resp.get(&from_peer),
            hex::decode(msg.init_eph_pk.trim()),
            hex::decode(msg.resp_eph_pk.trim()),
        ) {
            (Some(p), Ok(ie), Ok(re)) => {
                ie.as_slice() == p.init_eph_pk && re.as_slice() == p.resp_eph_pk
            }
            _ => false,
        };
        if !matches_in_flight {
            return out;
        }
        let verify_res = {
            let Some(pending) = self.pending_resp.get(&from_peer) else {
                return out;
            };
            finalize_responder_handshake(&self.local_peer_id, pending, &msg)
        };
        match verify_res {
            Ok((session, candidates)) => {
                self.pending_resp.remove(&from_peer);
                self.promote_psk_peer_if_pending(&from_peer, &mut out);
                if let Some(peer_pk) = self.peers.get(&from_peer).map(|p| p.identity_pk) {
                    self.evict_superseded_peers(&from_peer, peer_pk, &mut out);
                }
                self.sessions.insert(from_peer.clone(), session);
                out.candidate_updates
                    .push((from_peer.clone(), candidates.clone()));
                out.events.push(VlanEvent::PeerSessionEstablished {
                    peer_id: from_peer.clone(),
                    candidates,
                });
                if let Some(b_sig) = self.maybe_announce_bridge_to_peer(&from_peer) {
                    out.signals.push(b_sig);
                }
            }
            Err(err) => {
                out.events.push(VlanEvent::PeerAuthFailed {
                    peer_id: from_peer,
                    reason: format!("HsFin rejected: {err}"),
                });
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct SimBus {
        nodes: HashMap<String, RoomAccessCoordinator>,
        queue: VecDeque<(String, OutboundSignal)>,
        events: Vec<(String, VlanEvent)>,
        candidates: HashMap<(String, String), Vec<SocketAddr>>,
    }

    impl SimBus {
        fn new() -> Self {
            Self {
                nodes: HashMap::new(),
                queue: VecDeque::new(),
                events: Vec::new(),
                candidates: HashMap::new(),
            }
        }

        fn add_node(&mut self, id: &str, node: RoomAccessCoordinator) {
            let init = node.initial_actions();
            self.nodes.insert(id.to_string(), node);
            self.ingest(id, init);
        }

        fn ingest(&mut self, from: &str, actions: CoordinatorActions) {
            for ev in actions.events {
                self.events.push((from.to_string(), ev));
            }
            for (peer, cands) in actions.candidate_updates {
                self.candidates
                    .insert((from.to_string(), peer), cands);
            }
            for sig in actions.signals {
                self.queue.push_back((from.to_string(), sig));
            }
        }

        fn drain(&mut self) {
            while let Some((from, sig)) = self.queue.pop_front() {
                let targets: Vec<String> = if sig.target_peer == "*" {
                    self.nodes
                        .keys()
                        .filter(|k| k.as_str() != from)
                        .cloned()
                        .collect()
                } else if self.nodes.contains_key(&sig.target_peer) {
                    vec![sig.target_peer.clone()]
                } else {
                    Vec::new()
                };
                for t in targets {
                    let act = self
                        .nodes
                        .get_mut(&t)
                        .unwrap()
                        .on_signal(&from, &sig.payload);
                    self.ingest(&t, act);
                }
            }
        }

        fn command(&mut self, host_id: &str, cmd: VlanControlCommand) {
            let act = self.nodes.get_mut(host_id).unwrap().handle_command(cmd);
            self.ingest(host_id, act);
            self.drain();
        }
    }

    #[test]
    fn open_room_withholds_ips_until_manual_host_approval_and_isolates_unapproved_peer() {
        let room = "A3F91C";
        let sec = RoomSecurityConfig::default(); // No passphrase, no allowlist -> mandatory manual approval
        assert!(sec.effective_manual_approval());

        let host_id = "peer1000";
        let bob_id = "peer2000";
        let carol_id = "peer3000";
        let intruder_id = "peer9999";

        let bob_id_key = NodeIdentity::generate();
        let carol_id_key = NodeIdentity::generate();
        let intruder_id_key = NodeIdentity::generate();
        let bob_pk = bob_id_key.public_key_bytes();
        let carol_pk = carol_id_key.public_key_bytes();
        let intruder_pk = intruder_id_key.public_key_bytes();

        let host = RoomAccessCoordinator::new(
            room,
            host_id.to_string(),
            "Host".to_string(),
            NodeIdentity::generate(),
            &sec,
            true,
            Some(host_id.to_string()),
            Some("203.0.113.1:50001".parse().unwrap()),
            Some("192.168.1.10:50001".parse().unwrap()),
        )
        .unwrap();
        let bob = RoomAccessCoordinator::new(
            room,
            bob_id.to_string(),
            "Bob".to_string(),
            bob_id_key,
            &sec,
            false,
            Some(host_id.to_string()),
            Some("198.51.100.2:50002".parse().unwrap()),
            None,
        )
        .unwrap();
        let carol = RoomAccessCoordinator::new(
            room,
            carol_id.to_string(),
            "Carol".to_string(),
            carol_id_key,
            &sec,
            false,
            Some(host_id.to_string()),
            Some("198.51.100.3:50003".parse().unwrap()),
            None,
        )
        .unwrap();
        let intruder = RoomAccessCoordinator::new(
            room,
            intruder_id.to_string(),
            "Intruder".to_string(),
            intruder_id_key,
            &sec,
            false,
            Some(host_id.to_string()),
            Some("192.0.2.99:59999".parse().unwrap()),
            None,
        )
        .unwrap();

        let mut bus = SimBus::new();
        bus.add_node(host_id, host);
        bus.add_node(bob_id, bob);
        bus.add_node(carol_id, carol);
        bus.add_node(intruder_id, intruder);
        bus.drain();

        // Before host approval: ZERO endpoints or sessions exist anywhere!
        assert!(bus.candidates.is_empty());
        assert_eq!(bus.nodes[host_id].pending_peers_snapshot().len(), 3);
        assert!(!bus.nodes[bob_id].has_active_session(host_id));
        assert!(!bus.nodes[intruder_id].has_active_session(host_id));

        // Host approves Bob and Carol, rejects Intruder
        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: carol_pk,
                add_to_allowlist: false,
            },
        );
        bus.command(
            host_id,
            VlanControlCommand::RejectPeer {
                pubkey: intruder_pk,
            },
        );

        // Full 3-way encrypted mesh (Host <-> Bob, Host <-> Carol, Bob <-> Carol) is up!
        for (a, b) in [
            (host_id, bob_id),
            (bob_id, host_id),
            (host_id, carol_id),
            (carol_id, host_id),
            (bob_id, carol_id),
            (carol_id, bob_id),
        ] {
            assert!(
                bus.nodes[a].has_active_session(b),
                "expected active E2EE session {a} -> {b}"
            );
            assert!(
                bus.candidates.contains_key(&(a.to_string(), b.to_string())),
                "expected unlocked candidates {a} -> {b}"
            );
        }

        // Intruder learned ZERO endpoints from anyone and has ZERO sessions!
        for k in bus.candidates.keys() {
            assert_ne!(k.0, intruder_id);
            assert_ne!(k.1, intruder_id);
        }
        assert!(!bus.nodes[intruder_id].has_active_session(host_id));
        assert!(!bus.nodes[intruder_id].has_active_session(bob_id));

        // Verify Bob -> Carol unicast E2EE packet decrypts on Carol and fails on Intruder
        let osfe_pkt = bus
            .nodes
            .get_mut(bob_id)
            .unwrap()
            .seal_unicast(carol_id, b"secret-lan-packet")
            .unwrap();
        assert!(bus.nodes.get_mut(intruder_id).unwrap().open_osfe(&osfe_pkt).is_err());
        let (sender, pt) = bus.nodes.get_mut(carol_id).unwrap().open_osfe(&osfe_pkt).unwrap();
        assert_eq!(sender, bob_id);
        assert_eq!(pt, b"secret-lan-packet");
    }

    #[test]
    fn permanent_room_with_passphrase_and_allowlist_auto_connects_and_blocks_intruders() {
        let room = "PERMANENTHOMESERVER2026X";
        let id_host = NodeIdentity::generate();
        let id_friend = NodeIdentity::generate();
        let id_unlisted = NodeIdentity::generate();

        let sec_good = RoomSecurityConfig {
            passphrase: Some("my-home-server-vault-pass".to_string()),
            allowed_pubkeys: vec![id_host.public_key_bytes(), id_friend.public_key_bytes()],
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: None,
            require_manual_approval: false,
            explicit_auto_approve_requested: true,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };
        assert!(!sec_good.effective_manual_approval());

        let sec_wrong_pass = RoomSecurityConfig {
            passphrase: Some("wrong-passphrase".to_string()),
            allowed_pubkeys: vec![id_host.public_key_bytes(), id_friend.public_key_bytes()],
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: None,
            require_manual_approval: false,
            explicit_auto_approve_requested: false,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };

        let host_id = "peer0001";
        let friend_id = "peer0002";
        let unlisted_id = "peer0003";
        let wrong_pass_id = "peer0004";

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "HomeServer".to_string(),
                id_host,
                &sec_good,
                true,
                Some(host_id.to_string()),
                Some("198.51.100.10:40001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            friend_id,
            RoomAccessCoordinator::new(
                room,
                friend_id.to_string(),
                "Laptop".to_string(),
                id_friend.clone(),
                &sec_good,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.20:40002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        // Unlisted pubkey WITH the right passphrase -> blocked by allowlist!
        bus.add_node(
            unlisted_id,
            RoomAccessCoordinator::new(
                room,
                unlisted_id.to_string(),
                "UnlistedKey".to_string(),
                id_unlisted,
                &sec_good,
                false,
                Some(host_id.to_string()),
                Some("192.0.2.33:40003".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        // Allowlisted pubkey WITH the wrong passphrase -> blocked by PSK proof!
        bus.add_node(
            wrong_pass_id,
            RoomAccessCoordinator::new(
                room,
                wrong_pass_id.to_string(),
                "StolenKeyWrongPass".to_string(),
                id_friend,
                &sec_wrong_pass,
                false,
                Some(host_id.to_string()),
                Some("192.0.2.44:40004".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        // Host <-> Friend auto-established with zero manual prompts
        assert!(bus.nodes[host_id].has_active_session(friend_id));
        assert!(bus.nodes[friend_id].has_active_session(host_id));

        // Neither UnlistedKey nor WrongPass got endpoints or sessions
        for bad in [unlisted_id, wrong_pass_id] {
            assert!(!bus.nodes[host_id].has_active_session(bad));
            assert!(!bus.nodes[bad].has_active_session(host_id));
            for k in bus.candidates.keys() {
                assert_ne!(k.0, bad);
                assert_ne!(k.1, bad);
            }
        }
    }

    #[test]
    fn co_host_can_approve_pending_peer_and_take_over_on_migration() {
        let room = "COHOSTTEST26";
        let id_host = NodeIdentity::generate();
        let id_co = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();

        let sec = RoomSecurityConfig {
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: vec![id_co.public_key_bytes()],
            expected_owner_pubkey: None,
            require_manual_approval: true,
            explicit_auto_approve_requested: false,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };

        let host_id = "peer0001";
        let co_id = "peer0002";
        let bob_id = "peer0003";

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some(host_id.to_string()),
                Some("198.51.100.10:40001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            co_id,
            RoomAccessCoordinator::new(
                room,
                co_id.to_string(),
                "CoHost".to_string(),
                id_co,
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.20:40002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_id,
            RoomAccessCoordinator::new(
                room,
                bob_id.to_string(),
                "Bob".to_string(),
                id_bob,
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.30:40003".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        // Co-host is auto-approved and has a session with Host, while Bob is Pending
        assert!(bus.nodes[co_id].is_co_host());
        assert!(bus.nodes[co_id].can_approve_peers());
        assert!(bus.nodes[host_id].has_active_session(co_id));
        assert!(!bus.nodes[host_id].has_active_session(bob_id));
        assert_eq!(bus.nodes[co_id].pending_peers_snapshot().len(), 1);

        // Co-host approves Bob (primary host does NOT approve manually)
        bus.command(
            co_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        bus.drain();

        // Bob now has active E2EE sessions with both CoHost and Host!
        assert!(bus.nodes[co_id].has_active_session(bob_id));
        assert!(bus.nodes[host_id].has_active_session(bob_id));
        assert!(bus.nodes[bob_id].has_active_session(host_id));

        // Simulate Host leaving and CoHost becoming primary host
        let co_act = bus.nodes.get_mut(co_id).unwrap().on_peer_left(host_id, Some(co_id));
        assert!(bus.nodes[co_id].is_host());
        assert!(!co_act.signals.is_empty());
        let bob_act = bus.nodes.get_mut(bob_id).unwrap().on_peer_left(host_id, Some(co_id));
        let _ = bob_act;
        assert_eq!(bus.nodes[bob_id].host_peer_id(), Some(co_id));
    }

    #[test]
    fn host_rejection_revokes_already_approved_peer_across_mesh() {
        let room = "REVOKE2026";
        let sec = RoomSecurityConfig::default();
        let host_id = "peer1000";
        let bob_id = "peer2000";
        let carol_id = "peer3000";

        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_carol = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();
        let carol_pk = id_carol.public_key_bytes();

        let mut bus = SimBus::new();
        for (pid, name, id, is_h) in [
            (host_id, "Host", id_host, true),
            (bob_id, "Bob", id_bob, false),
            (carol_id, "Carol", id_carol, false),
        ] {
            bus.add_node(
                pid,
                RoomAccessCoordinator::new(
                    room,
                    pid.to_string(),
                    name.to_string(),
                    id,
                    &sec,
                    is_h,
                    Some(host_id.to_string()),
                    Some("198.51.100.1:40000".parse().unwrap()),
                    None,
                )
                .unwrap(),
            );
        }
        bus.drain();

        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: carol_pk,
                add_to_allowlist: false,
            },
        );
        assert!(bus.nodes[host_id].has_active_session(carol_id));
        assert!(bus.nodes[bob_id].has_active_session(carol_id));

        let pre_sealed_for_host = bus
            .nodes
            .get_mut(carol_id)
            .unwrap()
            .seal_unicast(host_id, b"old-carol-pkt")
            .unwrap();
        let pre_sealed_for_bob = bus
            .nodes
            .get_mut(carol_id)
            .unwrap()
            .seal_unicast(bob_id, b"old-carol-bob")
            .unwrap();
        let pre_punch_host = bus.nodes[carol_id]
            .encode_punch_for_peer(host_id, false)
            .unwrap();
        let pre_punch_bob = bus.nodes[carol_id]
            .encode_punch_for_peer(bob_id, false)
            .unwrap();

        // Host rejects Carol -> roster broadcast revokes Carol on Bob too
        let reject_act = bus
            .nodes
            .get_mut(host_id)
            .unwrap()
            .handle_command(VlanControlCommand::RejectPeer { pubkey: carol_pk });
        // Check Bob's approval_updates directly when ingesting signals
        let mut bob_saw_revoke = false;
        bus.ingest(host_id, reject_act);
        while let Some((from, sig)) = bus.queue.pop_front() {
            let targets: Vec<String> = if sig.target_peer == "*" {
                bus.nodes
                    .keys()
                    .filter(|k| k.as_str() != from)
                    .cloned()
                    .collect()
            } else if bus.nodes.contains_key(&sig.target_peer) {
                vec![sig.target_peer.clone()]
            } else {
                Vec::new()
            };
            for t in targets {
                let act = bus.nodes.get_mut(&t).unwrap().on_signal(&from, &sig.payload);
                if t == bob_id
                    && act
                        .approval_updates
                        .iter()
                        .any(|(pid, ok)| pid == carol_id && !ok)
                {
                    bob_saw_revoke = true;
                }
                bus.ingest(&t, act);
            }
        }

        assert!(bob_saw_revoke);
        assert!(!bus.nodes[host_id].has_active_session(carol_id));
        assert!(!bus.nodes[bob_id].has_active_session(carol_id));
        assert!(bus
            .nodes
            .get_mut(host_id)
            .unwrap()
            .open_osfe(&pre_sealed_for_host)
            .is_err());
        assert!(bus
            .nodes
            .get_mut(bob_id)
            .unwrap()
            .open_osfe(&pre_sealed_for_bob)
            .is_err());
        assert!(bus.nodes[host_id]
            .verify_incoming_punch(&pre_punch_host)
            .is_none());
        assert!(bus.nodes[bob_id]
            .verify_incoming_punch(&pre_punch_bob)
            .is_none());
    }

    #[test]
    fn unauthorized_peer_cannot_approve_reject_set_co_hosts_or_forge_roster() {
        let room = "UNAUTH26";
        let sec = RoomSecurityConfig::default();
        let host_id = "peer1000";
        let bob_id = "peer2000";
        let carol_id = "peer3000";

        let id_host = NodeIdentity::generate();
        let host_pk = id_host.public_key_bytes();
        let id_bob = NodeIdentity::generate();
        let id_carol = NodeIdentity::generate();
        let carol_pk = id_carol.public_key_bytes();

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_id,
            RoomAccessCoordinator::new(
                room,
                bob_id.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            carol_id,
            RoomAccessCoordinator::new(
                room,
                carol_id.to_string(),
                "Carol".to_string(),
                id_carol.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.drain();

        // Regular peer Bob tries ApprovePeer, RejectPeer, SetCoHosts -> all ignored
        for cmd in [
            VlanControlCommand::ApprovePeer {
                pubkey: carol_pk,
                add_to_allowlist: false,
            },
            VlanControlCommand::RejectPeer { pubkey: host_pk },
            VlanControlCommand::SetCoHosts {
                co_hosts: vec![id_bob.public_key_bytes()],
            },
        ] {
            let act = bus.nodes.get_mut(bob_id).unwrap().handle_command(cmd);
            assert!(act.signals.is_empty());
            assert!(act.events.is_empty());
            assert!(act.approval_updates.is_empty());
        }

        // Bob forges a VlanRoster signed by Bob targeting Carol
        let bob_nonce = bus.nodes[bob_id].local_hello_nonce;
        let forged_roster = crate::crypto::sign_vlan_roster(
            room,
            bob_id,
            &id_bob,
            &bob_nonce,
            1,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    bob_id,
                    &id_bob,
                    &bob_nonce,
                    bob_id,
                    &id_bob.public_key_bytes(),
                    1,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    bob_id,
                    &id_bob,
                    &bob_nonce,
                    carol_id,
                    &id_carol.public_key_bytes(),
                    1,
                ),
            ],
        );
        let act = bus.nodes.get_mut(carol_id).unwrap().on_signal(
            bob_id,
            &serde_json::json!({
                "kind": "vlan_roster",
                "roster": forged_roster,
            }),
        );
        assert!(act.approval_updates.is_empty());
        assert!(!bus.nodes[carol_id].has_active_session(bob_id));
        assert_eq!(bus.nodes[host_id].pending_peers_snapshot().len(), 2);
    }

    #[test]
    fn mid_session_identity_key_change_rejected_and_nonce_restart_rehandshakes() {
        let room = "KEYPIN26";
        let sec = RoomSecurityConfig::default();
        let host_id = "peer1000";
        let bob_id = "peer2000";

        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();
        let id_attacker = NodeIdentity::generate();

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_id,
            RoomAccessCoordinator::new(
                room,
                bob_id.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.drain();

        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        assert!(bus.nodes[host_id].has_active_session(bob_id));
        assert!(bus.nodes[bob_id].has_active_session(host_id));

        // Part 1: Attacker sends a validly signed VlanHello claiming bob_id with a different key
        let spoofed_hello =
            build_vlan_hello(room, bob_id, "BobSpoof", &id_attacker, &[9u8; 16], None);
        let fail_act = bus.nodes.get_mut(host_id).unwrap().on_signal(
            bob_id,
            &serde_json::json!({
                "kind": "vlan_hello",
                "hello": spoofed_hello,
            }),
        );
        assert!(fail_act
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { peer_id, .. } if peer_id == bob_id)));
        assert!(bus.nodes[host_id].has_active_session(bob_id));

        // Part 2: Genuine Bob restarts with the same NodeIdentity and a fresh hello_nonce
        let restarted_bob = RoomAccessCoordinator::new(
            room,
            bob_id.to_string(),
            "Bob".to_string(),
            id_bob,
            &sec,
            false,
            Some(host_id.to_string()),
            None,
            None,
        )
        .unwrap();
        bus.add_node(bob_id, restarted_bob);
        bus.drain();

        assert!(bus.nodes[host_id].has_active_session(bob_id));
        assert!(bus.nodes[bob_id].has_active_session(host_id));
        let fresh_pkt = bus
            .nodes
            .get_mut(bob_id)
            .unwrap()
            .seal_unicast(host_id, b"restarted-session-ok")
            .unwrap();
        let (sender, pt) = bus
            .nodes
            .get_mut(host_id)
            .unwrap()
            .open_osfe(&fresh_pkt)
            .unwrap();
        assert_eq!(sender, bob_id);
        assert_eq!(pt, b"restarted-session-ok");
    }

    #[test]
    fn live_set_co_hosts_promotes_pending_peer_and_grants_approval_power() {
        let room = "LIVECOHOST";
        let sec = RoomSecurityConfig::default();
        let host_id = "peer1000";
        let p2_id = "peer2000";
        let p3_id = "peer3000";

        let id_p2 = NodeIdentity::generate();
        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                NodeIdentity::generate(),
                &sec,
                true,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            p2_id,
            RoomAccessCoordinator::new(
                room,
                p2_id.to_string(),
                "Peer2".to_string(),
                id_p2.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            p3_id,
            RoomAccessCoordinator::new(
                room,
                p3_id.to_string(),
                "Peer3".to_string(),
                NodeIdentity::generate(),
                &sec,
                false,
                Some(host_id.to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.drain();

        assert!(!bus.nodes[host_id].has_active_session(p2_id));
        assert!(!bus.nodes[host_id].has_active_session(p3_id));

        bus.command(
            host_id,
            VlanControlCommand::SetCoHosts {
                co_hosts: vec![id_p2.public_key_bytes()],
            },
        );

        assert!(bus.nodes[host_id].has_active_session(p2_id));
        assert!(bus.nodes[p2_id].has_active_session(host_id));
        assert!(!bus.nodes[host_id].has_active_session(p3_id));
    }

    #[test]
    fn headless_static_relay_psk_unicast_broadcast_and_replay_protection() {
        let room = "HEADLESS26";
        let sec_ok = RoomSecurityConfig {
            passphrase: Some("headless-shared-secret".to_string()),
            ..Default::default()
        };
        let sec_bad = RoomSecurityConfig {
            passphrase: Some("wrong-headless-secret".to_string()),
            ..Default::default()
        };

        let mut node_a = RoomAccessCoordinator::new(
            room,
            "peeraaaa".to_string(),
            "NodeA".to_string(),
            NodeIdentity::generate(),
            &sec_ok,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        let mut node_b = RoomAccessCoordinator::new(
            room,
            "peerbbbb".to_string(),
            "NodeB".to_string(),
            NodeIdentity::generate(),
            &sec_ok,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        let mut intruder = RoomAccessCoordinator::new(
            room,
            "peercccc".to_string(),
            "Intruder".to_string(),
            NodeIdentity::generate(),
            &sec_bad,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        node_a.set_headless_static_psk_enabled(true).unwrap();
        node_b.set_headless_static_psk_enabled(true).unwrap();
        intruder.set_headless_static_psk_enabled(true).unwrap();

        let uni = node_a.seal_unicast("headless", b"headless-uni").unwrap();
        let bcast = node_a.seal_broadcast(b"headless-bcast").unwrap();

        let (s1, p1) = node_b.open_osfe(&uni).unwrap();
        assert_eq!(s1, "peeraaaa");
        assert_eq!(p1, b"headless-uni");

        let (s2, p2) = node_b.open_osfe(&bcast).unwrap();
        assert_eq!(s2, "peeraaaa");
        assert_eq!(p2, b"headless-bcast");

        // Exact replay rejected
        assert!(node_b.open_osfe(&uni).is_err());
        assert!(node_b.open_osfe(&bcast).is_err());

        // Wrong passphrase cannot decrypt
        assert!(intruder.open_osfe(&uni).is_err());
        assert!(intruder.open_osfe(&bcast).is_err());
    }

    #[test]
    fn bound_room_blocks_stranger_and_withholds_endpoints_until_owner_verified() {
        let room = "BOUNDPERMROOM2026";
        let id_owner = NodeIdentity::generate();
        let id_friend = NodeIdentity::generate();
        let id_stranger = NodeIdentity::generate();

        let sec_bound = RoomSecurityConfig {
            passphrase: None,
            allowed_pubkeys: Vec::new(),
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: Some(id_owner.public_key_bytes()),
            require_manual_approval: true,
            explicit_auto_approve_requested: false,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };
        let sec_stranger = RoomSecurityConfig {
            encryption: EncryptionMode::Disabled,
            ..Default::default()
        };

        // 1. Stranger occupies the code (even with EncryptionMode::Disabled!) while Friend reconnects
        let mut bus_stranger = SimBus::new();
        let stranger_id = "peer1000";
        let friend_id = "peer2000";
        bus_stranger.add_node(
            stranger_id,
            RoomAccessCoordinator::new(
                room,
                stranger_id.to_string(),
                "Stranger".to_string(),
                id_stranger.clone(),
                &sec_stranger,
                true,
                Some(stranger_id.to_string()),
                Some("198.51.100.99:40001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_stranger.add_node(
            friend_id,
            RoomAccessCoordinator::new(
                room,
                friend_id.to_string(),
                "Friend".to_string(),
                id_friend.clone(),
                &sec_bound,
                false,
                Some(stranger_id.to_string()),
                Some("203.0.113.55:41000".parse().unwrap()),
                Some("192.168.1.55:41000".parse().unwrap()),
            )
            .unwrap(),
        );
        // Inspect every queued wire signal before & during drain: Friend NEVER emits its IP!
        let mut drained_payloads = Vec::new();
        while let Some((from, sig)) = bus_stranger.queue.pop_front() {
            drained_payloads.push((from.clone(), sig.payload.to_string()));
            if let Some(target) = bus_stranger.nodes.get_mut(&sig.target_peer) {
                let act = target.on_signal(&from, &sig.payload);
                bus_stranger.ingest(&sig.target_peer, act);
            } else if sig.target_peer == "*" {
                let targets: Vec<String> = bus_stranger
                    .nodes
                    .keys()
                    .filter(|k| k.as_str() != from)
                    .cloned()
                    .collect();
                for t in targets {
                    let act = bus_stranger.nodes.get_mut(&t).unwrap().on_signal(&from, &sig.payload);
                    bus_stranger.ingest(&t, act);
                }
            }
        }
        for (_, wire) in &drained_payloads {
            assert!(!wire.contains("203.0.113.55"), "Friend STUN IP leaked: {wire}");
            assert!(!wire.contains("192.168.1.55"), "Friend LAN IP leaked: {wire}");
        }
        assert!(bus_stranger.nodes[friend_id].is_ownership_mismatched());
        assert!(!bus_stranger.nodes[friend_id].has_active_session(stranger_id));
        assert!(bus_stranger
            .nodes
            .get_mut(friend_id)
            .unwrap()
            .seal_unicast(stranger_id, b"nope")
            .is_err());
        assert!(bus_stranger
            .nodes
            .get_mut(friend_id)
            .unwrap()
            .seal_broadcast(b"nope")
            .is_err());
        assert!(bus_stranger.nodes[friend_id]
            .encode_punch_for_peer(stranger_id, false)
            .is_none());
        assert!(bus_stranger.events.iter().any(|(who, ev)| {
            who == friend_id && matches!(ev, VlanEvent::OwnershipMismatch { .. })
        }));

        // 2. Also verify plaintext EncryptionMode::Disabled friend rejects stranger without emitting vlan_endpoints
        let sec_bound_plain = RoomSecurityConfig {
            encryption: EncryptionMode::Disabled,
            expected_owner_pubkey: Some(id_owner.public_key_bytes()),
            ..Default::default()
        };
        let mut plain_friend = RoomAccessCoordinator::new(
            room,
            friend_id.to_string(),
            "Friend".to_string(),
            id_friend.clone(),
            &sec_bound_plain,
            false,
            None,
            Some("203.0.113.55:41000".parse().unwrap()),
            None,
        )
        .unwrap();
        assert!(!plain_friend.is_ownership_satisfied());
        // Attempting to approve or inject vlan_endpoints before owner verification does nothing
        let act_ep = plain_friend.on_signal(
            stranger_id,
            &serde_json::json!({
                "kind": "vlan_endpoints",
                "stun": "198.51.100.99:40001",
            }),
        );
        assert!(act_ep.candidate_updates.is_empty());

        let friend_pk = id_friend.public_key_bytes();
        // 3. Legitimate owner joins -> challenge/proof succeeds, host approves friend, E2EE works
        let mut bus_ok = SimBus::new();
        let owner_id = "peer0001";
        bus_ok.add_node(
            friend_id,
            RoomAccessCoordinator::new(
                room,
                friend_id.to_string(),
                "Friend".to_string(),
                id_friend,
                &sec_bound,
                false,
                None,
                Some("203.0.113.55:41000".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_ok.add_node(
            owner_id,
            RoomAccessCoordinator::new(
                room,
                owner_id.to_string(),
                "Owner".to_string(),
                id_owner,
                &sec_bound,
                true,
                Some(owner_id.to_string()),
                Some("198.51.100.10:40000".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_ok.drain();
        assert!(bus_ok.nodes[friend_id].is_ownership_satisfied());
        assert!(!bus_ok.nodes[friend_id].is_ownership_mismatched());
        // Friend auto-approves the verified owner; Owner still manually approves Friend in open mode
        bus_ok.command(
            owner_id,
            VlanControlCommand::ApprovePeer {
                pubkey: friend_pk,
                add_to_allowlist: false,
            },
        );
        assert!(bus_ok.nodes[owner_id].has_active_session(friend_id));
        assert!(bus_ok.nodes[friend_id].has_active_session(owner_id));
        let ct = bus_ok
            .nodes
            .get_mut(friend_id)
            .unwrap()
            .seal_unicast(owner_id, b"verified-owner-ok")
            .unwrap();
        let (s, pt) = bus_ok.nodes.get_mut(owner_id).unwrap().open_osfe(&ct).unwrap();
        assert_eq!(s, friend_id);
        assert_eq!(pt, b"verified-owner-ok");
    }

    #[test]
    fn non_owner_friends_wait_safely_and_reject_replayed_announce_or_stranger_roster() {
        let room = "REPLAYSAFEP2P2026";
        let id_owner = NodeIdentity::generate();
        let id_co = NodeIdentity::generate();
        let id_f1 = NodeIdentity::generate();
        let id_f2 = NodeIdentity::generate();
        let id_stranger = NodeIdentity::generate();

        let sec = RoomSecurityConfig {
            passphrase: Some("shared-vault-secret".to_string()),
            allowed_pubkeys: vec![
                id_owner.public_key_bytes(),
                id_co.public_key_bytes(),
                id_f1.public_key_bytes(),
                id_f2.public_key_bytes(),
            ],
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: vec![id_co.public_key_bytes()],
            expected_owner_pubkey: Some(id_owner.public_key_bytes()),
            require_manual_approval: false,
            explicit_auto_approve_requested: true,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };

        let mut bus = SimBus::new();
        bus.add_node(
            "peer1111",
            RoomAccessCoordinator::new(
                room,
                "peer1111".to_string(),
                "Friend1".to_string(),
                id_f1,
                &sec,
                false,
                None,
                Some("203.0.113.11:41001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "peer2222",
            RoomAccessCoordinator::new(
                room,
                "peer2222".to_string(),
                "Friend2".to_string(),
                id_f2,
                &sec,
                false,
                None,
                Some("203.0.113.22:41002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        // Both friends wait safely in AwaitingOwner: neither triggers mismatch, neither leaks IPs or starts sessions
        assert!(!bus.nodes["peer1111"].is_ownership_satisfied());
        assert!(!bus.nodes["peer1111"].is_ownership_mismatched());
        assert!(!bus.nodes["peer2222"].is_ownership_satisfied());
        assert!(!bus.nodes["peer2222"].is_ownership_mismatched());
        assert!(!bus.nodes["peer1111"].has_active_session("peer2222"));
        assert!(bus.candidates.is_empty());

        // Replaying a genuine VlanOwnerAnnounce from an offline owner under a stranger's peer_id
        // or sending a stale VlanOwnerProof MUST NOT unlock endpoints!
        let replayed_ann = crate::crypto::sign_owner_announce(
            room,
            "peer0000",
            &id_owner,
            &id_owner.public_key_bytes(),
            &[0x12u8; 16],
        );
        let ann_act = bus.nodes.get_mut("peer1111").unwrap().on_signal(
            "peer0000",
            &serde_json::json!({"kind": "vlan_owner_announce", "announce": replayed_ann}),
        );
        // Friend1 only issues a fresh challenge — still NOT verified!
        assert!(!bus.nodes["peer1111"].is_ownership_satisfied());
        assert!(ann_act
            .signals
            .iter()
            .any(|s| s.payload["kind"] == "vlan_owner_challenge"));

        let stale_proof = crate::crypto::sign_owner_proof(
            room,
            "peer0000",
            &id_owner,
            "peer1111",
            &[0x99u8; 16],
            &id_owner.public_key_bytes(),
        );
        let _ = bus.nodes.get_mut("peer1111").unwrap().on_signal(
            "peer0000",
            &serde_json::json!({"kind": "vlan_owner_proof", "proof": stale_proof}),
        );
        assert!(!bus.nodes["peer1111"].is_ownership_satisfied());
        assert!(!bus.nodes["peer1111"].is_ownership_mismatched());

        // Now allowlisted CoHost joins -> proves ownership via fresh challenge-response -> mesh unlocks!
        bus.add_node(
            "peer0002",
            RoomAccessCoordinator::new(
                room,
                "peer0002".to_string(),
                "CoHost".to_string(),
                id_co,
                &sec,
                true,
                Some("peer0002".to_string()),
                Some("198.51.100.2:40002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();
        assert!(bus.nodes["peer1111"].is_ownership_satisfied());
        assert!(bus.nodes["peer2222"].is_ownership_satisfied());
        assert!(bus.nodes["peer1111"].has_active_session("peer2222"));
        assert!(bus.nodes["peer1111"].has_active_session("peer0002"));

        // Separate test: validly signed roster from the designated mismatched host latches OwnershipMismatch,
        // while a decentralized MQTT node (host_peer_id = None) ignores untrusted stranger rosters without DoS.
        let mut isolated_friend = RoomAccessCoordinator::new(
            room,
            "peer3333".to_string(),
            "Friend3".to_string(),
            NodeIdentity::generate(),
            &sec,
            false,
            Some("peer9999".to_string()),
            Some("203.0.113.33:41003".parse().unwrap()),
            None,
        )
        .unwrap();
        let stranger_roster = crate::crypto::sign_vlan_roster(
            room,
            "peer9999",
            &id_stranger,
            &[0x99u8; 16],
            1,
            Vec::new(),
        );
        let res = isolated_friend.on_signal(
            "peer9999",
            &serde_json::json!({"kind": "vlan_roster", "roster": stranger_roster}),
        );
        assert!(isolated_friend.is_ownership_mismatched());
        assert!(res
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::OwnershipMismatch { .. })));

        let mut mqtt_isolated_friend = RoomAccessCoordinator::new(
            room,
            "peer3334".to_string(),
            "Friend3Mqtt".to_string(),
            NodeIdentity::generate(),
            &sec,
            false,
            None,
            Some("203.0.113.34:41003".parse().unwrap()),
            None,
        )
        .unwrap();
        let mqtt_res = mqtt_isolated_friend.on_signal(
            "peer9999",
            &serde_json::json!({"kind": "vlan_roster", "roster": stranger_roster}),
        );
        assert!(!mqtt_isolated_friend.is_ownership_mismatched());
        assert!(!mqtt_isolated_friend.is_ownership_satisfied());
        assert!(mqtt_res
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

        // The legitimate room owner (local authority) must NOT tear down its own VLAN
        // if a stranger broadcasts a conflicting vlan_owner_announce or vlan_roster.
        let mut owner_node = RoomAccessCoordinator::new(
            room,
            "peer0001".to_string(),
            "Owner".to_string(),
            id_owner.clone(),
            &sec,
            true,
            Some("peer0001".to_string()),
            Some("198.51.100.1:40001".parse().unwrap()),
            None,
        )
        .unwrap();
        let stranger_ann = crate::crypto::sign_owner_announce(
            room,
            "peer9999",
            &id_stranger,
            &id_stranger.public_key_bytes(),
            &[0x44u8; 16],
        );
        let ann_out = owner_node.on_signal(
            "peer9999",
            &serde_json::json!({"kind": "vlan_owner_announce", "announce": stranger_ann}),
        );
        assert!(owner_node.is_ownership_satisfied());
        assert!(!owner_node.is_ownership_mismatched());
        assert!(ann_out
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

        let roster_out = owner_node.on_signal(
            "peer9999",
            &serde_json::json!({"kind": "vlan_roster", "roster": stranger_roster}),
        );
        assert!(owner_node.is_ownership_satisfied());
        assert!(!owner_node.is_ownership_mismatched());
        assert!(roster_out
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));
    }

    #[test]
    fn approved_peer_stays_approved_across_reconnect_with_new_peer_id_and_host_restart() {
        let room = "KEYPERSIST26";
        let sec_open = RoomSecurityConfig::default();
        assert!(sec_open.effective_manual_approval());

        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_stranger = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();

        let host_id = "peer1000";
        let bob_id_1 = "peer2001";
        let bob_id_2 = "peer2002";
        let stranger_id = "peer9001";

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host.clone(),
                &sec_open,
                true,
                Some(host_id.to_string()),
                Some("203.0.113.1:50001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_id_1,
            RoomAccessCoordinator::new(
                room,
                bob_id_1.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec_open,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.2:50002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        assert_eq!(bus.nodes[host_id].pending_peers_snapshot().len(), 1);
        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        assert!(bus.nodes[host_id].has_active_session(bob_id_1));
        assert_eq!(
            bus.nodes[host_id].approved_pubkeys_snapshot(),
            vec![id_bob.public_key_hex()]
        );

        // Bob leaves and reconnects with a brand-new ephemeral peer_id
        let left_act = bus.nodes.get_mut(host_id).unwrap().on_peer_left(bob_id_1, None);
        bus.ingest(host_id, left_act);
        bus.nodes.remove(bob_id_1);

        bus.add_node(
            bob_id_2,
            RoomAccessCoordinator::new(
                room,
                bob_id_2.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec_open,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.2:50003".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        // Bob auto-approved without re-prompting!
        assert!(bus.nodes[host_id].pending_peers_snapshot().is_empty());
        assert!(bus.nodes[host_id].has_active_session(bob_id_2));
        assert!(bus.nodes[bob_id_2].has_active_session(host_id));

        // Now simulate Host restarting with pre-seeded approved_pubkeys (still open/manual room!)
        let sec_restarted = RoomSecurityConfig {
            approved_pubkeys: vec![bob_pk],
            ..Default::default()
        };
        assert!(
            sec_restarted.effective_manual_approval(),
            "approved_pubkeys must NEVER bypass mandatory manual approval for strangers"
        );
        let mut bus_restart = SimBus::new();
        let host_id_2 = "peer1002";
        let bob_id_3 = "peer2003";
        bus_restart.add_node(
            host_id_2,
            RoomAccessCoordinator::new(
                room,
                host_id_2.to_string(),
                "Host".to_string(),
                id_host,
                &sec_restarted,
                true,
                Some(host_id_2.to_string()),
                Some("203.0.113.1:50001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_restart.add_node(
            bob_id_3,
            RoomAccessCoordinator::new(
                room,
                bob_id_3.to_string(),
                "Bob".to_string(),
                id_bob,
                &sec_open,
                false,
                Some(host_id_2.to_string()),
                Some("198.51.100.2:50004".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_restart.add_node(
            stranger_id,
            RoomAccessCoordinator::new(
                room,
                stranger_id.to_string(),
                "Stranger".to_string(),
                id_stranger,
                &sec_open,
                false,
                Some(host_id_2.to_string()),
                Some("192.0.2.99:59999".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus_restart.drain();

        // Remembered Bob auto-connects; unknown Stranger remains Pending with zero IP leak!
        assert!(bus_restart.nodes[host_id_2].has_active_session(bob_id_3));
        assert!(bus_restart.nodes[bob_id_3].has_active_session(host_id_2));
        assert!(!bus_restart.nodes[host_id_2].has_active_session(stranger_id));
        assert_eq!(bus_restart.nodes[host_id_2].pending_peers_snapshot().len(), 1);
        assert_eq!(
            bus_restart.nodes[host_id_2].pending_peers_snapshot()[0].peer_id,
            stranger_id
        );
    }

    #[test]
    fn per_key_revoke_blocks_reconnect_with_new_peer_id_and_revokes_offline_key() {
        let room = "KEYREVOKE26";
        let sec = RoomSecurityConfig::default();

        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_offline = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();
        let offline_pk = id_offline.public_key_bytes();

        let host_id = "peer1000";
        let bob_id_1 = "peer2001";
        let bob_id_2 = "peer2002";
        let offline_id = "peer3001";

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some(host_id.to_string()),
                Some("203.0.113.1:50001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_id_1,
            RoomAccessCoordinator::new(
                room,
                bob_id_1.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.2:50002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: bob_pk,
                add_to_allowlist: false,
            },
        );
        assert!(bus.nodes[host_id].has_active_session(bob_id_1));

        // Revoke Bob by Ed25519 key
        bus.command(host_id, VlanControlCommand::RejectPeer { pubkey: bob_pk });
        assert!(!bus.nodes[host_id].has_active_session(bob_id_1));
        assert!(bus.nodes[host_id].approved_pubkeys_snapshot().is_empty());

        // Bob leaves and tries to reconnect with a brand-new peer_id -> stays rejected!
        let left_act = bus.nodes.get_mut(host_id).unwrap().on_peer_left(bob_id_1, None);
        bus.ingest(host_id, left_act);
        bus.nodes.remove(bob_id_1);

        bus.add_node(
            bob_id_2,
            RoomAccessCoordinator::new(
                room,
                bob_id_2.to_string(),
                "Bob".to_string(),
                id_bob,
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.2:50003".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        assert!(!bus.nodes[host_id].has_active_session(bob_id_2));
        assert!(!bus.nodes[bob_id_2].has_active_session(host_id));
        assert!(bus.nodes[host_id].pending_peers_snapshot().is_empty());

        // Approve and immediately revoke an offline key before that peer ever connects
        bus.command(
            host_id,
            VlanControlCommand::ApprovePeer {
                pubkey: offline_pk,
                add_to_allowlist: false,
            },
        );
        assert_eq!(
            bus.nodes[host_id].approved_pubkeys_snapshot(),
            vec![id_offline.public_key_hex()]
        );
        bus.command(
            host_id,
            VlanControlCommand::RejectPeer { pubkey: offline_pk },
        );
        assert!(bus.nodes[host_id].approved_pubkeys_snapshot().is_empty());
        assert!(bus.events.iter().any(|(who, ev)| {
            who == host_id
                && matches!(ev, VlanEvent::PeerRejected { peer_id, pubkey_hex } if peer_id.is_empty() && pubkey_hex == &id_offline.public_key_hex())
        }));

        bus.add_node(
            offline_id,
            RoomAccessCoordinator::new(
                room,
                offline_id.to_string(),
                "OfflinePeer".to_string(),
                id_offline,
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.3:50004".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();
        assert!(!bus.nodes[host_id].has_active_session(offline_id));
        assert!(!bus.nodes[offline_id].has_active_session(host_id));
    }

    #[test]
    fn superseded_peer_id_with_same_pubkey_is_evicted_on_abrupt_reconnect() {
        let room = "SUPERSESSION26";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let bob_pk = id_bob.public_key_bytes();

        let sec = RoomSecurityConfig {
            passphrase: Some("superseded-room-pass".to_string()),
            allowed_pubkeys: vec![id_host.public_key_bytes(), bob_pk],
            ..Default::default()
        };

        let host_id = "peer1000";
        let bob_pid_1 = "peer2001";
        let bob_pid_2 = "peer2002";
        let bob_pid_bad = "peer2999";

        let mut bus = SimBus::new();
        bus.add_node(
            host_id,
            RoomAccessCoordinator::new(
                room,
                host_id.to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some(host_id.to_string()),
                Some("203.0.113.1:50001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            bob_pid_1,
            RoomAccessCoordinator::new(
                room,
                bob_pid_1.to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec,
                false,
                Some(host_id.to_string()),
                Some("198.51.100.2:50002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();
        assert!(bus.nodes[host_id].has_active_session(bob_pid_1));

        // Wrong-PSK VlanHello claiming Bob's key under a new peer_id MUST NOT evict bob_pid_1
        let bad_hello = build_vlan_hello(room, bob_pid_bad, "FakeBob", &id_bob, &[7u8; 16], None);
        let bad_act = bus.nodes.get_mut(host_id).unwrap().on_signal(
            bob_pid_bad,
            &serde_json::json!({"kind": "vlan_hello", "hello": bad_hello}),
        );
        assert!(bad_act.removed_peers.is_empty());
        assert!(bus.nodes[host_id].has_active_session(bob_pid_1));

        // Bob abruptly switches networks (no on_peer_left!) and reconnects as bob_pid_2
        let bob_2 = RoomAccessCoordinator::new(
            room,
            bob_pid_2.to_string(),
            "Bob".to_string(),
            id_bob,
            &sec,
            false,
            Some(host_id.to_string()),
            Some("198.51.100.9:50009".parse().unwrap()),
            None,
        )
        .unwrap();
        // With SPAKE2, VlanHello carries no plaintext psk_tag so eviction is deferred until the new
        // peer_id completes SPAKE2 handshake authentication.
        let hello2_sig = bob_2
            .initial_actions()
            .signals
            .into_iter()
            .find(|s| s.payload["kind"] == "vlan_hello")
            .unwrap();
        let pre_act = bus
            .nodes
            .get_mut(host_id)
            .unwrap()
            .on_signal(bob_pid_2, &hello2_sig.payload);
        assert!(pre_act.removed_peers.is_empty());
        assert!(bus.nodes[host_id].has_active_session(bob_pid_1));

        bus.nodes.insert(bob_pid_2.to_string(), bob_2);
        bus.ingest(host_id, pre_act);
        bus.drain();
        assert!(!bus.nodes[host_id].has_active_session(bob_pid_1));
        assert!(bus.nodes[host_id].peer_identity_info(bob_pid_1).is_none());
        assert!(bus.nodes[host_id].has_active_session(bob_pid_2));
        assert!(bus.nodes[bob_pid_2].has_active_session(host_id));
        assert!(bus.events.iter().any(|(node, ev)| {
            node == host_id && matches!(ev, VlanEvent::PeerLeft { peer_id } if peer_id == bob_pid_1)
        }));
    }

    #[test]
    fn forged_hs_resp_and_fin_do_not_evict_in_flight_handshakes() {
        let room = "FORGEDHSROOM12";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            encryption: EncryptionMode::Required,
            passphrase: Some("secret-pass".to_string()),
            ..Default::default()
        };
        let mut bus = SimBus::new();
        bus.nodes.insert(
            "host0001".to_string(),
            RoomAccessCoordinator::new(
                room,
                "host0001".to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some("host0001".to_string()),
                Some("198.51.100.1:50001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.nodes.insert(
            "bob00001".to_string(),
            RoomAccessCoordinator::new(
                room,
                "bob00001".to_string(),
                "Bob".to_string(),
                id_bob,
                &sec,
                false,
                Some("host0001".to_string()),
                Some("198.51.100.2:50002".parse().unwrap()),
                None,
            )
            .unwrap(),
        );

        // Exchange hellos + ready + hs_init manually so we can inject forged resp/fin.
        let host_hello = bus.nodes["host0001"]
            .initial_actions()
            .signals
            .into_iter()
            .find(|s| s.payload["kind"] == "vlan_hello")
            .unwrap();
        let bob_hello = bus.nodes["bob00001"]
            .initial_actions()
            .signals
            .into_iter()
            .find(|s| s.payload["kind"] == "vlan_hello")
            .unwrap();
        let host_after = bus.nodes.get_mut("host0001").unwrap().on_signal("bob00001", &bob_hello.payload);
        let bob_after = bus.nodes.get_mut("bob00001").unwrap().on_signal("host0001", &host_hello.payload);

        let init_sig = host_after
            .signals
            .iter()
            .chain(bob_after.signals.iter())
            .find(|s| s.payload["kind"] == "vlan_hs_init")
            .cloned();
        bus.ingest("host0001", host_after);
        bus.ingest("bob00001", bob_after);
        // Deliver hello/ready only, capture hs_init -> hs_resp.
        let mut captured_init = init_sig;
        let mut captured_resp = None;
        let mut captured_fin = None;
        while let Some((src, sig)) = bus.queue.pop_front() {
            let kind = sig.payload["kind"].as_str().unwrap_or("").to_string();
            if kind == "vlan_hs_init" {
                captured_init = Some(sig.clone());
                let act = bus.nodes.get_mut(&sig.target_peer).unwrap().on_signal(&src, &sig.payload);
                for s in act.signals {
                    if s.payload["kind"] == "vlan_hs_resp" {
                        captured_resp = Some((sig.target_peer.clone(), s));
                    } else {
                        bus.queue.push_back((sig.target_peer.clone(), s));
                    }
                }
            } else {
                let act = bus.nodes.get_mut(&sig.target_peer).unwrap().on_signal(&src, &sig.payload);
                for s in act.signals {
                    if s.payload["kind"] == "vlan_hs_resp" {
                        captured_resp = Some((sig.target_peer.clone(), s));
                    } else {
                        bus.queue.push_back((sig.target_peer.clone(), s));
                    }
                }
            }
        }
        let _ = captured_init;
        let (resp_src, legit_resp) = captured_resp.expect("expected legitimate HsResp");
        let resp_target = legit_resp.target_peer.clone();

        // Inject forged HsResp echoing the legitimate init_eph_pk with bad sig.
        let mut forged_resp_payload = legit_resp.payload.clone();
        forged_resp_payload["msg"]["sig"] = serde_json::Value::String("00".repeat(64));
        let forged_act = bus
            .nodes
            .get_mut(&resp_target)
            .unwrap()
            .on_signal(&resp_src, &forged_resp_payload);
        assert!(forged_act
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

        // Legitimate HsResp must still succeed!
        let ok_act = bus
            .nodes
            .get_mut(&resp_target)
            .unwrap()
            .on_signal(&resp_src, &legit_resp.payload);
        for s in ok_act.signals {
            if s.payload["kind"] == "vlan_hs_fin" {
                captured_fin = Some((resp_target.clone(), s));
            }
        }
        assert!(bus.nodes[&resp_target].has_active_session(&resp_src));

        // Inject forged HsFin echoing legitimate ephemeral keys with tampered ciphertext.
        let (fin_src, legit_fin) = captured_fin.expect("expected legitimate HsFin");
        let fin_target = legit_fin.target_peer.clone();
        let mut forged_fin_payload = legit_fin.payload.clone();
        forged_fin_payload["msg"]["sealed_material_hex"] = serde_json::Value::String("ff".repeat(32));
        let forged_fin_act = bus
            .nodes
            .get_mut(&fin_target)
            .unwrap()
            .on_signal(&fin_src, &forged_fin_payload);
        assert!(forged_fin_act
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

        // Legitimate HsFin must still succeed!
        bus.nodes
            .get_mut(&fin_target)
            .unwrap()
            .on_signal(&fin_src, &legit_fin.payload);
        assert!(bus.nodes[&fin_target].has_active_session(&fin_src));
    }

    #[test]
    fn invalid_headless_osfe_packets_do_not_allocate_rx_windows() {
        let sec = RoomSecurityConfig {
            encryption: EncryptionMode::Required,
            passphrase: Some("headless-pass".to_string()),
            ..Default::default()
        };
        let coord = RoomAccessCoordinator::new(
            "HEADLESS01",
            "local001".to_string(),
            "Local".to_string(),
            NodeIdentity::generate(),
            &sec,
            false,
            None,
            None,
            None,
        )
        .unwrap();

        let psk = RoomPsk::derive("HEADLESS01", "wrong-pass").unwrap();
        for i in 0..32u32 {
            let fake_peer = format!("fake{i:04x}");
            let key = psk.derive_headless_sender_key("HEADLESS01", &fake_peer, 1);
            let frame = seal_osfe_frame(&key, OsfeKind::Unicast, &fake_peer, 0, b"boom").unwrap();
            assert!(coord.open_osfe(&frame).is_err());
        }
        assert_eq!(coord.headless_rx_windows.lock().unwrap().len(), 0);
    }

    #[test]
    fn invalid_owner_proof_emits_auth_failed_without_latching_mismatch() {
        let owner = NodeIdentity::generate();
        let guest = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            encryption: EncryptionMode::Required,
            expected_owner_pubkey: Some(owner.public_key_bytes()),
            ..Default::default()
        };
        let mut coord = RoomAccessCoordinator::new(
            "OWNERROOM1",
            "guest001".to_string(),
            "Guest".to_string(),
            guest,
            &sec,
            false,
            None,
            None,
            None,
        )
        .unwrap();

        let nonce = [0x5Au8; 16];
        coord
            .pending_owner_challenges
            .insert("host0001".to_string(), nonce);
        let forged = VlanOwnerProof {
            room_code: "OWNERROOM1".to_string(),
            authority_peer_id: "host0001".to_string(),
            authority_pk: owner.public_key_hex(),
            challenger_peer_id: "guest001".to_string(),
            challenge_nonce: hex::encode(nonce),
            owner_pk: owner.public_key_hex(),
            sig: hex::encode([0x11u8; 64]),
        };

        let act = coord.handle_owner_proof("host0001", forged);
        assert!(act
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));
        assert!(
            !coord.is_ownership_mismatched(),
            "forged owner proof must not latch permanent OwnershipState::Mismatch"
        );
    }

    #[test]
    fn headless_static_psk_gating_and_session_epoch() {
        let room = "HEADLESSEPOCH1";
        let id_a = NodeIdentity::generate();
        let id_b = NodeIdentity::generate();
        let sec_ok = RoomSecurityConfig {
            passphrase: Some("headless-secret-pass".to_string()),
            encryption: EncryptionMode::Required,
            ..Default::default()
        };

        let mut a = RoomAccessCoordinator::new(
            room,
            "peeraaaa".to_string(),
            "A".to_string(),
            id_a,
            &sec_ok,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        let mut b = RoomAccessCoordinator::new(
            room,
            "peerbbbb".to_string(),
            "B".to_string(),
            id_b,
            &sec_ok,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        // Before opt-in, headless frames are rejected
        a.set_headless_static_psk_enabled(true).unwrap();
        let frame = a.seal_unicast("headless", b"epoch-check").unwrap();
        assert!(b.open_osfe(&frame).is_err());

        b.set_headless_static_psk_enabled(true).unwrap();
        assert_ne!(a.headless_session_epoch, b.headless_session_epoch);
        let (sender, pt) = b.open_osfe(&frame).unwrap();
        assert_eq!(sender, "peeraaaa");
        assert_eq!(pt, b"epoch-check");

        // Strict gating rejects allowlist, owner, co-host, and manual approval configs
        let friend = NodeIdentity::generate();
        for bad_sec in [
            RoomSecurityConfig {
                passphrase: Some("pw".to_string()),
                allowed_pubkeys: vec![friend.public_key_bytes()],
                ..Default::default()
            },
            RoomSecurityConfig {
                passphrase: Some("pw".to_string()),
                expected_owner_pubkey: Some(friend.public_key_bytes()),
                ..Default::default()
            },
            RoomSecurityConfig {
                passphrase: Some("pw".to_string()),
                co_host_pubkeys: vec![friend.public_key_bytes()],
                ..Default::default()
            },
            RoomSecurityConfig {
                passphrase: Some("pw".to_string()),
                require_manual_approval: true,
                ..Default::default()
            },
        ] {
            let mut c = RoomAccessCoordinator::new(
                room,
                "peercccc".to_string(),
                "C".to_string(),
                NodeIdentity::generate(),
                &bad_sec,
                false,
                None,
                None,
                None,
            )
            .unwrap();
            assert!(
                c.set_headless_static_psk_enabled(true).is_err(),
                "headless static-PSK must reject conflicting access-control config"
            );
        }
    }

    #[test]
    fn replay_protection_rejects_stale_roster_and_replayed_hello_nonce() {
        let room = "REPLAYTESTROOM";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            encryption: EncryptionMode::Required,
            expected_owner_pubkey: Some(id_host.public_key_bytes()),
            ..Default::default()
        };

        let mut host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let mut bob = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();

        // Replay of the exact same VlanHello nonce is ignored
        let hello = bob
            .initial_actions()
            .signals
            .into_iter()
            .find(|s| s.payload["kind"] == "vlan_hello")
            .unwrap()
            .payload;
        let first = host.on_signal("bob00001", &hello);
        assert!(first
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerPendingApproval { .. })));
        let replay = host.on_signal("bob00001", &hello);
        assert!(replay.events.is_empty() && replay.signals.is_empty());

        // Stale VlanRoster (roster_epoch <= last_seen) is rejected
        let host_hello = host.build_hello_signal("bob00001").payload;
        let _ = bob.on_signal("host0001", &host_hello);
        let host_nonce = host.local_hello_nonce;
        bob.pinned_host_pk = Some(id_host.public_key_bytes());
        bob.verified_authority_peers.insert("host0001".to_string());
        bob.ownership_state = OwnershipState::Verified {
            owner_hex: id_host.public_key_hex(),
            verified_by_peer_id: "host0001".to_string(),
            verified_by_pk_hex: id_host.public_key_hex(),
        };
        let roster_v5 = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &host_nonce,
            5,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &host_nonce,
                    "bob00001",
                    &id_bob.public_key_bytes(),
                    5,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &host_nonce,
                    "peernew1",
                    &NodeIdentity::generate().public_key_bytes(),
                    5,
                ),
            ],
        );
        let _ = bob.handle_roster(roster_v5);
        assert_eq!(bob.peer_roster_epochs.get(&id_host.public_key_bytes()), Some(&5));

        let stale_roster_v4 = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &host_nonce,
            4,
            vec![sign_approval_voucher_for_epoch(
                room,
                "host0001",
                &id_host,
                &host_nonce,
                "bob00001",
                &id_bob.public_key_bytes(),
                4,
            )],
        );
        let stale_act = bob.handle_roster(stale_roster_v4);
        assert!(stale_act.approval_updates.is_empty());
        assert_eq!(bob.peer_roster_epochs.get(&id_host.public_key_bytes()), Some(&5));
    }

    #[test]
    fn broadcast_key_rotation_on_revoke_blocks_revoked_peer() {
        let room = "BCASTROTATEROOM";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_carol = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            encryption: EncryptionMode::Required,
            ..Default::default()
        };

        let mut bus = SimBus::new();
        bus.add_node(
            "host0001",
            RoomAccessCoordinator::new(
                room,
                "host0001".to_string(),
                "Host".to_string(),
                id_host,
                &sec,
                true,
                Some("host0001".to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "bob00001",
            RoomAccessCoordinator::new(
                room,
                "bob00001".to_string(),
                "Bob".to_string(),
                id_bob.clone(),
                &sec,
                false,
                Some("host0001".to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "carol001",
            RoomAccessCoordinator::new(
                room,
                "carol001".to_string(),
                "Carol".to_string(),
                id_carol.clone(),
                &sec,
                false,
                Some("host0001".to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.drain();

        let app_bob = bus.nodes.get_mut("host0001").unwrap().handle_command(
            VlanControlCommand::ApprovePeer {
                pubkey: id_bob.public_key_bytes(),
                add_to_allowlist: false,
            },
        );
        bus.ingest("host0001", app_bob);
        let app_carol = bus.nodes.get_mut("host0001").unwrap().handle_command(
            VlanControlCommand::ApprovePeer {
                pubkey: id_carol.public_key_bytes(),
                add_to_allowlist: false,
            },
        );
        bus.ingest("host0001", app_carol);
        bus.drain();

        // Capture Carol's old session view before revocation
        let old_bcast_key_for_carol = bus.nodes["host0001"].local_broadcast_key;
        let pre_frame = bus.nodes["host0001"].seal_broadcast(b"pre-revoke").unwrap();
        assert_eq!(bus.nodes["bob00001"].open_osfe(&pre_frame).unwrap().1, b"pre-revoke");
        assert_eq!(bus.nodes["carol001"].open_osfe(&pre_frame).unwrap().1, b"pre-revoke");

        // Revoke Carol -> rotates host local_broadcast_key and sends vlan_bcast_key_rotate to Bob
        let rej = bus.nodes.get_mut("host0001").unwrap().handle_command(
            VlanControlCommand::RejectPeer {
                pubkey: id_carol.public_key_bytes(),
            },
        );
        assert!(
            rej.signals
                .iter()
                .any(|s| s.target_peer == "bob00001" && s.payload["kind"] == "vlan_bcast_key_rotate"),
            "revoking Carol must rotate and deliver new broadcast key to Bob"
        );
        assert!(
            !rej.signals
                .iter()
                .any(|s| s.target_peer == "carol001" && s.payload["kind"] == "vlan_bcast_key_rotate"),
            "revoked peer Carol must NOT receive the rotated broadcast key"
        );
        assert_ne!(
            bus.nodes["host0001"].local_broadcast_key,
            old_bcast_key_for_carol
        );
        bus.ingest("host0001", rej);
        bus.drain();

        let post_frame = bus.nodes["host0001"].seal_broadcast(b"post-revoke").unwrap();
        assert_eq!(
            bus.nodes["bob00001"].open_osfe(&post_frame).unwrap().1,
            b"post-revoke"
        );
        assert!(
            bus.nodes["carol001"].open_osfe(&post_frame).is_err(),
            "revoked peer Carol must NOT decrypt post-revoke broadcasts"
        );
    }

    #[test]
    fn security_batch2_roster_sig_epoch_mismatch_unbound_host_and_peer_id() {
        let room = "BATCH2TESTROOM26";
        let id_owner = NodeIdentity::generate();
        let id_co = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_eve = NodeIdentity::generate();

        // 1. Invalid peer_id containing MQTT wildcard/NUL dropped cleanly
        let sec_open = RoomSecurityConfig::default();
        let mut open_node = RoomAccessCoordinator::new(
            room,
            "node0001".to_string(),
            "Node".to_string(),
            id_bob.clone(),
            &sec_open,
            false,
            None,
            None,
            None,
        )
        .unwrap();
        let bad_act = open_node.on_signal("bad#peer", &serde_json::json!({"kind": "vlan_hello"}));
        assert!(bad_act.events.is_empty() && bad_act.signals.is_empty());
        assert!(!is_valid_peer_id("bad\0id12"));

        // 2. Unbound room with host_peer_id = None refuses untrusted self-promoted roster
        let eve_nonce = [0xeeu8; 16];
        let eve_roster = crate::crypto::sign_vlan_roster(
            room,
            "eve00001",
            &id_eve,
            &eve_nonce,
            1,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    "eve00001",
                    &id_eve,
                    &eve_nonce,
                    "eve00001",
                    &id_eve.public_key_bytes(),
                    1,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    "eve00001",
                    &id_eve,
                    &eve_nonce,
                    "node0001",
                    &id_bob.public_key_bytes(),
                    1,
                ),
            ],
        );
        let _ = open_node.handle_roster(eve_roster);
        assert!(open_node.host_peer_id.is_none());
        assert!(open_node.deferred_roster.is_none());

        // 3. Invalidly-signed stranger roster does NOT latch OwnershipMismatch
        let mut sec_bound = RoomSecurityConfig::default();
        sec_bound.expected_owner_pubkey = Some(id_owner.public_key_bytes());
        sec_bound.co_host_pubkeys = vec![id_co.public_key_bytes()];
        let mut bound_friend = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &sec_bound,
            false,
            Some("ownr0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let mut bogus_roster =
            crate::crypto::sign_vlan_roster(room, "eve00001", &id_eve, &eve_nonce, 1, Vec::new());
        bogus_roster.roster_sig = "00".repeat(64);
        let _ = bound_friend.handle_roster(bogus_roster);
        assert!(!bound_friend.is_ownership_mismatched());

        // 4. Forged owner proof does NOT delete pending_owner_challenges
        let _ = bound_friend.issue_owner_challenge("ownr0001");
        let nonce_bytes = bound_friend.pending_owner_challenges["ownr0001"];
        let forged_proof = crate::crypto::VlanOwnerProof {
            room_code: room.to_string(),
            authority_peer_id: "ownr0001".to_string(),
            authority_pk: id_owner.public_key_hex(),
            owner_pk: id_owner.public_key_hex(),
            challenger_peer_id: "bob00001".to_string(),
            challenge_nonce: hex::encode(nonce_bytes),
            sig: "00".repeat(64),
        };
        let _ = bound_friend.handle_owner_proof("ownr0001", forged_proof);
        assert!(bound_friend.pending_owner_challenges.contains_key("ownr0001"));
        assert!(!bound_friend.is_ownership_mismatched());
    }

    #[test]
    fn co_host_roster_rejects_bad_sig_stale_epoch_and_primary_revocation() {
        let room = "COHOSTSIGROOM26";
        let id_host = NodeIdentity::generate();
        let id_co = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_eve = NodeIdentity::generate();

        let mut sec = RoomSecurityConfig::default();
        sec.require_manual_approval = true;
        sec.co_host_pubkeys = vec![id_co.public_key_bytes()];
        let mut bob = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let co = RoomAccessCoordinator::new(
            room,
            "coht0001".to_string(),
            "CoHost".to_string(),
            id_co.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let eve = RoomAccessCoordinator::new(
            room,
            "eve00001".to_string(),
            "Eve".to_string(),
            id_eve.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();

        for h in [
            host.build_hello_signal("bob00001").payload,
            co.build_hello_signal("bob00001").payload,
            eve.build_hello_signal("bob00001").payload,
        ] {
            let pid = h["hello"]["peer_id"].as_str().unwrap().to_string();
            let _ = bob.on_signal(&pid, &h);
        }

        // Primary host approves Bob & Eve at epoch 1, then revokes Eve at epoch 2.
        let host_nonce = host.local_hello_nonce;
        let co_nonce = co.local_hello_nonce;
        let r1 = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &host_nonce,
            1,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &host_nonce,
                    "bob00001",
                    &id_bob.public_key_bytes(),
                    1,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &host_nonce,
                    "eve00001",
                    &id_eve.public_key_bytes(),
                    1,
                ),
            ],
        );
        let _ = bob.handle_roster(r1);
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Approved);

        let r2 = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &host_nonce,
            2,
            vec![sign_approval_voucher_for_epoch(
                room,
                "host0001",
                &id_host,
                &host_nonce,
                "bob00001",
                &id_bob.public_key_bytes(),
                2,
            )],
        );
        let _ = bob.handle_roster(r2);
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Pending);
        assert!(bob.primary_revoked_pubkeys.contains(&id_eve.public_key_bytes()));

        // Co-host roster with bad signature must be rejected.
        let mut co_bad = crate::crypto::sign_vlan_roster(
            room,
            "coht0001",
            &id_co,
            &co_nonce,
            5,
            vec![sign_approval_voucher_for_epoch(
                room,
                "coht0001",
                &id_co,
                &co_nonce,
                "bob00001",
                &id_bob.public_key_bytes(),
                5,
            )],
        );
        co_bad.roster_sig = "00".repeat(64);
        let _ = bob.handle_roster(co_bad);
        assert!(bob.peer_roster_epochs.get(&id_co.public_key_bytes()).is_none());

        // Valid co-host roster trying to re-approve primary-revoked Eve must NOT re-approve Eve.
        let co_reapprove = crate::crypto::sign_vlan_roster(
            room,
            "coht0001",
            &id_co,
            &co_nonce,
            5,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    "coht0001",
                    &id_co,
                    &co_nonce,
                    "bob00001",
                    &id_bob.public_key_bytes(),
                    5,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    "coht0001",
                    &id_co,
                    &co_nonce,
                    "eve00001",
                    &id_eve.public_key_bytes(),
                    5,
                ),
            ],
        );
        let _ = bob.handle_roster(co_reapprove);
        assert_eq!(bob.peer_roster_epochs.get(&id_co.public_key_bytes()), Some(&5));
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Pending);
    }

    #[test]
    fn signed_bridge_announce_verifies_filters_and_clears_on_disconnect() {
        let room = "BRIDGETEST2026";
        let id_host = NodeIdentity::generate();
        let id_alice = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let mut bus = SimBus::new();
        let host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &RoomSecurityConfig::default(),
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let alice = RoomAccessCoordinator::new(
            room,
            "alic0001".to_string(),
            "Alice".to_string(),
            id_alice.clone(),
            &RoomSecurityConfig::default(),
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let bob = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &RoomSecurityConfig::default(),
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        bus.add_node("host0001", host);
        bus.add_node("alic0001", alice);
        bus.add_node("bob00001", bob);
        bus.drain();
        bus.command(
            "host0001",
            VlanControlCommand::ApprovePeer {
                pubkey: id_alice.public_key_bytes(),
                add_to_allowlist: false,
            },
        );
        bus.command(
            "host0001",
            VlanControlCommand::ApprovePeer {
                pubkey: id_bob.public_key_bytes(),
                add_to_allowlist: false,
            },
        );
        bus.drain();

        let bridge_cfg = crate::bridge::LanBridgeConfig {
            enabled: true,
            rules: vec![crate::bridge::LanBridgeRule {
                label: "Alice NAS".to_string(),
                enabled: true,
                target_cidr: crate::bridge::Ipv4Cidr::parse_str("192.168.1.50").unwrap(),
                protocol: crate::presets::RuleProtocol::Tcp,
                port_range: crate::presets::PortRange::single(445),
                virtual_port: Some(445),
                allowed_peer: crate::bridge::BridgePeerAccess::SpecificPeers {
                    pubkeys_hex: vec![id_alice.public_key_hex()],
                },
            }],
        };
        let actions = bus
            .nodes
            .get_mut("host0001")
            .unwrap()
            .set_local_bridge_config(bridge_cfg);
        bus.ingest("host0001", actions);
        bus.drain();

        let pt = crate::transport::PeerTable::with_subnet(crate::transport::DEFAULT_SUBNET_BASE);
        let alice_routes = bus
            .nodes
            .get("alic0001")
            .unwrap()
            .advertised_bridge_routes_snapshot(&pt);
        let bob_routes = bus
            .nodes
            .get("bob00001")
            .unwrap()
            .advertised_bridge_routes_snapshot(&pt);
        assert_eq!(alice_routes.len(), 1);
        assert_eq!(alice_routes[0].label, "Alice NAS");
        assert!(bob_routes.is_empty());

        // Stale epoch replay (sealed with the active E2EE session) must be ignored
        let stale_sealed = bus
            .nodes
            .get("host0001")
            .unwrap()
            .sessions
            .get("alic0001")
            .unwrap()
            .seal_bridge_announce(room, "host0001", "alic0001", 1, &[])
            .unwrap();
        bus.nodes.get_mut("alic0001").unwrap().on_signal(
            "host0001",
            &serde_json::json!({ "kind": "vlan_bridge_announce_v2", "msg": stale_sealed }),
        );
        assert_eq!(
            bus.nodes
                .get("alic0001")
                .unwrap()
                .advertised_bridge_routes_snapshot(&pt)
                .len(),
            1
        );

        // Plaintext legacy vlan_bridge_announce must be rejected
        let legacy_plain = crate::crypto::sign_vlan_bridge_announce(
            room,
            "host0001",
            &id_host,
            99,
            Vec::new(),
        );
        bus.nodes.get_mut("alic0001").unwrap().on_signal(
            "host0001",
            &serde_json::json!({ "kind": "vlan_bridge_announce", "announce": legacy_plain }),
        );
        assert_eq!(
            bus.nodes
                .get("alic0001")
                .unwrap()
                .advertised_bridge_routes_snapshot(&pt)
                .len(),
            1
        );

        // Disconnect clears advertised routes
        let _ = bus
            .nodes
            .get_mut("alic0001")
            .unwrap()
            .on_peer_left("host0001", None);
        assert!(bus
            .nodes
            .get("alic0001")
            .unwrap()
            .advertised_bridge_routes_snapshot(&pt)
            .is_empty());
    }

    #[test]
    fn wrong_passphrase_with_approved_pubkey_never_emits_peer_approved_or_roster() {
        let room = "PSKORDER01";
        let id_host = NodeIdentity::generate();
        let id_guest = NodeIdentity::generate();
        let guest_pk = id_guest.public_key_bytes();

        let host_sec = RoomSecurityConfig {
            passphrase: Some("correct-horse-battery".to_string()),
            approved_pubkeys: vec![guest_pk],
            ..Default::default()
        };
        let wrong_sec = RoomSecurityConfig {
            passphrase: Some("wrong-passphrase-999".to_string()),
            ..Default::default()
        };

        let mut bus = SimBus::new();
        let host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host,
            &host_sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let guest = RoomAccessCoordinator::new(
            room,
            "gsts0001".to_string(),
            "Imposter".to_string(),
            id_guest,
            &wrong_sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();

        bus.add_node("host0001", host);
        bus.add_node("gsts0001", guest);
        bus.drain();

        let host_events: Vec<&VlanEvent> = bus
            .events
            .iter()
            .filter(|(id, _)| id == "host0001")
            .map(|(_, ev)| ev)
            .collect();
        assert!(
            !host_events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerApproved { .. })),
            "host must NEVER emit PeerApproved before SPAKE2 succeeds: {host_events:?}"
        );
        assert!(
            bus.events
                .iter()
                .any(|(_, e)| matches!(e, VlanEvent::PeerAuthFailed { .. })),
            "expected PeerAuthFailed on SPAKE2 mismatch: {:?}",
            bus.events
        );
        let host_node = bus.nodes.get("host0001").unwrap();
        assert_eq!(
            host_node.peers.get("gsts0001").unwrap().approval,
            PeerApprovalState::Pending
        );
        assert!(!host_node.sessions.contains_key("gsts0001"));
    }

    #[test]
    fn bridge_announce_is_rejected_without_e2ee_session() {
        let room = "BRNOE2EE01";
        let id_host = NodeIdentity::generate();
        let id_alice = NodeIdentity::generate();
        let mut bus = SimBus::new();
        let host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &RoomSecurityConfig::default(),
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let alice = RoomAccessCoordinator::new(
            room,
            "alic0001".to_string(),
            "Alice".to_string(),
            id_alice,
            &RoomSecurityConfig::default(),
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        bus.add_node("host0001", host);
        bus.add_node("alic0001", alice);
        bus.drain();

        // No E2EE session yet: plaintext bridge announce must be ignored completely.
        let ann = crate::crypto::sign_vlan_bridge_announce(
            room,
            "host0001",
            &id_host,
            1,
            vec![crate::bridge::BridgeAdvertisedEntry {
                label: "SecretNAS".to_string(),
                target_cidr: crate::bridge::Ipv4Cidr::parse_str("192.168.1.50").unwrap(),
                protocol: crate::presets::RuleProtocol::Tcp,
                port_range: crate::presets::PortRange::single(445),
                virtual_port: Some(445),
                routable: true,
            }],
        );
        bus.nodes.get_mut("alic0001").unwrap().on_signal(
            "host0001",
            &serde_json::json!({ "kind": "vlan_bridge_announce", "announce": ann }),
        );
        let pt = crate::transport::PeerTable::with_subnet(crate::transport::DEFAULT_SUBNET_BASE);
        assert!(bus
            .nodes
            .get("alic0001")
            .unwrap()
            .advertised_bridge_routes_snapshot(&pt)
            .is_empty());
    }

    #[test]
    fn refresh_local_network_endpoints_rehandshakes_without_replay_rejection() {
        for use_psk in [false, true] {
            let room = if use_psk { "ROAMPSK2026A" } else { "ROAMALW2026A" };
            let id_a = NodeIdentity::generate();
            let id_b = NodeIdentity::generate();
            let sec = RoomSecurityConfig {
                passphrase: use_psk.then(|| "roam-test-pass-2026".to_string()),
                allowed_pubkeys: vec![id_a.public_key_bytes(), id_b.public_key_bytes()],
                approved_pubkeys: Vec::new(),
                co_host_pubkeys: Vec::new(),
                expected_owner_pubkey: None,
                require_manual_approval: false,
                explicit_auto_approve_requested: true,
                encryption: EncryptionMode::Required,
                identity_path: None,
                identity_override: None,
            };

            let old_a_stun: SocketAddr = "198.51.100.10:40001".parse().unwrap();
            let old_a_lan: SocketAddr = "192.168.1.10:40001".parse().unwrap();
            let new_a_stun: SocketAddr = "203.0.113.55:51234".parse().unwrap();
            let new_a_v6: SocketAddr = "[2606:4700::55]:51235".parse().unwrap();
            let b_stun: SocketAddr = "198.51.100.20:40002".parse().unwrap();

            let mut bus = SimBus::new();
            let node_a = RoomAccessCoordinator::new(
                room,
                "aaaa1111".to_string(),
                "Alice".to_string(),
                id_a,
                &sec,
                true,
                Some("aaaa1111".to_string()),
                Some(old_a_stun),
                Some(old_a_lan),
            )
            .unwrap();
            let node_b = RoomAccessCoordinator::new(
                room,
                "bbbb2222".to_string(),
                "Bob".to_string(),
                id_b,
                &sec,
                false,
                Some("aaaa1111".to_string()),
                Some(b_stun),
                None,
            )
            .unwrap();
            bus.add_node("aaaa1111", node_a);
            bus.add_node("bbbb2222", node_b);
            bus.drain();

            assert!(bus.nodes["aaaa1111"].has_active_session("bbbb2222"));
            assert!(bus.nodes["bbbb2222"].has_active_session("aaaa1111"));
            let old_nonce = bus.nodes["aaaa1111"].local_hello_nonce();
            bus.events.clear();

            // Simulate Alice switching networks (e.g. Wi-Fi -> 4G)
            let refresh_actions = bus
                .nodes
                .get_mut("aaaa1111")
                .unwrap()
                .refresh_local_network_endpoints(Some(new_a_stun), None, vec![new_a_v6]);
            assert_ne!(
                bus.nodes["aaaa1111"].local_hello_nonce(),
                old_nonce,
                "local_hello_nonce must rotate on refresh (use_psk={use_psk})"
            );
            assert!(!bus.nodes["aaaa1111"].has_active_session("bbbb2222"));
            bus.ingest("aaaa1111", refresh_actions);
            bus.drain();

            assert!(
                !bus.events
                    .iter()
                    .any(|(_, e)| matches!(e, VlanEvent::PeerAuthFailed { .. })),
                "re-handshake after refresh must not trigger PeerAuthFailed (use_psk={use_psk}): {:?}",
                bus.events
            );
            assert!(bus.nodes["aaaa1111"].has_active_session("bbbb2222"));
            assert!(bus.nodes["bbbb2222"].has_active_session("aaaa1111"));

            let b_session_ev = bus.events.iter().rev().find_map(|(id, ev)| {
                if id == "bbbb2222" {
                    if let VlanEvent::PeerSessionEstablished {
                        peer_id,
                        candidates,
                    } = ev
                    {
                        if peer_id == "aaaa1111" {
                            return Some(candidates.clone());
                        }
                    }
                }
                None
            });
            let cands = b_session_ev.expect("Bob must re-establish session with Alice's new candidates");
            assert!(cands.contains(&new_a_stun), "missing new IPv4 candidate: {cands:?}");
            assert!(cands.contains(&new_a_v6), "missing new IPv6 candidate: {cands:?}");
            assert!(!cands.contains(&old_a_stun), "stale STUN candidate leaked: {cands:?}");
            assert!(!cands.contains(&old_a_lan), "stale LAN candidate leaked: {cands:?}");
        }
    }

    #[test]
    fn stranger_announce_roster_and_proof_cannot_dos_owner_bound_room() {
        let room = "OWNERDOS2026A";
        let id_owner = NodeIdentity::generate();
        let id_friend = NodeIdentity::generate();
        let id_stranger = NodeIdentity::generate();
        let owner_pk = id_owner.public_key_bytes();
        let friend_pk = id_friend.public_key_bytes();

        let sec_bound = RoomSecurityConfig {
            passphrase: None,
            allowed_pubkeys: vec![owner_pk, friend_pk],
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: Some(owner_pk),
            require_manual_approval: false,
            explicit_auto_approve_requested: false,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };
        let sec_stranger = RoomSecurityConfig::default();

        // Case A: Relay-designated host is the real owner ("ownr0001").
        // Stranger ("stgr0001") cannot challenge-bait or latch OwnershipMismatch.
        {
            let mut friend = RoomAccessCoordinator::new(
                room,
                "frnd0001".to_string(),
                "Friend".to_string(),
                id_friend.clone(),
                &sec_bound,
                false,
                Some("ownr0001".to_string()),
                Some("203.0.113.77:41000".parse().unwrap()),
                None,
            )
            .unwrap();
            let stranger_hello = crate::crypto::build_vlan_hello(
                room,
                "stgr0001",
                "Stranger",
                &id_stranger,
                &[0x11u8; 16],
                None,
            );
            let act_h = friend.on_signal(
                "stgr0001",
                &serde_json::json!({ "kind": "vlan_hello", "hello": stranger_hello }),
            );
            assert!(
                !act_h.signals.iter().any(|s| {
                    s.target_peer == "stgr0001"
                        && s.payload.get("kind").and_then(Value::as_str)
                            == Some("vlan_owner_challenge")
                }),
                "must not issue owner challenge to non-host stranger: {:?}",
                act_h.signals
            );
            assert!(act_h
                .signals
                .iter()
                .all(|s| !s.payload.to_string().contains("203.0.113.77")));

            let stranger_ann = crate::crypto::sign_owner_announce(
                room,
                "stgr0001",
                &id_stranger,
                &id_stranger.public_key_bytes(),
                &[0x22u8; 16],
            );
            let act_a = friend.on_signal(
                "stgr0001",
                &serde_json::json!({ "kind": "vlan_owner_announce", "announce": stranger_ann }),
            );
            assert!(
                !friend.is_ownership_mismatched(),
                "non-host stranger announce must not latch OwnershipMismatch"
            );
            assert!(act_a
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

            let stranger_roster = crate::crypto::sign_vlan_roster(
                room,
                "stgr0001",
                &id_stranger,
                &[0x11u8; 16],
                1,
                Vec::new(),
            );
            let act_r = friend.on_signal(
                "stgr0001",
                &serde_json::json!({ "kind": "vlan_roster", "roster": stranger_roster }),
            );
            assert!(
                !friend.is_ownership_mismatched(),
                "non-host stranger roster must not latch OwnershipMismatch"
            );
            assert!(act_r
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

            // Even if a pending challenge existed for a non-host peer, its proof must not latch mismatch.
            let _ = friend.issue_owner_challenge("stgr0001");
            let nonce = friend.pending_owner_challenges["stgr0001"];
            let stranger_proof = crate::crypto::sign_owner_proof(
                room,
                "stgr0001",
                &id_stranger,
                "frnd0001",
                &nonce,
                &id_stranger.public_key_bytes(),
            );
            let act_p = friend.on_signal(
                "stgr0001",
                &serde_json::json!({ "kind": "vlan_owner_proof", "proof": stranger_proof }),
            );
            assert!(
                !friend.is_ownership_mismatched(),
                "non-host stranger proof must not latch OwnershipMismatch"
            );
            assert!(act_p
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

            // Real owner still verifies and establishes session cleanly.
            let mut bus = SimBus::new();
            bus.add_node("frnd0001", friend);
            bus.add_node(
                "ownr0001",
                RoomAccessCoordinator::new(
                    room,
                    "ownr0001".to_string(),
                    "Owner".to_string(),
                    id_owner.clone(),
                    &sec_bound,
                    true,
                    Some("ownr0001".to_string()),
                    Some("198.51.100.10:40001".parse().unwrap()),
                    None,
                )
                .unwrap(),
            );
            bus.drain();
            assert!(bus.nodes["frnd0001"].is_ownership_satisfied());
            assert!(bus.nodes["frnd0001"].has_active_session("ownr0001"));
        }

        // Case B: Decentralized MQTT (host_peer_id = None).
        // Stranger cannot challenge-bait or latch OwnershipMismatch; zero IP leak; real owner still works.
        {
            let mut bus = SimBus::new();
            bus.add_node(
                "frnd0002",
                RoomAccessCoordinator::new(
                    room,
                    "frnd0002".to_string(),
                    "Friend2".to_string(),
                    id_friend,
                    &sec_bound,
                    false,
                    None,
                    Some("203.0.113.88:41000".parse().unwrap()),
                    None,
                )
                .unwrap(),
            );
            bus.add_node(
                "stgr0002",
                RoomAccessCoordinator::new(
                    room,
                    "stgr0002".to_string(),
                    "Stranger2".to_string(),
                    id_stranger.clone(),
                    &sec_stranger,
                    true,
                    Some("stgr0002".to_string()),
                    Some("192.0.2.99:40000".parse().unwrap()),
                    None,
                )
                .unwrap(),
            );
            while let Some((from, sig)) = bus.queue.pop_front() {
                if from == "frnd0002" {
                    assert!(
                        !sig.payload.to_string().contains("203.0.113.88"),
                        "MQTT friend leaked IP before owner verification: {}",
                        sig.payload
                    );
                    assert!(
                        !(sig.target_peer == "stgr0002"
                            && sig.payload.get("kind").and_then(Value::as_str)
                                == Some("vlan_owner_challenge")),
                        "MQTT friend must not issue owner challenge to untrusted stranger"
                    );
                }
                let targets: Vec<String> = if sig.target_peer == "*" {
                    bus.nodes
                        .keys()
                        .filter(|k| k.as_str() != from)
                        .cloned()
                        .collect()
                } else if bus.nodes.contains_key(&sig.target_peer) {
                    vec![sig.target_peer.clone()]
                } else {
                    Vec::new()
                };
                for t in targets {
                    let act = bus.nodes.get_mut(&t).unwrap().on_signal(&from, &sig.payload);
                    bus.ingest(&t, act);
                }
            }

            let stranger_ann = crate::crypto::sign_owner_announce(
                room,
                "stgr0002",
                &id_stranger,
                &id_stranger.public_key_bytes(),
                &[0x33u8; 16],
            );
            let act_a = bus.nodes.get_mut("frnd0002").unwrap().on_signal(
                "stgr0002",
                &serde_json::json!({ "kind": "vlan_owner_announce", "announce": stranger_ann }),
            );
            let stranger_roster = crate::crypto::sign_vlan_roster(
                room,
                "stgr0002",
                &id_stranger,
                &[0x22u8; 16],
                1,
                Vec::new(),
            );
            let act_r = bus.nodes.get_mut("frnd0002").unwrap().on_signal(
                "stgr0002",
                &serde_json::json!({ "kind": "vlan_roster", "roster": stranger_roster }),
            );
            assert!(
                !bus.nodes["frnd0002"].is_ownership_mismatched(),
                "MQTT friend must stay in AwaitingOwner on untrusted stranger messages"
            );
            assert!(!bus.nodes["frnd0002"].is_ownership_satisfied());
            assert!(act_a
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));
            assert!(act_r
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));

            bus.add_node(
                "ownr0002",
                RoomAccessCoordinator::new(
                    room,
                    "ownr0002".to_string(),
                    "Owner2".to_string(),
                    id_owner,
                    &sec_bound,
                    true,
                    None,
                    Some("198.51.100.20:40002".parse().unwrap()),
                    None,
                )
                .unwrap(),
            );
            bus.drain();
            assert!(bus.nodes["frnd0002"].is_ownership_satisfied());
            assert!(bus.nodes["frnd0002"].has_active_session("ownr0002"));
        }

        // Case C: Relay-designated host IS the mismatched stranger ("stgr0003") -> MUST latch.
        {
            let mut friend = RoomAccessCoordinator::new(
                room,
                "frnd0003".to_string(),
                "Friend3".to_string(),
                NodeIdentity::generate(),
                &sec_bound,
                false,
                Some("stgr0003".to_string()),
                Some("203.0.113.99:41000".parse().unwrap()),
                None,
            )
            .unwrap();
            let stranger_roster = crate::crypto::sign_vlan_roster(
                room,
                "stgr0003",
                &id_stranger,
                &[0x33u8; 16],
                1,
                Vec::new(),
            );
            let act = friend.on_signal(
                "stgr0003",
                &serde_json::json!({ "kind": "vlan_roster", "roster": stranger_roster }),
            );
            assert!(
                friend.is_ownership_mismatched(),
                "mismatched designated host must still latch OwnershipMismatch"
            );
            assert!(act
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::OwnershipMismatch { .. })));
        }
    }

    #[test]
    fn manual_approve_and_set_cohosts_defer_approval_and_roster_until_spake2() {
        let room = "PSKCMDDEF01";
        let id_host = NodeIdentity::generate();
        let id_imp1 = NodeIdentity::generate();
        let id_imp2 = NodeIdentity::generate();
        let id_legit = NodeIdentity::generate();
        let imp1_pk = id_imp1.public_key_bytes();
        let imp2_pk = id_imp2.public_key_bytes();
        let legit_pk = id_legit.public_key_bytes();

        let host_sec = RoomSecurityConfig {
            passphrase: Some("pass4-spake2-secret".to_string()),
            require_manual_approval: true,
            ..Default::default()
        };
        let wrong_sec = RoomSecurityConfig {
            passphrase: Some("wrong-secret-000".to_string()),
            ..Default::default()
        };
        let legit_sec = RoomSecurityConfig {
            passphrase: Some("pass4-spake2-secret".to_string()),
            require_manual_approval: false,
            ..Default::default()
        };

        let mut bus = SimBus::new();
        bus.add_node(
            "host0001",
            RoomAccessCoordinator::new(
                room,
                "host0001".to_string(),
                "Host".to_string(),
                id_host,
                &host_sec,
                true,
                Some("host0001".to_string()),
                Some("198.51.100.1:40001".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "imps0001",
            RoomAccessCoordinator::new(
                room,
                "imps0001".to_string(),
                "Imposter1".to_string(),
                id_imp1,
                &wrong_sec,
                false,
                Some("host0001".to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "imps0002",
            RoomAccessCoordinator::new(
                room,
                "imps0002".to_string(),
                "Imposter2".to_string(),
                id_imp2,
                &wrong_sec,
                false,
                Some("host0001".to_string()),
                None,
                None,
            )
            .unwrap(),
        );
        bus.add_node(
            "legt0001",
            RoomAccessCoordinator::new(
                room,
                "legt0001".to_string(),
                "Legit".to_string(),
                id_legit,
                &legit_sec,
                false,
                Some("host0001".to_string()),
                Some("203.0.113.5:40005".parse().unwrap()),
                None,
            )
            .unwrap(),
        );
        bus.drain();

        assert_eq!(
            bus.nodes["host0001"].peers["imps0001"].approval,
            PeerApprovalState::Pending
        );
        assert_eq!(
            bus.nodes["host0001"].peers["imps0002"].approval,
            PeerApprovalState::Pending
        );
        assert_eq!(
            bus.nodes["host0001"].peers["legt0001"].approval,
            PeerApprovalState::Pending
        );

        // 1. ApprovePeer for wrong-passphrase imposter1 must NOT emit PeerApproved or roster voucher.
        let act_ap = bus.nodes.get_mut("host0001").unwrap().handle_command(
            VlanControlCommand::ApprovePeer {
                pubkey: imp1_pk,
                add_to_allowlist: false,
            },
        );
        assert!(
            !act_ap
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerApproved { .. })),
            "ApprovePeer must not emit PeerApproved before SPAKE2: {:?}",
            act_ap.events
        );
        assert!(
            !act_ap
                .signals
                .iter()
                .any(|s| s.payload.get("kind").and_then(Value::as_str) == Some("vlan_roster")),
            "ApprovePeer must not emit vlan_roster before SPAKE2: {:?}",
            act_ap.signals
        );
        bus.ingest("host0001", act_ap);
        bus.drain();
        assert_eq!(
            bus.nodes["host0001"].peers["imps0001"].approval,
            PeerApprovalState::Pending
        );
        assert!(!bus.nodes["host0001"].has_active_session("imps0001"));
        assert!(bus.events.iter().any(|(who, e)| {
            who == "host0001" && matches!(e, VlanEvent::PeerAuthFailed { peer_id, .. } if peer_id == "imps0001")
        }));

        // 2. SetCoHosts for wrong-passphrase imposter2 must NOT emit PeerApproved or roster voucher.
        let act_co = bus.nodes.get_mut("host0001").unwrap().handle_command(
            VlanControlCommand::SetCoHosts {
                co_hosts: vec![imp2_pk],
            },
        );
        assert!(
            !act_co
                .events
                .iter()
                .any(|e| matches!(e, VlanEvent::PeerApproved { .. })),
            "SetCoHosts must not emit PeerApproved before SPAKE2: {:?}",
            act_co.events
        );
        assert!(
            !act_co
                .signals
                .iter()
                .any(|s| s.payload.get("kind").and_then(Value::as_str) == Some("vlan_roster")),
            "SetCoHosts must not emit vlan_roster before SPAKE2: {:?}",
            act_co.signals
        );
        bus.ingest("host0001", act_co);
        bus.drain();
        assert_eq!(
            bus.nodes["host0001"].peers["imps0002"].approval,
            PeerApprovalState::Pending
        );
        assert!(!bus.nodes["host0001"].has_active_session("imps0002"));

        // 3. ApprovePeer for matching-passphrase legit peer promotes cleanly after SPAKE2.
        bus.command(
            "host0001",
            VlanControlCommand::ApprovePeer {
                pubkey: legit_pk,
                add_to_allowlist: true,
            },
        );
        assert_eq!(
            bus.nodes["host0001"].peers["legt0001"].approval,
            PeerApprovalState::Approved
        );
        assert!(bus.nodes["host0001"].has_active_session("legt0001"));
        assert!(bus.nodes["legt0001"].has_active_session("host0001"));
        assert!(bus.events.iter().any(|(who, e)| {
            who == "host0001" && matches!(e, VlanEvent::PeerApproved { peer_id, .. } if peer_id == "legt0001")
        }));
        assert!(!bus.events.iter().any(|(who, e)| {
            who == "host0001" && matches!(e, VlanEvent::PeerApproved { peer_id, .. } if peer_id == "imps0001" || peer_id == "imps0002")
        }));
    }

    #[test]
    fn restarted_static_peer_id_host_rejects_pre_restart_roster_replay_and_preserves_revocation() {
        let room = "ROSTERNONCEROOM1";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let id_eve = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            require_manual_approval: true,
            ..Default::default()
        };

        let host_boot1 = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let mut bob = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let eve = RoomAccessCoordinator::new(
            room,
            "eve00001".to_string(),
            "Eve".to_string(),
            id_eve.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();

        let _ = bob.on_signal("host0001", &host_boot1.build_hello_signal("bob00001").payload);
        let _ = bob.on_signal("eve00001", &eve.build_hello_signal("bob00001").payload);
        let n1 = host_boot1.local_hello_nonce;

        // Boot 1 epoch 1: Host approves Bob + Eve
        let boot1_approve_eve = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &n1,
            1,
            vec![
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &n1,
                    "bob00001",
                    &id_bob.public_key_bytes(),
                    1,
                ),
                sign_approval_voucher_for_epoch(
                    room,
                    "host0001",
                    &id_host,
                    &n1,
                    "eve00001",
                    &id_eve.public_key_bytes(),
                    1,
                ),
            ],
        );
        let _ = bob.handle_roster(boot1_approve_eve.clone());
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Approved);

        // Boot 1 epoch 2: Host revokes Eve
        let boot1_revoke_eve = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &n1,
            2,
            vec![sign_approval_voucher_for_epoch(
                room,
                "host0001",
                &id_host,
                &n1,
                "bob00001",
                &id_bob.public_key_bytes(),
                2,
            )],
        );
        let _ = bob.handle_roster(boot1_revoke_eve);
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Pending);
        assert!(bob.primary_revoked_pubkeys.contains(&id_eve.public_key_bytes()));

        // Host restarts with SAME static peer_id ("host0001") and fresh hello_nonce N2
        let host_boot2 = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let n2 = host_boot2.local_hello_nonce;
        assert_ne!(n1, n2);
        let _ = bob.on_signal("host0001", &host_boot2.build_hello_signal("bob00001").payload);

        // Attacker replays boot1_approve_eve (signed with old nonce N1): MUST be rejected!
        let replay_act = bob.handle_roster(boot1_approve_eve);
        assert!(replay_act.approval_updates.is_empty());
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Pending);
        assert!(bob.primary_revoked_pubkeys.contains(&id_eve.public_key_bytes()));

        // Legitimate Boot 2 epoch 1 roster (signed with fresh nonce N2) succeeds cleanly
        let boot2_r1 = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &n2,
            1,
            vec![sign_approval_voucher_for_epoch(
                room,
                "host0001",
                &id_host,
                &n2,
                "bob00001",
                &id_bob.public_key_bytes(),
                1,
            )],
        );
        let _ = bob.handle_roster(boot2_r1);
        assert_eq!(bob.peer_roster_epochs.get(&id_host.public_key_bytes()), Some(&1));
        assert_eq!(bob.peers["eve00001"].approval, PeerApprovalState::Pending);
    }

    #[test]
    fn unverified_forged_roster_never_overwrites_valid_deferred_roster() {
        let room = "DEFERROSTERROOM1";
        let id_host = NodeIdentity::generate();
        let id_bob = NodeIdentity::generate();
        let sec = RoomSecurityConfig {
            require_manual_approval: true,
            ..Default::default()
        };

        let host = RoomAccessCoordinator::new(
            room,
            "host0001".to_string(),
            "Host".to_string(),
            id_host.clone(),
            &sec,
            true,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();
        let mut bob = RoomAccessCoordinator::new(
            room,
            "bob00001".to_string(),
            "Bob".to_string(),
            id_bob.clone(),
            &sec,
            false,
            Some("host0001".to_string()),
            None,
            None,
        )
        .unwrap();

        // Valid host roster arrives BEFORE host's VlanHello -> stored in deferred_roster
        let h_nonce = host.local_hello_nonce;
        let valid_roster = crate::crypto::sign_vlan_roster(
            room,
            "host0001",
            &id_host,
            &h_nonce,
            1,
            vec![sign_approval_voucher_for_epoch(
                room,
                "host0001",
                &id_host,
                &h_nonce,
                "bob00001",
                &id_bob.public_key_bytes(),
                1,
            )],
        );
        let _ = bob.handle_roster(valid_roster);
        assert!(bob.deferred_roster.is_some());

        // Forged/corrupted roster arrives claiming host_peer_id -> MUST NOT clobber deferred_roster
        let mut forged = bob.deferred_roster.clone().unwrap();
        forged.roster_epoch = 99;
        forged.roster_sig = "00".repeat(64);
        let act = bob.handle_roster(forged);
        assert!(act
            .events
            .iter()
            .any(|e| matches!(e, VlanEvent::PeerAuthFailed { .. })));
        assert_eq!(bob.deferred_roster.as_ref().unwrap().roster_epoch, 1);

        // Now host's VlanHello arrives -> preserved valid deferred_roster applies cleanly
        let _ = bob.on_signal("host0001", &host.build_hello_signal("bob00001").payload);
        assert!(bob
            .vouchered_pubkeys
            .contains(&id_bob.public_key_bytes()));
    }
}
