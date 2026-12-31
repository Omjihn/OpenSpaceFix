use crate::room::{
    generate_peer_id, generate_room_code_with_len, normalize_room_code,
    parse_and_validate_ed25519_pubkey, reap_expired_reservations, sanitize_co_hosts, send_json,
    verify_relay_owner_auth, OwnershipStore, PeerEntry, Room, RoomMemberInfo, RoomRegistry,
    ServerMessage, SignalTx, UdpReplayWindow, DEFAULT_ROOM_CODE_LEN, MAX_PEERS_PER_ROOM, MAX_ROOMS,
    SIGNAL_CHANNEL_CAPACITY,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct SignalingOptions {
    pub require_owner_pubkey: bool,
}
use rand::RngCore;
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufReader as StdBufReader, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Semaphore};
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

struct RoomPersistLocks {
    map: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl Clone for RoomPersistLocks {
    fn clone(&self) -> Self {
        Self {
            map: Arc::clone(&self.map),
        }
    }
}

impl RoomPersistLocks {
    fn new() -> Self {
        Self {
            map: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    async fn lock(&self, code: &str) -> RoomPersistGuard {
        let room_mutex = {
            let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
            g.entry(code.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
                .clone()
        };
        let guard = room_mutex.clone().lock_owned().await;
        RoomPersistGuard {
            map: Arc::clone(&self.map),
            code: code.to_string(),
            room_mutex,
            _guard: Some(guard),
        }
    }
}

struct RoomPersistGuard {
    map: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    code: String,
    room_mutex: Arc<tokio::sync::Mutex<()>>,
    _guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for RoomPersistGuard {
    fn drop(&mut self) {
        // Release OwnedMutexGuard first so its internal Arc clone drops before checking strong_count.
        drop(self._guard.take());
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = g.get(&self.code) {
            // 1 ref in map + 1 ref in self.room_mutex means no other waiter holds it.
            if Arc::ptr_eq(entry, &self.room_mutex) && Arc::strong_count(entry) <= 2 {
                g.remove(&self.code);
            }
        }
    }
}

fn visible_owner_pubkey<'a>(
    bound_owner: Option<&'a str>,
    expected_owner: Option<&str>,
    claimed_owner: Option<&str>,
    pubkey_verified: bool,
) -> Option<&'a str> {
    let bound = bound_owner?;
    if expected_owner == Some(bound) || (pubkey_verified && claimed_owner == Some(bound)) {
        Some(bound)
    } else {
        None
    }
}

fn can_view_bound_room_metadata(
    bound_owner: Option<&str>,
    expected_owner: Option<&str>,
    pubkey_verified: bool,
) -> bool {
    match bound_owner {
        None => true,
        Some(bound) => pubkey_verified || expected_owner == Some(bound),
    }
}

const MAX_SIGNAL_LINE_BYTES: usize = 64 * 1024;
const MAX_TOTAL_CONNECTIONS: usize = 512;
const MAX_CONNECTIONS_PER_IP: usize = 32;
const SIGNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RATE_LIMIT_REFILL_PER_SEC: f64 = 60.0;
const RATE_LIMIT_BURST: f64 = 120.0;
const QUERY_ROOM_LIMIT: usize = 5;
const QUERY_ROOM_WINDOW: Duration = Duration::from_secs(60);
const RESERVE_CLAIM_LIMIT: usize = 10;
const RESERVE_CLAIM_WINDOW: Duration = Duration::from_secs(60);
const FAILED_JOIN_LIMIT: usize = 10;
const FAILED_JOIN_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_TRACKED_KEYS: usize = 16_384;
const RATE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const REAPER_INTERVAL: Duration = Duration::from_secs(30);

struct ReaperAbortGuard(tokio::task::AbortHandle);

impl Drop for ReaperAbortGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct BoundedWindowRateLimiterInner {
    map: HashMap<IpAddr, VecDeque<Instant>>,
    overflow: VecDeque<Instant>,
    max_keys: usize,
    last_sweep: Instant,
    limit: usize,
    window: Duration,
}

#[derive(Clone)]
struct BoundedWindowRateLimiter {
    inner: Arc<Mutex<BoundedWindowRateLimiterInner>>,
}

impl BoundedWindowRateLimiter {
    fn new(limit: usize, window: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(BoundedWindowRateLimiterInner {
                map: HashMap::new(),
                overflow: VecDeque::new(),
                max_keys: MAX_RATE_TRACKED_KEYS,
                last_sweep: Instant::now(),
                limit,
                window,
            })),
        }
    }

    fn check_ip(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let window = g.window;
        let limit = g.limit;
        if let Some(q) = g.map.get_mut(&ip) {
            return check_deque(q, now, window, limit);
        }
        if g.map.len() >= g.max_keys {
            if now.saturating_duration_since(g.last_sweep) >= RATE_SWEEP_INTERVAL {
                g.last_sweep = now;
                g.map.retain(|_, q| {
                    q.back()
                        .is_some_and(|t| now.saturating_duration_since(*t) < window)
                });
            }
            if g.map.len() >= g.max_keys {
                return check_deque(&mut g.overflow, now, window, limit);
            }
        }
        let mut q = VecDeque::new();
        q.push_back(now);
        g.map.insert(ip, q);
        true
    }

    fn is_limited_ip(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let window = g.window;
        let limit = g.limit;
        if let Some(q) = g.map.get_mut(&ip) {
            prune_deque(q, now, window);
            return q.len() >= limit;
        }
        if g.map.len() >= g.max_keys {
            prune_deque(&mut g.overflow, now, window);
            return g.overflow.len() >= limit;
        }
        false
    }

    fn record_failure_ip(&self, ip: IpAddr) {
        let _ = self.check_ip(ip);
    }
}

fn prune_deque(q: &mut VecDeque<Instant>, now: Instant, window: Duration) {
    while q
        .front()
        .is_some_and(|t| now.saturating_duration_since(*t) >= window)
    {
        q.pop_front();
    }
}

fn check_deque(q: &mut VecDeque<Instant>, now: Instant, window: Duration, limit: usize) -> bool {
    prune_deque(q, now, window);
    if q.len() >= limit {
        false
    } else {
        q.push_back(now);
        true
    }
}

async fn persist_room_async(
    store: &OwnershipStore,
    code: String,
    owner_pk: String,
    co_hosts: Vec<String>,
) -> anyhow::Result<()> {
    let st = store.clone();
    tokio::task::spawn_blocking(move || st.save_room(&code, &owner_pk, &co_hosts))
        .await
        .map_err(|e| anyhow::anyhow!("persistence task failed: {e}"))?
}

struct PerIpConnGuard {
    map: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl Drop for PerIpConnGuard {
    fn drop(&mut self) {
        let mut g = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = g.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                g.remove(&self.ip);
            }
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new() -> Self {
        Self {
            tokens: RATE_LIMIT_BURST,
            last_refill: Instant::now(),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * RATE_LIMIT_REFILL_PER_SEC).min(RATE_LIMIT_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum ClientMessage {
    RequestChallenge,
    CreateRoom {
        #[serde(default)]
        length: Option<usize>,
    },
    ReserveRoom {
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        length: Option<usize>,
        #[serde(default)]
        owner_pubkey: Option<String>,
        #[serde(default)]
        auth_sig: Option<String>,
    },
    ClaimRoomOwnership {
        code: String,
        owner_pubkey: String,
        auth_sig: String,
        #[serde(default)]
        co_hosts: Option<Vec<String>>,
    },
    JoinRoom {
        code: String,
        #[serde(default)]
        pubkey_hex: Option<String>,
        #[serde(default)]
        expected_owner_pubkey: Option<String>,
        #[serde(default)]
        auth_sig: Option<String>,
    },
    JoinOrCreateRoom {
        code: String,
        #[serde(default)]
        steam_id: u64,
        #[serde(default)]
        name: String,
        #[serde(default)]
        app_id: u32,
        #[serde(default)]
        pubkey_hex: Option<String>,
        #[serde(default)]
        owner_pubkey: Option<String>,
        #[serde(default)]
        expected_owner_pubkey: Option<String>,
        #[serde(default)]
        auth_sig: Option<String>,
        #[serde(default)]
        co_hosts: Option<Vec<String>>,
    },
    UpdatePeer {
        steam_id: u64,
        #[serde(default)]
        name: String,
        #[serde(default)]
        app_id: u32,
        #[serde(default)]
        pubkey_hex: Option<String>,
    },
    SetCoHosts {
        co_hosts: Vec<String>,
    },
    QueryRoom {
        code: String,
    },
    Signal {
        target_peer: String,
        payload: serde_json::Value,
    },
    LeaveRoom,
    Ping,
}

fn fresh_conn_nonce_hex() -> String {
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    hex::encode(nonce)
}

fn fresh_udp_token() -> [u8; 16] {
    let mut token = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut token);
    token
}

pub fn load_tls_acceptor(cert_path: &Path, key_path: &Path) -> anyhow::Result<TlsAcceptor> {
    #[allow(deprecated)] // ring avoids NASM/CMake build dependency on Windows
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();

    let cert_file = File::open(cert_path)?;
    let mut cert_reader = StdBufReader::new(cert_file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        anyhow::bail!("no certificates found in {}", cert_path.display());
    }

    let key_file = File::open(key_path)?;
    let mut key_reader = StdBufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("no private key found in {}", key_path.display()))?;

    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn send_error(tx: &SignalTx, message: &str) {
    send_json(
        tx,
        &ServerMessage::Error {
            message,
            code: None,
            owner_pubkey: None,
        },
    );
}

fn send_ownership_mismatch(tx: &SignalTx, message: &str, owner_pubkey: Option<&str>) {
    send_json(
        tx,
        &ServerMessage::Error {
            message,
            code: Some("ownership_mismatch"),
            owner_pubkey,
        },
    );
}

fn parse_optional_pubkey(raw: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let (_, canonical) = parse_and_validate_ed25519_pubkey(s)?;
    Ok(Some(canonical))
}

fn verify_optional_peer_auth(
    action: &str,
    room_code: &str,
    peer_id: &str,
    conn_nonce: &str,
    pubkey_hex: Option<&str>,
    auth_sig: Option<&str>,
    co_hosts: Option<&[String]>,
) -> Result<(Option<String>, bool), &'static str> {
    let clean_sig = auth_sig.map(str::trim).filter(|s| !s.is_empty());
    let clean_pk = pubkey_hex
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let Some(sig) = clean_sig {
        let Some(pk) = clean_pk.as_deref() else {
            return Err("auth_sig requires pubkey_hex");
        };
        let canonical =
            verify_relay_owner_auth(action, room_code, peer_id, conn_nonce, pk, sig, co_hosts)?;
        return Ok((Some(canonical), true));
    }

    Ok((clean_pk, false))
}

pub async fn run_signaling_server(bind_addr: SocketAddr, registry: RoomRegistry) -> anyhow::Result<()> {
    run_signaling_server_with_store(bind_addr, registry, None).await
}

pub async fn run_signaling_server_with_store(
    bind_addr: SocketAddr,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
) -> anyhow::Result<()> {
    run_signaling_server_with_store_and_tls(bind_addr, registry, store, None).await
}

pub async fn run_signaling_server_with_store_and_tls(
    bind_addr: SocketAddr,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    run_signaling_server_with_options(bind_addr, registry, store, tls, SignalingOptions::default())
        .await
}

pub async fn run_signaling_server_with_options(
    bind_addr: SocketAddr,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
    tls: Option<TlsAcceptor>,
    options: SignalingOptions,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(bind_addr).await?;
    let scheme = if tls.is_some() { "tls" } else { "tcp" };
    info!("Signaling server listening on {scheme}://{bind_addr}");
    serve_signaling_listener_with_options(listener, registry, store, tls, options).await
}

pub async fn serve_signaling_listener(
    listener: TcpListener,
    registry: RoomRegistry,
) -> anyhow::Result<()> {
    serve_signaling_listener_with_options(
        listener,
        registry,
        None,
        None,
        SignalingOptions::default(),
    )
    .await
}

pub async fn serve_signaling_listener_with_store(
    listener: TcpListener,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
) -> anyhow::Result<()> {
    serve_signaling_listener_with_options(
        listener,
        registry,
        store,
        None,
        SignalingOptions::default(),
    )
    .await
}

pub async fn serve_signaling_listener_with_store_and_tls(
    listener: TcpListener,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
    tls: Option<TlsAcceptor>,
) -> anyhow::Result<()> {
    serve_signaling_listener_with_options(
        listener,
        registry,
        store,
        tls,
        SignalingOptions::default(),
    )
    .await
}

pub async fn serve_signaling_listener_with_options(
    listener: TcpListener,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
    tls: Option<TlsAcceptor>,
    options: SignalingOptions,
) -> anyhow::Result<()> {
    let conn_sem = Arc::new(Semaphore::new(MAX_TOTAL_CONNECTIONS));
    let per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let query_limits = BoundedWindowRateLimiter::new(QUERY_ROOM_LIMIT, QUERY_ROOM_WINDOW);
    let reserve_limits = BoundedWindowRateLimiter::new(RESERVE_CLAIM_LIMIT, RESERVE_CLAIM_WINDOW);
    let failed_join_limits = BoundedWindowRateLimiter::new(FAILED_JOIN_LIMIT, FAILED_JOIN_WINDOW);
    let persist_locks = RoomPersistLocks::new();
    let reaper_reg = registry.clone();
    let reaper_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(REAPER_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = reap_expired_reservations(&reaper_reg).await;
        }
    });
    let _reaper_guard = ReaperAbortGuard(reaper_task.abort_handle());
    loop {
        let (stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(err) => {
                warn!("Signaling accept error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
            warn!("Signaling connection limit ({MAX_TOTAL_CONNECTIONS}) reached; rejecting {peer_addr}");
            drop(stream);
            continue;
        };
        let ip = peer_addr.ip();
        let allowed_ip = {
            let mut g = per_ip.lock().unwrap_or_else(|e| e.into_inner());
            let entry = g.entry(ip).or_insert(0);
            if *entry >= MAX_CONNECTIONS_PER_IP {
                false
            } else {
                *entry += 1;
                true
            }
        };
        if !allowed_ip {
            warn!("Per-IP signaling limit ({MAX_CONNECTIONS_PER_IP}) reached for {ip}");
            drop(stream);
            continue;
        }
        let ip_guard = PerIpConnGuard {
            map: Arc::clone(&per_ip),
            ip,
        };
        let reg = registry.clone();
        let st = store.clone();
        let ql = query_limits.clone();
        let rl = reserve_limits.clone();
        let fl = failed_join_limits.clone();
        let pl = persist_locks.clone();
        let tls_c = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            let res = if let Some(acceptor) = tls_c {
                match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                    Ok(Ok(tls_stream)) => {
                        handle_connection(tls_stream, peer_addr, reg, st, ql, rl, fl, pl, options).await
                    }
                    Ok(Err(e)) => Err(e.into()),
                    Err(_) => Err(anyhow::anyhow!("TLS handshake timed out")),
                }
            } else {
                handle_connection(stream, peer_addr, reg, st, ql, rl, fl, pl, options).await
            };
            if let Err(err) = res {
                warn!("Signaling client {peer_addr} closed with error: {err}");
            }
        });
    }
}

async fn handle_connection<S>(
    stream: S,
    peer_addr: SocketAddr,
    registry: RoomRegistry,
    store: Option<OwnershipStore>,
    query_limits: BoundedWindowRateLimiter,
    reserve_limits: BoundedWindowRateLimiter,
    failed_join_limits: BoundedWindowRateLimiter,
    persist_locks: RoomPersistLocks,
    options: SignalingOptions,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<String>(SIGNAL_CHANNEL_CAPACITY);

    let writer_task = tokio::spawn(async move {
        while let Some(mut line) = rx.recv().await {
            line.push('\n');
            if tokio::time::timeout(Duration::from_secs(10), write_half.write_all(line.as_bytes()))
                .await
                .map_or(true, |r| r.is_err())
            {
                break;
            }
        }
    });

    let peer_id = generate_peer_id();
    let mut conn_nonce = fresh_conn_nonce_hex();
    let mut current_room: Option<String> = None;
    let mut current_room_metadata_authorized = false;
    let mut current_room_owner_visible = false;
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    let mut limiter = TokenBucket::new();

    info!("Signaling peer connected: {peer_id} ({peer_addr})");

    loop {
        line.clear();
        let n = match tokio::time::timeout(
            SIGNAL_IDLE_TIMEOUT,
            (&mut reader)
                .take((MAX_SIGNAL_LINE_BYTES + 1) as u64)
                .read_line(&mut line),
        )
        .await
        {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                info!("Signaling client {peer_id} ({peer_addr}) idle timeout");
                break;
            }
        };
        if n == 0 {
            break;
        }
        if line.len() > MAX_SIGNAL_LINE_BYTES && !line.ends_with('\n') {
            send_error(&tx, "signaling message exceeds maximum size");
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !limiter.allow() {
            send_error(&tx, "rate limit exceeded");
            continue;
        }

        let msg: ClientMessage = match serde_json::from_str(trimmed) {
            Ok(m) => m,
            Err(e) => {
                send_error(&tx, &format!("invalid JSON: {e}"));
                continue;
            }
        };

        match msg {
            ClientMessage::RequestChallenge => {
                conn_nonce = fresh_conn_nonce_hex();
                send_json(
                    &tx,
                    &ServerMessage::Challenge {
                        peer_id: &peer_id,
                        nonce: &conn_nonce,
                    },
                );
            }
            ClientMessage::Ping => send_json(&tx, &ServerMessage::Pong),
            ClientMessage::CreateRoom { length } => {
                if options.require_owner_pubkey {
                    send_error(
                        &tx,
                        "this relay requires owner_pubkey binding (use a Permanent Room with owner_pubkey)",
                    );
                    continue;
                }
                leave_current_room(&registry, &mut current_room, &peer_id).await;
                current_room_metadata_authorized = false;
                current_room_owner_visible = false;
                let len = length.unwrap_or(DEFAULT_ROOM_CODE_LEN);
                let udp_token = fresh_udp_token();
                let udp_token_hex = hex::encode(udp_token);
                let code = match create_unique_room(
                    &registry,
                    &peer_id,
                    tx.clone(),
                    peer_addr.ip(),
                    len,
                    udp_token,
                )
                .await
                {
                    Ok(c) => c,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                current_room = Some(code.clone());
                current_room_metadata_authorized = true;
                current_room_owner_visible = false;
                send_json(
                    &tx,
                    &ServerMessage::RoomCreated {
                        code: &code,
                        peer_id: &peer_id,
                        udp_token: Some(&udp_token_hex),
                        is_host: true,
                        host_peer_id: Some(&peer_id),
                        owner_pubkey: None,
                    },
                );
            }
            ClientMessage::ReserveRoom {
                code,
                length,
                owner_pubkey,
                auth_sig,
            } => {
                let requested = match code {
                    Some(c) if !c.trim().is_empty() => match normalize_room_code(&c) {
                        Ok(valid) => Some(valid),
                        Err(msg) => {
                            send_error(&tx, msg);
                            continue;
                        }
                    },
                    _ => None,
                };
                let parsed_owner = match parse_optional_pubkey(owner_pubkey.as_deref()) {
                    Ok(o) => o,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                if !reserve_limits.check_ip(peer_addr.ip()) {
                    send_error(&tx, "reserve_room rate limit exceeded");
                    continue;
                }
                let len = length.unwrap_or(DEFAULT_ROOM_CODE_LEN);
                let mut _reserve_persist_guard = None;
                let reserved = match requested {
                    Some(valid) => {
                        _reserve_persist_guard = Some(persist_locks.lock(&valid).await);
                        valid
                    }
                    None => {
                        let guard_r = registry.read().await;
                        let mut gen = generate_room_code_with_len(len);
                        while guard_r.contains_key(&gen) {
                            gen = generate_room_code_with_len(len);
                        }
                        drop(guard_r);
                        _reserve_persist_guard = Some(persist_locks.lock(&gen).await);
                        gen
                    }
                };
                let mut guard = registry.write().await;
                if !guard.contains_key(&reserved) && guard.len() >= MAX_ROOMS {
                    drop(guard);
                    send_error(&tx, "relay room capacity reached");
                    continue;
                }

                let existing_owner = guard.get(&reserved).and_then(|r| r.owner_pubkey.clone());
                if options.require_owner_pubkey && existing_owner.is_none() && parsed_owner.is_none() {
                    drop(guard);
                    send_error(
                        &tx,
                        "this relay requires owner_pubkey binding (use a Permanent Room with owner_pubkey)",
                    );
                    continue;
                }
                if let Some(ref bound_owner) = existing_owner {
                    let Some(ref claimed) = parsed_owner else {
                        drop(guard);
                        send_ownership_mismatch(&tx, "room code is bound to an owner", None);
                        continue;
                    };
                    if claimed != bound_owner {
                        drop(guard);
                        send_ownership_mismatch(
                            &tx,
                            "room code is already bound to another owner",
                            None,
                        );
                        continue;
                    }
                    let sig = auth_sig.as_deref().unwrap_or("").trim();
                    if sig.is_empty()
                        || verify_relay_owner_auth(
                            "reserve_room",
                            &reserved,
                            &peer_id,
                            &conn_nonce,
                            claimed,
                            sig,
                            None,
                        )
                        .is_err()
                    {
                        drop(guard);
                        send_ownership_mismatch(
                            &tx,
                            "valid signature required to reserve bound room",
                            None,
                        );
                        continue;
                    }
                    conn_nonce = fresh_conn_nonce_hex();
                } else {
                    let now = Instant::now();
                    if let Some(existing_room) = guard.get(&reserved) {
                        let active_reservation_other = existing_room
                            .reserved_until
                            .is_some_and(|u| now < u)
                            && existing_room.reserved_by_peer_id.as_deref()
                                != Some(peer_id.as_str());
                        if !existing_room.peers.is_empty() || active_reservation_other {
                            drop(guard);
                            send_ownership_mismatch(
                                &tx,
                                "room code is already reserved or occupied by another peer",
                                None,
                            );
                            continue;
                        }
                    }
                    if let Some(ref claimed) = parsed_owner {
                        let sig = auth_sig.as_deref().unwrap_or("").trim();
                        if sig.is_empty() {
                            drop(guard);
                            send_error(&tx, "auth_sig is required when binding owner_pubkey");
                            continue;
                        }
                        if let Err(err) = verify_relay_owner_auth(
                            "reserve_room",
                            &reserved,
                            &peer_id,
                            &conn_nonce,
                            claimed,
                            sig,
                            None,
                        ) {
                            drop(guard);
                            send_error(&tx, err);
                            continue;
                        }
                        conn_nonce = fresh_conn_nonce_hex();
                    }
                }

                let had_room = guard.contains_key(&reserved);
                let prev_reserved_until = guard.get(&reserved).and_then(|r| r.reserved_until);
                let prev_reserved_by = guard
                    .get(&reserved)
                    .and_then(|r| r.reserved_by_peer_id.clone());
                let room = guard.entry(reserved.clone()).or_default();
                room.reserved_until = Some(Instant::now() + Duration::from_secs(3600));
                if room.owner_pubkey.is_none() {
                    room.reserved_by_peer_id = Some(peer_id.clone());
                }
                let mut persist_record: Option<(String, Vec<String>)> = None;
                if room.owner_pubkey.is_none() {
                    if let Some(ref claimed) = parsed_owner {
                        room.owner_pubkey = Some(claimed.clone());
                        persist_record = Some((claimed.clone(), room.co_hosts.clone()));
                    }
                }
                let host_id = room.ensure_host();
                let bound_owner = room.owner_pubkey.clone();
                drop(guard);

                if let (Some(ref st), Some((owner_pk, co_hosts))) = (&store, persist_record) {
                    if let Err(err) =
                        persist_room_async(st, reserved.clone(), owner_pk, co_hosts).await
                    {
                        warn!("Failed to persist room ownership for {reserved}: {err}");
                        let mut guard = registry.write().await;
                        if let Some(room) = guard.get_mut(&reserved) {
                            room.owner_pubkey = None;
                            room.reserved_until = prev_reserved_until;
                            room.reserved_by_peer_id = prev_reserved_by;
                            let _ = room.ensure_host();
                            if !had_room && room.peers.is_empty() {
                                guard.remove(&reserved);
                            }
                        }
                        send_error(&tx, "failed to persist room ownership");
                        continue;
                    }
                }

                send_json(
                    &tx,
                    &ServerMessage::RoomCreated {
                        code: &reserved,
                        peer_id: &peer_id,
                        udp_token: None,
                        is_host: host_id.as_deref() == Some(peer_id.as_str()),
                        host_peer_id: host_id.as_deref(),
                        owner_pubkey: bound_owner.as_deref(),
                    },
                );
            }
            ClientMessage::ClaimRoomOwnership {
                code,
                owner_pubkey,
                auth_sig,
                co_hosts,
            } => {
                let normalized = match normalize_room_code(&code) {
                    Ok(valid) => valid,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let canonical_owner = match verify_relay_owner_auth(
                    "claim_room_ownership",
                    &normalized,
                    &peer_id,
                    &conn_nonce,
                    &owner_pubkey,
                    &auth_sig,
                    co_hosts.as_deref(),
                ) {
                    Ok(pk) => {
                        conn_nonce = fresh_conn_nonce_hex();
                        pk
                    }
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };

                let clean_co_hosts = match co_hosts {
                    Some(ch) => match sanitize_co_hosts(&ch, true) {
                        Ok(clean) => Some(clean),
                        Err(msg) => {
                            send_error(&tx, msg);
                            continue;
                        }
                    },
                    None => None,
                };
                if !reserve_limits.check_ip(peer_addr.ip()) {
                    send_error(&tx, "claim_room_ownership rate limit exceeded");
                    continue;
                }

                // Serialize ownership checks & disk persistence per room code.
                let _persist_guard = persist_locks.lock(&normalized).await;

                let mut guard = registry.write().await;
                if !guard.contains_key(&normalized) && guard.len() >= MAX_ROOMS {
                    drop(guard);
                    send_error(&tx, "relay room capacity reached");
                    continue;
                }
                if let Some(room) = guard.get(&normalized) {
                    if let Some(ref bound_owner) = room.owner_pubkey {
                        if bound_owner != &canonical_owner {
                            drop(guard);
                            send_ownership_mismatch(
                                &tx,
                                "room code is already bound to another owner",
                                None,
                            );
                            continue;
                        }
                    } else if room.peers.keys().any(|pid| pid != &peer_id)
                        || (room.reserved_until.is_some_and(|u| Instant::now() < u)
                            && room.reserved_by_peer_id.as_deref() != Some(peer_id.as_str()))
                    {
                        drop(guard);
                        send_ownership_mismatch(
                            &tx,
                            "room code is already reserved or occupied by another peer",
                            None,
                        );
                        continue;
                    }
                }

                let had_room = guard.contains_key(&normalized);
                let prev_owner = guard.get(&normalized).and_then(|r| r.owner_pubkey.clone());
                let prev_co_hosts = guard
                    .get(&normalized)
                    .map(|r| r.co_hosts.clone())
                    .unwrap_or_default();
                let prev_peer_auth = guard
                    .get(&normalized)
                    .and_then(|r| r.peers.get(&peer_id))
                    .map(|e| (e.pubkey_hex.clone(), e.pubkey_verified, e.metadata_authorized));

                let room = guard.entry(normalized.clone()).or_default();
                room.owner_pubkey = Some(canonical_owner.clone());
                if let Some(ch) = clean_co_hosts {
                    room.set_co_hosts(ch);
                }
                if let Some(entry) = room.peers.get_mut(&peer_id) {
                    entry.pubkey_hex = Some(canonical_owner.clone());
                    entry.pubkey_verified = true;
                    entry.metadata_authorized = true;
                }
                let _ = room.ensure_host();
                let saved_co_hosts = room.co_hosts.clone();
                drop(guard);

                if let Some(ref st) = store {
                    if let Err(err) = persist_room_async(
                        st,
                        normalized.clone(),
                        canonical_owner.clone(),
                        saved_co_hosts,
                    )
                    .await
                    {
                        warn!("Failed to persist room ownership for {normalized}: {err}");
                        let mut guard = registry.write().await;
                        if let Some(room) = guard.get_mut(&normalized) {
                            room.owner_pubkey = prev_owner;
                            room.co_hosts = prev_co_hosts;
                            if let (Some(entry), Some((pk, ver, meta_auth))) =
                                (room.peers.get_mut(&peer_id), prev_peer_auth)
                            {
                                entry.pubkey_hex = pk;
                                entry.pubkey_verified = ver;
                                entry.metadata_authorized = meta_auth;
                            }
                            let _ = room.ensure_host();
                            if !had_room && room.peers.is_empty() {
                                guard.remove(&normalized);
                            }
                        }
                        send_error(&tx, "failed to persist room ownership");
                        continue;
                    }
                }

                if current_room.as_deref() == Some(normalized.as_str()) {
                    current_room_metadata_authorized = true;
                    current_room_owner_visible = true;
                }
                send_json(
                    &tx,
                    &ServerMessage::OwnershipClaimed {
                        code: &normalized,
                        owner_pubkey: &canonical_owner,
                    },
                );
            }
            ClientMessage::JoinRoom {
                code,
                pubkey_hex,
                expected_owner_pubkey,
                auth_sig,
            } => {
                if failed_join_limits.is_limited_ip(peer_addr.ip()) {
                    send_error(&tx, "too many failed join attempts; try again later");
                    continue;
                }
                let normalized = match normalize_room_code(&code) {
                    Ok(valid) => valid,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let expected_owner = match parse_optional_pubkey(expected_owner_pubkey.as_deref()) {
                    Ok(o) => o,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let (clean_pk, pubkey_verified) = match verify_optional_peer_auth(
                    "join_room",
                    &normalized,
                    &peer_id,
                    &conn_nonce,
                    pubkey_hex.as_deref(),
                    auth_sig.as_deref(),
                    None,
                ) {
                    Ok(res) => {
                        if res.1 {
                            conn_nonce = fresh_conn_nonce_hex();
                        }
                        res
                    }
                    Err(msg) => {
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_error(&tx, msg);
                        continue;
                    }
                };

                leave_current_room(&registry, &mut current_room, &peer_id).await;
                current_room_metadata_authorized = false;
                current_room_owner_visible = false;

                let mut guard = registry.write().await;
                if let Some(room) = guard.get_mut(&normalized) {
                    if let (Some(ref expected), Some(ref bound)) =
                        (&expected_owner, &room.owner_pubkey)
                    {
                        if expected != bound {
                            drop(guard);
                            failed_join_limits.record_failure_ip(peer_addr.ip());
                            send_ownership_mismatch(
                                &tx,
                                "room is owned by a different public key",
                                None,
                            );
                            continue;
                        }
                    } else if expected_owner.is_some() && room.owner_pubkey.is_none() {
                        drop(guard);
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_ownership_mismatch(
                            &tx,
                            "room is not bound to the expected owner",
                            None,
                        );
                        continue;
                    }

                    if !room.peers.contains_key(&peer_id) && room.peers.len() >= MAX_PEERS_PER_ROOM {
                        drop(guard);
                        send_error(&tx, "room is full");
                        continue;
                    }

                    let existing: Vec<String> = room.peers.keys().cloned().collect();
                    for entry in room.peers.values() {
                        send_json(&entry.signal_tx, &ServerMessage::PeerJoined { peer_id: &peer_id });
                    }
                    let bound_owner = room.owner_pubkey.clone();
                    let metadata_authorized = can_view_bound_room_metadata(
                        bound_owner.as_deref(),
                        expected_owner.as_deref(),
                        pubkey_verified,
                    );
                    let udp_token = fresh_udp_token();
                    let udp_token_hex = hex::encode(udp_token);
                    room.peers.insert(
                        peer_id.clone(),
                        PeerEntry {
                            signal_tx: tx.clone(),
                            signal_ip: peer_addr.ip(),
                            udp_addr: None,
                            udp_token,
                            udp_replay: Arc::new(Mutex::new(UdpReplayWindow::new())),
                            steam_id: 0,
                            player_name: String::new(),
                            app_id: 0,
                            pubkey_hex: clean_pk,
                            pubkey_verified,
                            metadata_authorized,
                            joined_at: Instant::now(),
                        },
                    );
                    let host_id = room.ensure_host();
                    let is_host = host_id.as_deref() == Some(peer_id.as_str());
                    let shown_owner = visible_owner_pubkey(
                        bound_owner.as_deref(),
                        expected_owner.as_deref(),
                        None,
                        pubkey_verified,
                    );
                    current_room = Some(normalized.clone());
                    current_room_owner_visible = shown_owner.is_some();
                    current_room_metadata_authorized = metadata_authorized;
                    let existing_refs: Vec<&str> = existing.iter().map(String::as_str).collect();
                    send_json(
                        &tx,
                        &ServerMessage::JoinedRoom {
                            code: &normalized,
                            peer_id: &peer_id,
                            udp_token: &udp_token_hex,
                            existing_peers: existing_refs,
                            is_host,
                            host_peer_id: host_id.as_deref(),
                            owner_pubkey: shown_owner,
                        },
                    );
                } else {
                    drop(guard);
                    failed_join_limits.record_failure_ip(peer_addr.ip());
                    send_error(&tx, "room not found");
                }
            }
            ClientMessage::JoinOrCreateRoom {
                code,
                steam_id,
                name,
                app_id,
                pubkey_hex,
                owner_pubkey,
                expected_owner_pubkey,
                auth_sig,
                co_hosts,
            } => {
                if failed_join_limits.is_limited_ip(peer_addr.ip()) {
                    send_error(&tx, "too many failed join attempts; try again later");
                    continue;
                }
                let normalized = match normalize_room_code(&code) {
                    Ok(valid) => valid,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let claimed_owner = match parse_optional_pubkey(owner_pubkey.as_deref()) {
                    Ok(o) => o,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let expected_owner = match parse_optional_pubkey(expected_owner_pubkey.as_deref()) {
                    Ok(o) => o,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                let (clean_pk, pubkey_verified) = match verify_optional_peer_auth(
                    "join_or_create_room",
                    &normalized,
                    &peer_id,
                    &conn_nonce,
                    pubkey_hex.as_deref(),
                    auth_sig.as_deref(),
                    co_hosts.as_deref(),
                ) {
                    Ok(res) => {
                        if res.1 {
                            conn_nonce = fresh_conn_nonce_hex();
                        }
                        res
                    }
                    Err(msg) => {
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_error(&tx, msg);
                        continue;
                    }
                };

                if let Some(ref claimed) = claimed_owner {
                    if !pubkey_verified || clean_pk.as_deref() != Some(claimed.as_str()) {
                        send_error(
                            &tx,
                            "valid signature matching owner_pubkey is required to claim or host a bound room",
                        );
                        continue;
                    }
                }

                leave_current_room(&registry, &mut current_room, &peer_id).await;
                current_room_metadata_authorized = false;
                current_room_owner_visible = false;

                // Serialize ownership checks & disk persistence per room code to prevent TOCTOU races.
                let _persist_guard = persist_locks.lock(&normalized).await;

                let guard = registry.write().await;
                let room_is_bound = guard
                    .get(&normalized)
                    .is_some_and(|r| r.owner_pubkey.is_some())
                    || claimed_owner.is_some();
                let clean_co_hosts = match co_hosts {
                    Some(ch) => match sanitize_co_hosts(&ch, room_is_bound) {
                        Ok(clean) => Some(clean),
                        Err(msg) => {
                            drop(guard);
                            send_error(&tx, msg);
                            continue;
                        }
                    },
                    None => None,
                };
                if !guard.contains_key(&normalized) && guard.len() >= MAX_ROOMS {
                    drop(guard);
                    send_error(&tx, "relay room capacity reached");
                    continue;
                }
                if let Some(existing_room) = guard.get(&normalized) {
                    if let Some(ref bound) = existing_room.owner_pubkey {
                        if let Some(ref expected) = expected_owner {
                            if expected != bound {
                                drop(guard);
                                failed_join_limits.record_failure_ip(peer_addr.ip());
                                send_ownership_mismatch(
                                    &tx,
                                    "room is owned by a different public key",
                                    None,
                                );
                                continue;
                            }
                        }
                        if let Some(ref claimed) = claimed_owner {
                            if claimed != bound {
                                drop(guard);
                                failed_join_limits.record_failure_ip(peer_addr.ip());
                                send_ownership_mismatch(
                                    &tx,
                                    "room code is already bound to another owner",
                                    None,
                                );
                                continue;
                            }
                        }
                    } else if expected_owner.is_some() && claimed_owner.is_none() {
                        drop(guard);
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_ownership_mismatch(
                            &tx,
                            "room is not bound to the expected owner",
                            None,
                        );
                        continue;
                    } else if claimed_owner.is_some()
                        && (!existing_room.peers.is_empty()
                            || (existing_room.reserved_until.is_some_and(|u| Instant::now() < u)
                                && existing_room.reserved_by_peer_id.as_deref()
                                    != Some(peer_id.as_str())))
                    {
                        drop(guard);
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_ownership_mismatch(
                            &tx,
                            "room code is already reserved or occupied by another peer",
                            None,
                        );
                        continue;
                    }
                    if !existing_room.peers.contains_key(&peer_id)
                        && existing_room.peers.len() >= MAX_PEERS_PER_ROOM
                    {
                        drop(guard);
                        send_error(&tx, "room is full");
                        continue;
                    }
                } else if options.require_owner_pubkey && claimed_owner.is_none() {
                    drop(guard);
                    send_error(
                        &tx,
                        "this relay requires owner_pubkey binding (use a Permanent Room with owner_pubkey)",
                    );
                    continue;
                }

                // Persist ownership changes off-thread before broadcasting PeerJoined/JoinedRoom.
                let mut persist_record: Option<(String, Vec<String>)> = None;
                let existing_owner_snap =
                    guard.get(&normalized).and_then(|r| r.owner_pubkey.clone());
                let existing_co_hosts_snap = guard
                    .get(&normalized)
                    .map(|r| r.co_hosts.clone())
                    .unwrap_or_default();
                if existing_owner_snap.is_none() {
                    if let Some(ref claimed) = claimed_owner {
                        let ch_to_save = clean_co_hosts
                            .clone()
                            .unwrap_or_else(|| existing_co_hosts_snap.clone());
                        persist_record = Some((claimed.clone(), ch_to_save));
                    }
                } else if let (Some(bound), Some(ref ch)) =
                    (existing_owner_snap.clone(), clean_co_hosts.as_ref())
                {
                    if pubkey_verified && clean_pk.as_deref() == Some(bound.as_str()) {
                        persist_record = Some((bound, ch.to_vec()));
                    }
                }
                drop(guard);

                if let (Some(ref st), Some((owner_pk, co_hosts_to_save))) =
                    (&store, persist_record)
                {
                    if let Err(err) =
                        persist_room_async(st, normalized.clone(), owner_pk, co_hosts_to_save).await
                    {
                        warn!("Failed to persist room ownership for {normalized}: {err}");
                        send_error(&tx, "failed to persist room ownership");
                        continue;
                    }
                }

                let mut guard = registry.write().await;
                if let Some(existing_room) = guard.get(&normalized) {
                    if let Some(ref bound) = existing_room.owner_pubkey {
                        if expected_owner.as_deref().is_some_and(|e| e != bound.as_str())
                            || claimed_owner.as_deref().is_some_and(|c| c != bound.as_str())
                        {
                            drop(guard);
                            failed_join_limits.record_failure_ip(peer_addr.ip());
                            send_ownership_mismatch(
                                &tx,
                                "room ownership changed during join",
                                None,
                            );
                            continue;
                        }
                    } else if expected_owner.is_some() && claimed_owner.is_none() {
                        drop(guard);
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_ownership_mismatch(
                            &tx,
                            "room is not bound to the expected owner",
                            None,
                        );
                        continue;
                    } else if claimed_owner.is_some()
                        && (!existing_room.peers.is_empty()
                            || (existing_room.reserved_until.is_some_and(|u| Instant::now() < u)
                                && existing_room.reserved_by_peer_id.as_deref()
                                    != Some(peer_id.as_str())))
                    {
                        drop(guard);
                        failed_join_limits.record_failure_ip(peer_addr.ip());
                        send_ownership_mismatch(
                            &tx,
                            "room code is already reserved or occupied by another peer",
                            None,
                        );
                        continue;
                    }
                    if !existing_room.peers.contains_key(&peer_id)
                        && existing_room.peers.len() >= MAX_PEERS_PER_ROOM
                    {
                        drop(guard);
                        send_error(&tx, "room is full");
                        continue;
                    }
                } else if guard.len() >= MAX_ROOMS {
                    drop(guard);
                    send_error(&tx, "relay room capacity reached");
                    continue;
                }
                let room = guard.entry(normalized.clone()).or_default();
                if room.owner_pubkey.is_none() {
                    if let Some(ref claimed) = claimed_owner {
                        room.owner_pubkey = Some(claimed.clone());
                        if let Some(ch) = clean_co_hosts {
                            room.set_co_hosts(ch);
                        }
                    }
                } else if let (Some(bound), Some(ch)) = (room.owner_pubkey.clone(), clean_co_hosts) {
                    if pubkey_verified && clean_pk.as_deref() == Some(bound.as_str()) {
                        room.set_co_hosts(ch);
                    }
                }

                let existing_snapshot: Vec<(String, u64, String, u32)> = room
                    .peers
                    .iter()
                    .map(|(pid, e)| (pid.clone(), e.steam_id, e.player_name.clone(), e.app_id))
                    .collect();

                for entry in room.peers.values() {
                    send_json(&entry.signal_tx, &ServerMessage::PeerJoined { peer_id: &peer_id });
                    if entry.metadata_authorized && (steam_id != 0 || !name.is_empty()) {
                        send_json(
                            &entry.signal_tx,
                            &ServerMessage::PeerUpdated {
                                peer_id: &peer_id,
                                steam_id,
                                name: &name,
                                app_id,
                            },
                        );
                    }
                }

                let bound_owner = room.owner_pubkey.clone();
                let share_existing_metadata = can_view_bound_room_metadata(
                    bound_owner.as_deref(),
                    expected_owner.as_deref(),
                    pubkey_verified,
                );
                let udp_token = fresh_udp_token();
                let udp_token_hex = hex::encode(udp_token);
                room.peers.insert(
                    peer_id.clone(),
                    PeerEntry {
                        signal_tx: tx.clone(),
                        signal_ip: peer_addr.ip(),
                        udp_addr: None,
                        udp_token,
                        udp_replay: Arc::new(Mutex::new(UdpReplayWindow::new())),
                        steam_id,
                        player_name: name.clone(),
                        app_id,
                        pubkey_hex: clean_pk,
                        pubkey_verified,
                        metadata_authorized: share_existing_metadata,
                        joined_at: Instant::now(),
                    },
                );
                let host_id = room.ensure_host();
                let is_host = host_id.as_deref() == Some(peer_id.as_str());
                let shown_owner = visible_owner_pubkey(
                    bound_owner.as_deref(),
                    expected_owner.as_deref(),
                    claimed_owner.as_deref(),
                    pubkey_verified,
                );
                current_room = Some(normalized.clone());
                current_room_owner_visible = shown_owner.is_some();
                current_room_metadata_authorized = share_existing_metadata;

                let existing_refs: Vec<&str> = existing_snapshot
                    .iter()
                    .map(|(pid, _, _, _)| pid.as_str())
                    .collect();
                send_json(
                    &tx,
                    &ServerMessage::JoinedRoom {
                        code: &normalized,
                        peer_id: &peer_id,
                        udp_token: &udp_token_hex,
                        existing_peers: existing_refs,
                        is_host,
                        host_peer_id: host_id.as_deref(),
                        owner_pubkey: shown_owner,
                    },
                );
                if share_existing_metadata {
                    for (pid, sid, pname, papp) in &existing_snapshot {
                        if *sid != 0 || !pname.is_empty() {
                            send_json(
                                &tx,
                                &ServerMessage::PeerUpdated {
                                    peer_id: pid,
                                    steam_id: *sid,
                                    name: pname,
                                    app_id: *papp,
                                },
                            );
                        }
                    }
                }
                drop(guard);
            }
            ClientMessage::UpdatePeer {
                steam_id,
                name,
                app_id,
                pubkey_hex,
            } => {
                if let Some(code) = &current_room {
                    let mut guard = registry.write().await;
                    if let Some(room) = guard.get_mut(code) {
                        if let Some(entry) = room.peers.get_mut(&peer_id) {
                            entry.steam_id = steam_id;
                            if !name.is_empty() {
                                entry.player_name = name.clone();
                            }
                            if app_id != 0 {
                                entry.app_id = app_id;
                            }
                            if let Some(pk) = pubkey_hex {
                                let clean = pk.trim().to_ascii_lowercase();
                                if !clean.is_empty() && entry.pubkey_hex.as_deref() != Some(&clean)
                                {
                                    entry.pubkey_hex = Some(clean);
                                    entry.pubkey_verified = false;
                                }
                            }
                        }
                        let _ = room.ensure_host();
                        for (pid, entry) in &room.peers {
                            if pid != &peer_id && entry.metadata_authorized {
                                send_json(
                                    &entry.signal_tx,
                                    &ServerMessage::PeerUpdated {
                                        peer_id: &peer_id,
                                        steam_id,
                                        name: &name,
                                        app_id,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            ClientMessage::SetCoHosts { co_hosts } => {
                if let Some(code) = current_room.clone() {
                    let _persist_guard = persist_locks.lock(&code).await;
                    let mut persist_record: Option<(String, Vec<String>, Vec<String>)> = None;
                    let mut validation_err: Option<&'static str> = None;
                    {
                        let mut guard = registry.write().await;
                        if let Some(room) = guard.get_mut(&code) {
                            let authorized = if let Some(ref owner_pk) = room.owner_pubkey {
                                room.peers.get(&peer_id).is_some_and(|e| {
                                    e.pubkey_verified
                                        && e.pubkey_hex.as_deref() == Some(owner_pk.as_str())
                                })
                            } else {
                                room.host_peer_id.as_deref() == Some(peer_id.as_str())
                            };
                            if authorized {
                                let is_bound = room.owner_pubkey.is_some();
                                match sanitize_co_hosts(&co_hosts, is_bound) {
                                    Ok(clean) => {
                                        let prev = room.co_hosts.clone();
                                        room.set_co_hosts(clean);
                                        let _ = room.ensure_host();
                                        if let Some(ref owner_pk) = room.owner_pubkey {
                                            persist_record = Some((
                                                owner_pk.clone(),
                                                room.co_hosts.clone(),
                                                prev,
                                            ));
                                        }
                                    }
                                    Err(msg) => {
                                        validation_err = Some(msg);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(msg) = validation_err {
                        send_error(&tx, msg);
                        continue;
                    }
                    if let (Some(ref st), Some((owner_pk, saved_co_hosts, prev_co_hosts))) =
                        (&store, persist_record)
                    {
                        if let Err(err) =
                            persist_room_async(st, code.clone(), owner_pk, saved_co_hosts).await
                        {
                            warn!("Failed to persist updated co-hosts for {code}: {err}");
                            let mut guard = registry.write().await;
                            if let Some(room) = guard.get_mut(&code) {
                                room.co_hosts = prev_co_hosts;
                                let _ = room.ensure_host();
                            }
                            send_error(&tx, "failed to persist updated co-hosts");
                        }
                    }
                }
            }
            ClientMessage::QueryRoom { code } => {
                let normalized = match normalize_room_code(&code) {
                    Ok(valid) => valid,
                    Err(msg) => {
                        send_error(&tx, msg);
                        continue;
                    }
                };
                if !query_limits.check_ip(peer_addr.ip()) {
                    send_error(&tx, "query_room rate limit exceeded");
                    continue;
                }
                let is_joined_member = current_room.as_deref() == Some(normalized.as_str());
                let guard = registry.read().await;
                if let Some(room) = guard.get(&normalized) {
                    let member_count = room.peers.len();
                    if is_joined_member {
                        let host_ref = if current_room_metadata_authorized {
                            room.host_peer_id.as_deref()
                        } else {
                            None
                        };
                        let owner_ref = if current_room_owner_visible {
                            room.owner_pubkey.as_deref()
                        } else {
                            None
                        };
                        let members = if current_room_metadata_authorized {
                            let actual_host = room.host_peer_id.as_deref();
                            room.peers
                                .iter()
                                .map(|(pid, e)| RoomMemberInfo {
                                    peer_id: pid.clone(),
                                    steam_id: e.steam_id,
                                    name: e.player_name.clone(),
                                    app_id: e.app_id,
                                    udp_active: e.udp_addr.is_some(),
                                    is_host: actual_host == Some(pid.as_str()),
                                    virtual_ip: Some(Room::virtual_ip_for_peer(pid)),
                                })
                                .collect()
                        } else {
                            Vec::new()
                        };
                        send_json(
                            &tx,
                            &ServerMessage::RoomStatus {
                                code: &normalized,
                                exists: true,
                                member_count,
                                host_peer_id: host_ref,
                                owner_pubkey: owner_ref,
                                members,
                            },
                        );
                    } else if member_count == 0 {
                        // Hide idle persisted owner_pubkey rooms from unauthenticated enumeration.
                        send_json(
                            &tx,
                            &ServerMessage::RoomStatus {
                                code: &normalized,
                                exists: false,
                                member_count: 0,
                                host_peer_id: None,
                                owner_pubkey: None,
                                members: Vec::new(),
                            },
                        );
                    } else {
                        send_json(
                            &tx,
                            &ServerMessage::RoomStatus {
                                code: &normalized,
                                exists: true,
                                member_count,
                                host_peer_id: None,
                                owner_pubkey: None,
                                members: Vec::new(),
                            },
                        );
                    }
                } else {
                    send_json(
                        &tx,
                        &ServerMessage::RoomStatus {
                            code: &normalized,
                            exists: false,
                            member_count: 0,
                            host_peer_id: None,
                            owner_pubkey: None,
                            members: Vec::new(),
                        },
                    );
                }
            }
            ClientMessage::Signal {
                target_peer,
                payload,
            } => {
                if let Some(code) = &current_room {
                    let guard = registry.read().await;
                    if let Some(room) = guard.get(code) {
                        if target_peer == "*" {
                            for (pid, target) in &room.peers {
                                if pid != &peer_id {
                                    send_json(
                                        &target.signal_tx,
                                        &ServerMessage::Signal {
                                            from_peer: &peer_id,
                                            payload: &payload,
                                        },
                                    );
                                }
                            }
                        } else if let Some(target) = room.peers.get(&target_peer) {
                            send_json(
                                &target.signal_tx,
                                &ServerMessage::Signal {
                                    from_peer: &peer_id,
                                    payload: &payload,
                                },
                            );
                        }
                    }
                }
            }
            ClientMessage::LeaveRoom => {
                leave_current_room(&registry, &mut current_room, &peer_id).await;
                current_room_metadata_authorized = false;
                current_room_owner_visible = false;
            }
        }
    }

    leave_current_room(&registry, &mut current_room, &peer_id).await;
    drop(tx);
    let _ = writer_task.await;
    Ok(())
}

async fn create_unique_room(
    registry: &RoomRegistry,
    peer_id: &str,
    tx: SignalTx,
    signal_ip: IpAddr,
    code_len: usize,
    udp_token: [u8; 16],
) -> Result<String, &'static str> {
    let mut guard = registry.write().await;
    if guard.len() >= MAX_ROOMS {
        return Err("relay room capacity reached");
    }
    let mut code = generate_room_code_with_len(code_len);
    while guard.contains_key(&code) {
        code = generate_room_code_with_len(code_len);
    }
    let mut room = Room {
        host_peer_id: Some(peer_id.to_string()),
        ..Room::default()
    };
    room.peers.insert(
        peer_id.to_string(),
        PeerEntry {
            signal_tx: tx,
            signal_ip,
            udp_addr: None,
            udp_token,
            udp_replay: Arc::new(Mutex::new(UdpReplayWindow::new())),
            steam_id: 0,
            player_name: String::new(),
            app_id: 0,
            pubkey_hex: None,
            pubkey_verified: false,
            metadata_authorized: true,
            joined_at: Instant::now(),
        },
    );
    guard.insert(code.clone(), room);
    Ok(code)
}

async fn leave_current_room(
    registry: &RoomRegistry,
    current_room: &mut Option<String>,
    peer_id: &str,
) {
    let Some(code) = current_room.take() else {
        return;
    };
    let mut guard = registry.write().await;
    if let Some(room) = guard.get_mut(&code) {
        let was_host = room.host_peer_id.as_deref() == Some(peer_id);
        room.peers.remove(peer_id);
        let updated_host = if was_host {
            room.ensure_host()
        } else {
            room.host_peer_id.clone()
        };
        let notify_host = if was_host {
            updated_host.as_deref()
        } else {
            None
        };
        for entry in room.peers.values() {
            send_json(
                &entry.signal_tx,
                &ServerMessage::PeerLeft {
                    peer_id,
                    host_peer_id: notify_host,
                },
            );
        }
        let expired_or_unreserved = room
            .reserved_until
            .map_or(true, |until| Instant::now() >= until);
        if room.peers.is_empty() && expired_or_unreserved && room.owner_pubkey.is_none() {
            guard.remove(&code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::room::relay_owner_auth_transcript;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn token_bucket_throttles_after_burst() {
        let mut bucket = TokenBucket::new();
        for _ in 0..(RATE_LIMIT_BURST as usize) {
            assert!(bucket.allow(), "expected burst token to be allowed");
        }
        assert!(!bucket.allow(), "expected request past burst to be throttled");
    }

    #[test]
    fn visible_owner_pubkey_redacts_unauthenticated_joiners() {
        let owner = "aa".repeat(32);
        let other = "bb".repeat(32);
        assert_eq!(visible_owner_pubkey(Some(&owner), None, None, false), None);
        assert_eq!(
            visible_owner_pubkey(Some(&owner), Some(&other), None, false),
            None
        );
        assert_eq!(
            visible_owner_pubkey(Some(&owner), None, Some(&owner), false),
            None
        );
        assert_eq!(
            visible_owner_pubkey(Some(&owner), Some(&owner), None, false),
            Some(owner.as_str())
        );
        assert_eq!(
            visible_owner_pubkey(Some(&owner), None, Some(&owner), true),
            Some(owner.as_str())
        );
    }

    async fn read_json_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> serde_json::Value {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("timed out reading signaling line")
            .expect("failed reading signaling line");
        assert!(n > 0, "unexpected EOF from signaling server");
        serde_json::from_str(line.trim()).expect("valid JSON from signaling server")
    }

    async fn send_json_line(writer: &mut tokio::net::tcp::OwnedWriteHalf, val: &serde_json::Value) {
        let mut s = serde_json::to_string(val).unwrap();
        s.push('\n');
        writer.write_all(s.as_bytes()).await.unwrap();
    }

    async fn read_hello(
        reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
        writer: &mut tokio::net::tcp::OwnedWriteHalf,
    ) -> (String, String) {
        send_json_line(writer, &serde_json::json!({ "type": "request_challenge" })).await;
        let msg = read_json_line(reader).await;
        assert_eq!(msg["type"], "challenge");
        (
            msg["peer_id"].as_str().unwrap().to_string(),
            msg["nonce"].as_str().unwrap().to_string(),
        )
    }

    #[tokio::test]
    async fn join_room_without_expected_owner_does_not_leak_owner_pubkey() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry: RoomRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let srv = tokio::spawn(serve_signaling_listener_with_options(
            listener,
            registry,
            None,
            None,
            SignalingOptions::default(),
        ));

        let owner_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let owner_pk_hex = hex::encode(owner_sk.verifying_key().to_bytes());
        let code = "OWNERTST01";

        let s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r1, mut w1) = s1.into_split();
        let mut r1 = BufReader::new(r1);
        let (p1, n1) = read_hello(&mut r1, &mut w1).await;
        let n1_arr: [u8; 16] = hex::decode(&n1).unwrap().try_into().unwrap();
        let owner_pk_bytes = owner_sk.verifying_key().to_bytes();
        let digest = relay_owner_auth_transcript(
            "join_or_create_room",
            code,
            &p1,
            &n1_arr,
            &owner_pk_bytes,
            None,
        );
        let sig = hex::encode(owner_sk.sign(&digest).to_bytes());
        send_json_line(
            &mut w1,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": code,
                "steam_id": 76561198000000001u64,
                "name": "HostPlayer",
                "app_id": 480,
                "pubkey_hex": owner_pk_hex,
                "owner_pubkey": owner_pk_hex,
                "auth_sig": sig,
            }),
        )
        .await;
        let j1 = read_json_line(&mut r1).await;
        assert_eq!(j1["type"], "joined_room");
        assert_eq!(j1["owner_pubkey"].as_str(), Some(owner_pk_hex.as_str()));

        // Stranger joins via join_room without expected_owner_pubkey -> owner_pubkey MUST be omitted/null.
        let s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r2, mut w2) = s2.into_split();
        let mut r2 = BufReader::new(r2);
        let _ = read_hello(&mut r2, &mut w2).await;
        send_json_line(
            &mut w2,
            &serde_json::json!({
                "type": "join_room",
                "code": code,
            }),
        )
        .await;
        let j2 = read_json_line(&mut r2).await;
        assert_eq!(j2["type"], "joined_room");
        assert!(
            j2.get("owner_pubkey").is_none() || j2["owner_pubkey"].is_null(),
            "owner_pubkey leaked to unauthenticated join_room: {j2}"
        );

        // Stranger joins via join_or_create_room without pubkey proof -> no owner_pubkey and no PeerUpdated metadata.
        let s3 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r3, mut w3) = s3.into_split();
        let mut r3 = BufReader::new(r3);
        let _ = read_hello(&mut r3, &mut w3).await;
        send_json_line(
            &mut w3,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": code,
                "name": "Stranger",
            }),
        )
        .await;
        let j3 = read_json_line(&mut r3).await;
        assert_eq!(j3["type"], "joined_room");
        assert!(
            j3.get("owner_pubkey").is_none() || j3["owner_pubkey"].is_null(),
            "owner_pubkey leaked to unauthenticated join_or_create_room: {j3}"
        );
        let maybe_meta = tokio::time::timeout(Duration::from_millis(150), read_json_line(&mut r3)).await;
        assert!(
            maybe_meta.is_err(),
            "expected no PeerUpdated metadata sent to unverified joiner, got: {maybe_meta:?}"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn join_or_create_concurrent_ownership_claim_is_atomic() {
        let dir = std::env::temp_dir().join(format!("osf_relay_race_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("ownership.json");
        let registry: RoomRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let store = OwnershipStore::load_into_registry(store_path.clone(), &registry)
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_signaling_listener_with_options(
            listener,
            registry.clone(),
            Some(store),
            None,
            SignalingOptions::default(),
        ));

        let code = "RACECLAIM1";
        let sk_a = SigningKey::from_bytes(&[0x22u8; 32]);
        let pk_a = hex::encode(sk_a.verifying_key().to_bytes());
        let sk_b = SigningKey::from_bytes(&[0x33u8; 32]);
        let pk_b = hex::encode(sk_b.verifying_key().to_bytes());

        let s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r1, mut w1) = s1.into_split();
        let mut r1 = BufReader::new(r1);
        let (p1, n1) = read_hello(&mut r1, &mut w1).await;
        let n1_arr: [u8; 16] = hex::decode(&n1).unwrap().try_into().unwrap();
        let pk_a_bytes = sk_a.verifying_key().to_bytes();
        let sig_a = hex::encode(
            sk_a.sign(&relay_owner_auth_transcript(
                "join_or_create_room",
                code,
                &p1,
                &n1_arr,
                &pk_a_bytes,
                None,
            ))
            .to_bytes(),
        );

        let s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r2, mut w2) = s2.into_split();
        let mut r2 = BufReader::new(r2);
        let (p2, n2) = read_hello(&mut r2, &mut w2).await;
        let n2_arr: [u8; 16] = hex::decode(&n2).unwrap().try_into().unwrap();
        let pk_b_bytes = sk_b.verifying_key().to_bytes();
        let sig_b = hex::encode(
            sk_b.sign(&relay_owner_auth_transcript(
                "join_or_create_room",
                code,
                &p2,
                &n2_arr,
                &pk_b_bytes,
                None,
            ))
            .to_bytes(),
        );

        let req_a = serde_json::json!({
            "type": "join_or_create_room",
            "code": code,
            "pubkey_hex": pk_a,
            "owner_pubkey": pk_a,
            "auth_sig": sig_a,
        });
        let req_b = serde_json::json!({
            "type": "join_or_create_room",
            "code": code,
            "pubkey_hex": pk_b,
            "owner_pubkey": pk_b,
            "auth_sig": sig_b,
        });

        let ((), ()) = tokio::join!(
            send_json_line(&mut w1, &req_a),
            send_json_line(&mut w2, &req_b),
        );
        let (resp1, resp2) = tokio::join!(read_json_line(&mut r1), read_json_line(&mut r2));
        let joined_cnt = [&resp1, &resp2]
            .iter()
            .filter(|r| r["type"].as_str() == Some("joined_room"))
            .count();
        let mismatch_cnt = [&resp1, &resp2]
            .iter()
            .filter(|r| {
                r["type"].as_str() == Some("error")
                    && r["code"].as_str() == Some("ownership_mismatch")
            })
            .count();
        assert_eq!(joined_cnt, 1, "expected exactly 1 winner: {resp1} / {resp2}");
        assert_eq!(
            mismatch_cnt, 1,
            "expected exactly 1 ownership_mismatch: {resp1} / {resp2}"
        );

        let disk_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        let reg_owner = registry.read().await.get(code).unwrap().owner_pubkey.clone().unwrap();
        let disk_owner = disk_json[code]["owner_pubkey"].as_str().unwrap();
        assert_eq!(
            reg_owner.as_str(),
            disk_owner,
            "in-memory owner and persisted owner must match after concurrent race"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn query_room_redacts_bound_room_metadata_and_unbound_expected_owner_rejected() {
        use ed25519_dalek::{Signer, SigningKey};

        let registry: RoomRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(serve_signaling_listener_with_options(
            listener,
            registry.clone(),
            None,
            None,
            SignalingOptions::default(),
        ));

        let owner_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let owner_pk_bytes = owner_sk.verifying_key().to_bytes();
        let owner_pk = hex::encode(owner_pk_bytes);
        let bound_code = "BOUNDQUERY26";
        let unbound_code = "UNBOUNDEXP26";

        // Owner creates and binds BOUNDQUERY26.
        let (r_o, mut w_o) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_o = BufReader::new(r_o);
        let (p_o, n_o) = read_hello(&mut r_o, &mut w_o).await;
        let n_o_arr: [u8; 16] = hex::decode(&n_o).unwrap().try_into().unwrap();
        let sig_o = hex::encode(
            owner_sk
                .sign(&relay_owner_auth_transcript(
                    "join_or_create_room",
                    bound_code,
                    &p_o,
                    &n_o_arr,
                    &owner_pk_bytes,
                    None,
                ))
                .to_bytes(),
        );
        send_json_line(
            &mut w_o,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": bound_code,
                "steam_id": 76561198000000001u64,
                "name": "Owner",
                "pubkey_hex": owner_pk,
                "owner_pubkey": owner_pk,
                "auth_sig": sig_o,
            }),
        )
        .await;
        let joined_o = read_json_line(&mut r_o).await;
        assert_eq!(joined_o["type"].as_str(), Some("joined_room"));

        // Unauthenticated joiner joins BOUNDQUERY26 and calls query_room -> must be redacted.
        let (r_u, mut w_u) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_u = BufReader::new(r_u);
        let _ = read_hello(&mut r_u, &mut w_u).await;
        send_json_line(
            &mut w_u,
            &serde_json::json!({
                "type": "join_room",
                "code": bound_code,
            }),
        )
        .await;
        let joined_u = read_json_line(&mut r_u).await;
        assert_eq!(joined_u["type"].as_str(), Some("joined_room"));
        assert!(joined_u["owner_pubkey"].is_null());

        send_json_line(
            &mut w_u,
            &serde_json::json!({ "type": "query_room", "code": bound_code }),
        )
        .await;
        let q_u = read_json_line(&mut r_u).await;
        assert_eq!(q_u["type"].as_str(), Some("room_status"));
        assert_eq!(q_u["exists"].as_bool(), Some(true));
        assert_eq!(q_u["member_count"].as_u64(), Some(2));
        assert!(q_u["owner_pubkey"].is_null(), "owner_pubkey must be redacted: {q_u}");
        assert!(q_u["host_peer_id"].is_null(), "host_peer_id must be redacted: {q_u}");
        assert_eq!(q_u["members"].as_array().unwrap().len(), 0, "members must be redacted: {q_u}");

        // Owner querying own bound room still sees owner_pubkey and members.
        let _ = read_json_line(&mut r_o).await; // peer_joined from unauth user
        send_json_line(
            &mut w_o,
            &serde_json::json!({ "type": "query_room", "code": bound_code }),
        )
        .await;
        let q_o = read_json_line(&mut r_o).await;
        assert_eq!(q_o["owner_pubkey"].as_str(), Some(owner_pk.as_str()));
        assert_eq!(q_o["members"].as_array().unwrap().len(), 2);

        // Unbound room exists; joining with expected_owner_pubkey must fail with ownership_mismatch.
        let (r_x, mut w_x) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_x = BufReader::new(r_x);
        let _ = read_hello(&mut r_x, &mut w_x).await;
        send_json_line(
            &mut w_x,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": unbound_code,
            }),
        )
        .await;
        assert_eq!(read_json_line(&mut r_x).await["type"].as_str(), Some("joined_room"));

        let (r_c, mut w_c) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_c = BufReader::new(r_c);
        let _ = read_hello(&mut r_c, &mut w_c).await;
        send_json_line(
            &mut w_c,
            &serde_json::json!({
                "type": "join_room",
                "code": unbound_code,
                "expected_owner_pubkey": owner_pk,
            }),
        )
        .await;
        let err_jr = read_json_line(&mut r_c).await;
        assert_eq!(err_jr["code"].as_str(), Some("ownership_mismatch"), "got: {err_jr}");

        send_json_line(
            &mut w_c,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": unbound_code,
                "expected_owner_pubkey": owner_pk,
            }),
        )
        .await;
        let err_joc = read_json_line(&mut r_c).await;
        assert_eq!(err_joc["code"].as_str(), Some("ownership_mismatch"), "got: {err_joc}");

        srv.abort();
    }

    #[tokio::test]
    async fn bound_room_does_not_broadcast_peer_updated_to_unverified_members() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let registry: RoomRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let srv = tokio::spawn(serve_signaling_listener_with_options(
            listener,
            registry,
            None,
            None,
            SignalingOptions::default(),
        ));

        let owner_sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let owner_pk_bytes = owner_sk.verifying_key().to_bytes();
        let owner_pk = hex::encode(owner_pk_bytes);
        let bound_code = "BOUNDLIVE26";

        // Owner binds the room.
        let (r_o, mut w_o) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_o = BufReader::new(r_o);
        let (p_o, n_o) = read_hello(&mut r_o, &mut w_o).await;
        let n_o_arr: [u8; 16] = hex::decode(&n_o).unwrap().try_into().unwrap();
        let sig_o = hex::encode(
            owner_sk
                .sign(&relay_owner_auth_transcript(
                    "join_or_create_room",
                    bound_code,
                    &p_o,
                    &n_o_arr,
                    &owner_pk_bytes,
                    None,
                ))
                .to_bytes(),
        );
        send_json_line(
            &mut w_o,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": bound_code,
                "steam_id": 76561198000000001u64,
                "name": "OwnerPlayer",
                "app_id": 480,
                "pubkey_hex": owner_pk,
                "owner_pubkey": owner_pk,
                "auth_sig": sig_o,
            }),
        )
        .await;
        let joined_o = read_json_line(&mut r_o).await;
        assert_eq!(joined_o["type"], "joined_room");

        // Unverified stranger joins without expected_owner_pubkey or auth_sig.
        let (r_s, mut w_s) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_s = BufReader::new(r_s);
        let _ = read_hello(&mut r_s, &mut w_s).await;
        send_json_line(
            &mut w_s,
            &serde_json::json!({
                "type": "join_room",
                "code": bound_code,
            }),
        )
        .await;
        let joined_s = read_json_line(&mut r_s).await;
        assert_eq!(joined_s["type"], "joined_room");
        let owner_saw_stranger = read_json_line(&mut r_o).await;
        assert_eq!(owner_saw_stranger["type"], "peer_joined");

        // Authorized guest joins with matching expected_owner_pubkey and metadata.
        let (r_g, mut w_g) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_g = BufReader::new(r_g);
        let _ = read_hello(&mut r_g, &mut w_g).await;
        send_json_line(
            &mut w_g,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": bound_code,
                "expected_owner_pubkey": owner_pk,
                "steam_id": 76561198000000002u64,
                "name": "AuthorizedGuest",
                "app_id": 480,
            }),
        )
        .await;

        let owner_saw_guest_join = read_json_line(&mut r_o).await;
        assert_eq!(owner_saw_guest_join["type"], "peer_joined");
        let owner_saw_guest_meta = read_json_line(&mut r_o).await;
        assert_eq!(owner_saw_guest_meta["type"], "peer_updated");
        assert_eq!(owner_saw_guest_meta["name"], "AuthorizedGuest");
        assert_eq!(owner_saw_guest_meta["steam_id"], 76561198000000002u64);
        assert_eq!(owner_saw_guest_meta["app_id"], 480);

        let guest_joined = read_json_line(&mut r_g).await;
        assert_eq!(guest_joined["type"], "joined_room");
        let guest_saw_owner_meta = read_json_line(&mut r_g).await;
        assert_eq!(guest_saw_owner_meta["type"], "peer_updated");
        assert_eq!(guest_saw_owner_meta["name"], "OwnerPlayer");

        let stranger_saw_guest_join = read_json_line(&mut r_s).await;
        assert_eq!(stranger_saw_guest_join["type"], "peer_joined");
        let stranger_leaked_join_meta =
            tokio::time::timeout(Duration::from_millis(150), read_json_line(&mut r_s)).await;
        assert!(
            stranger_leaked_join_meta.is_err(),
            "expected no peer_updated on join for unverified member, got: {stranger_leaked_join_meta:?}"
        );

        // Authorized guest updates metadata -> owner receives it, unverified stranger does not.
        send_json_line(
            &mut w_g,
            &serde_json::json!({
                "type": "update_peer",
                "steam_id": 76561198000000002u64,
                "name": "SecretRenamed",
                "app_id": 730,
            }),
        )
        .await;

        let owner_saw_update = read_json_line(&mut r_o).await;
        assert_eq!(owner_saw_update["type"], "peer_updated");
        assert_eq!(owner_saw_update["name"], "SecretRenamed");
        assert_eq!(owner_saw_update["app_id"], 730);

        let stranger_leaked_update =
            tokio::time::timeout(Duration::from_millis(150), read_json_line(&mut r_s)).await;
        assert!(
            stranger_leaked_update.is_err(),
            "expected no peer_updated on update_peer for unverified member, got: {stranger_leaked_update:?}"
        );

        // Unbound room sanity check: peer_updated is still broadcast to all members.
        let unbound_code = "UNBOUNDLIVE26";
        let (r_u1, mut w_u1) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_u1 = BufReader::new(r_u1);
        let _ = read_hello(&mut r_u1, &mut w_u1).await;
        send_json_line(
            &mut w_u1,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": unbound_code,
            }),
        )
        .await;
        assert_eq!(read_json_line(&mut r_u1).await["type"], "joined_room");

        let (r_u2, mut w_u2) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_u2 = BufReader::new(r_u2);
        let _ = read_hello(&mut r_u2, &mut w_u2).await;
        send_json_line(
            &mut w_u2,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": unbound_code,
            }),
        )
        .await;
        assert_eq!(read_json_line(&mut r_u2).await["type"], "joined_room");
        assert_eq!(read_json_line(&mut r_u1).await["type"], "peer_joined");

        send_json_line(
            &mut w_u2,
            &serde_json::json!({
                "type": "update_peer",
                "steam_id": 42u64,
                "name": "OpenPlayer",
                "app_id": 480,
            }),
        )
        .await;
        let u1_saw_update = read_json_line(&mut r_u1).await;
        assert_eq!(u1_saw_update["type"], "peer_updated");
        assert_eq!(u1_saw_update["name"], "OpenPlayer");

        srv.abort();
    }

    #[tokio::test]
    async fn set_co_hosts_waits_for_room_persist_lock() {
        let dir =
            std::env::temp_dir().join(format!("osf_relay_cohost_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("ownership.json");
        let registry: RoomRegistry = Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let store = OwnershipStore::load_into_registry(store_path.clone(), &registry)
            .await
            .unwrap();
        let persist_locks = RoomPersistLocks::new();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reg_srv = registry.clone();
        let store_srv = store.clone();
        let pl_srv = persist_locks.clone();
        let conn_task = tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            let _ = handle_connection(
                stream,
                peer_addr,
                reg_srv,
                Some(store_srv),
                BoundedWindowRateLimiter::new(QUERY_ROOM_LIMIT, QUERY_ROOM_WINDOW),
                BoundedWindowRateLimiter::new(RESERVE_CLAIM_LIMIT, RESERVE_CLAIM_WINDOW),
                BoundedWindowRateLimiter::new(FAILED_JOIN_LIMIT, FAILED_JOIN_WINDOW),
                pl_srv,
                SignalingOptions::default(),
            )
            .await;
        });

        let code = "COHOSTLOCK26";
        let owner_sk = SigningKey::from_bytes(&[0x52u8; 32]);
        let owner_pk_bytes = owner_sk.verifying_key().to_bytes();
        let owner_pk = hex::encode(owner_pk_bytes);
        let co_host_pk = hex::encode(SigningKey::from_bytes(&[0x55u8; 32]).verifying_key().to_bytes());

        let (r_o, mut w_o) = tokio::net::TcpStream::connect(addr).await.unwrap().into_split();
        let mut r_o = BufReader::new(r_o);
        let (p_o, n_o) = read_hello(&mut r_o, &mut w_o).await;
        let n_o_arr: [u8; 16] = hex::decode(&n_o).unwrap().try_into().unwrap();
        let sig_o = hex::encode(
            owner_sk
                .sign(&relay_owner_auth_transcript(
                    "join_or_create_room",
                    code,
                    &p_o,
                    &n_o_arr,
                    &owner_pk_bytes,
                    None,
                ))
                .to_bytes(),
        );
        send_json_line(
            &mut w_o,
            &serde_json::json!({
                "type": "join_or_create_room",
                "code": code,
                "pubkey_hex": owner_pk,
                "owner_pubkey": owner_pk,
                "auth_sig": sig_o,
            }),
        )
        .await;
        assert_eq!(read_json_line(&mut r_o).await["type"], "joined_room");

        let held_guard = persist_locks.lock(code).await;
        send_json_line(
            &mut w_o,
            &serde_json::json!({
                "type": "set_co_hosts",
                "co_hosts": [co_host_pk],
            }),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            registry.read().await.get(code).unwrap().co_hosts.is_empty(),
            "set_co_hosts mutated room state while room persist lock was held"
        );

        drop(held_guard);
        send_json_line(
            &mut w_o,
            &serde_json::json!({
                "type": "query_room",
                "code": code,
            }),
        )
        .await;
        assert_eq!(read_json_line(&mut r_o).await["type"], "room_status");

        assert_eq!(
            registry.read().await.get(code).unwrap().co_hosts,
            vec![co_host_pk.clone()]
        );
        let disk_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&store_path).unwrap()).unwrap();
        assert_eq!(disk_json[code]["co_hosts"], serde_json::json!([co_host_pk]));

        conn_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn room_persist_locks_evicts_entry_when_uncontended_and_retains_while_contended() {
        let locks = RoomPersistLocks::new();
        {
            let _g = locks.lock("EVICT1").await;
            assert_eq!(locks.map.lock().unwrap().len(), 1);
        }
        assert!(
            locks.map.lock().unwrap().is_empty(),
            "uncontended RoomPersistGuard must evict map entry on drop"
        );

        // Contended waiter must keep the lock entry alive until both release.
        let g1 = locks.lock("CONTEND1").await;
        let locks_c = locks.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let waiter = tokio::spawn(async move {
            let _ = entered_tx.send(());
            let _g2 = locks_c.lock("CONTEND1").await;
            let _ = release_rx.await;
        });
        let _ = entered_rx.await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(g1);
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(
            locks.map.lock().unwrap().len(),
            1,
            "entry must stay in map while second waiter holds it"
        );
        let _ = release_tx.send(());
        waiter.await.unwrap();
        assert!(
            locks.map.lock().unwrap().is_empty(),
            "entry must be evicted once final waiter drops"
        );
    }
}
