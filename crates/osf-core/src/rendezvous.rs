use crate::mqtt_crypto::{
    build_rustls_client_config, derive_mqtt_envelope_key, mqtt_room_all_topic,
    mqtt_room_peer_topic, open_mqtt_envelope_with_nonce, parse_endpoint_with_policy,
    seal_mqtt_envelope, sign_mqtt_bye, sign_mqtt_chat_v1, sign_mqtt_presence_v3, verify_mqtt_bye,
    verify_mqtt_chat_v1, verify_mqtt_presence_v3, verify_resolved_addr_security,
    MqttNonceReplayCache, MqttPresenceFields, TlsEndpoint,
};
use rand::rngs::OsRng;
use rand::{Rng, RngCore};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MAX_VERIFIED_PEERS: usize = 256;
const MAX_REVOKED_PRESENCE_NONCES: usize = 2048;
const MAX_PRESENCE_TS_SKEW_SECS: u64 = 300;
const MQTT_NONCE_REPLAY_CAP: usize = 4096;

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const DEFAULT_PUBLIC_BROKERS: &[&str] = &[
    "mqtts://broker.emqx.io:8883",
    "mqtts://broker.hivemq.com:8883",
    "mqtts://test.mosquitto.org:8886",
];

pub type MqttBrokerEndpoint = TlsEndpoint;

enum MqttStream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl MqttStream {
    fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::Tls(s) => s.sock.set_read_timeout(dur),
        }
    }
}

impl Read for MqttStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for MqttStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MqttMember {
    pub peer_id: String,
    pub steam_id: u64,
    pub name: String,
    pub app_id: u32,
    pub direct: bool,
    pub status: String,
    pub connect: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_hex: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HerePayload {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    peer_id: String,
    #[serde(default)]
    steam_id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    app_id: u32,
    #[serde(default)]
    direct: u8,
    #[serde(default)]
    status: String,
    #[serde(default)]
    connect: String,
    #[serde(default)]
    identity_pk: Option<String>,
    #[serde(default)]
    hello_nonce: Option<String>,
    #[serde(default)]
    hello_sig: Option<String>,
    #[serde(default)]
    ts: Option<u64>,
    #[serde(default)]
    sig_v: Option<u8>,
    #[serde(default)]
    ids: Vec<u64>,
}

pub fn is_mqtt_signaling(server: &str) -> bool {
    let low = server.trim().to_ascii_lowercase();
    low.is_empty()
        || low == "public"
        || low == "stun"
        || low == "auto"
        || low.starts_with("mqtt://")
        || low.starts_with("mqtts://")
}

/// Returns `true` when `server` points at the built-in default public MQTT brokers.
pub fn is_public_mqtt_broker(server: &str) -> bool {
    let trimmed = server.trim();
    let low = trimmed.to_ascii_lowercase();
    if low.is_empty() || low == "public" || low == "stun" || low == "auto" {
        return true;
    }
    if let Ok(ep) = parse_endpoint_with_policy(trimmed, 8883, true, true) {
        let host = ep.host.to_ascii_lowercase();
        return matches!(
            host.as_str(),
            "broker.emqx.io" | "broker.hivemq.com" | "test.mosquitto.org"
        );
    }
    false
}

/// Resolves MQTT broker endpoints under the plaintext/loopback policy.
/// When a custom broker is configured, returns ONLY that broker (no silent fallback to public brokers).
pub fn resolve_mqtt_brokers_with_policy(
    server: &str,
    allow_insecure: bool,
) -> Result<Vec<MqttBrokerEndpoint>, String> {
    let trimmed = server.trim();
    let low = trimmed.to_ascii_lowercase();

    if !low.is_empty() && low != "public" && low != "stun" && low != "auto" {
        let default_port = if low.starts_with("mqtt://") { 1883 } else { 8883 };
        let default_tls = !low.starts_with("mqtt://");
        return Ok(vec![parse_endpoint_with_policy(
            trimmed,
            default_port,
            default_tls,
            allow_insecure,
        )?]);
    }

    let list: Vec<MqttBrokerEndpoint> = DEFAULT_PUBLIC_BROKERS
        .iter()
        .filter_map(|b| parse_endpoint_with_policy(b, 8883, true, allow_insecure).ok())
        .collect();
    if list.is_empty() {
        return Err("no valid public MQTT brokers configured".to_string());
    }
    Ok(list)
}

/// Resolves MQTT broker endpoints. When a custom broker is configured, returns ONLY
/// that broker (no silent fallback to public brokers). Non-loopback plaintext endpoints
/// without `?insecure=1` are excluded.
pub fn resolve_mqtt_brokers(server: &str) -> Vec<MqttBrokerEndpoint> {
    resolve_mqtt_brokers_with_policy(server, false).unwrap_or_default()
}

pub const MIN_ROOM_CODE_LEN: usize = 6;
pub const MAX_ROOM_CODE_LEN: usize = 32;
pub const RECOMMENDED_PUBLIC_ROOM_CODE_LEN: usize = 12;
pub const DEFAULT_QUICK_ROOM_CODE_LEN: usize = 16;
pub const DEFAULT_PERMANENT_ROOM_CODE_LEN: usize = 16;
pub const RELAY_V2_VERSION: u8 = 0x02;

/// Returns `true` when a room on a public MQTT broker lacks a secret `room_key` and has a short
/// code (`< 12` chars) vulnerable to offline topic/envelope enumeration.
pub fn is_weak_keyless_room_code(room_code: &str, has_room_key: bool) -> bool {
    !has_room_key && room_code.trim().len() < RECOMMENDED_PUBLIC_ROOM_CODE_LEN
}

/// Normalizes and validates a room code (`6..=32` ASCII alphanumeric characters).
/// Rejecting non-alphanumeric characters also prevents MQTT topic wildcard injection (`+`, `#`, `/`).
pub fn normalize_room_code(raw: &str) -> Result<String, String> {
    let normalized = raw.trim().to_ascii_uppercase();
    if !(MIN_ROOM_CODE_LEN..=MAX_ROOM_CODE_LEN).contains(&normalized.len()) {
        return Err(format!(
            "room code must be {MIN_ROOM_CODE_LEN}..={MAX_ROOM_CODE_LEN} characters, got {} ('{normalized}')",
            normalized.len()
        ));
    }
    if !normalized.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("room code must contain only ASCII letters and digits".to_string());
    }
    Ok(normalized)
}

pub fn is_valid_room_code(raw: &str) -> bool {
    normalize_room_code(raw).is_ok()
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
    generate_room_code_with_len(DEFAULT_QUICK_ROOM_CODE_LEN)
}

/// Encodes an outbound `osf-relay` UDP envelope.
/// Uses the legacy 14-byte v1 header `[6B room][8B peer]` when `room_code.len() == 6`
/// for backward compatibility, and v2 `[0x02][len: u8][room][8B peer]` for 7..=32 char codes.
pub fn encode_udp_relay_envelope(
    room_code: &str,
    peer_id: &str,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let code = normalize_room_code(raw_or_str(room_code))?;
    if peer_id.len() != 8 || !peer_id.is_ascii() {
        return Err("peer_id must be 8 ASCII characters".to_string());
    }
    if code.len() == 6 {
        let mut out = Vec::with_capacity(6 + 8 + payload.len());
        out.extend_from_slice(code.as_bytes());
        out.extend_from_slice(peer_id.as_bytes());
        out.extend_from_slice(payload);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(2 + code.len() + 8 + payload.len());
        out.push(RELAY_V2_VERSION);
        out.push(code.len() as u8);
        out.extend_from_slice(code.as_bytes());
        out.extend_from_slice(peer_id.as_bytes());
        out.extend_from_slice(payload);
        Ok(out)
    }
}

#[inline]
fn raw_or_str(s: &str) -> &str {
    s
}

pub fn encode_remaining_len(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
}

pub fn decode_remaining_len(buf: &[u8]) -> Option<(usize, usize)> {
    let mut mult = 1usize;
    let mut val = 0usize;
    for (idx, &b) in buf.iter().take(4).enumerate() {
        val += ((b & 0x7F) as usize) * mult;
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
        mult *= 128;
    }
    None
}

fn push_mqtt_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize);
    buf.push((len >> 8) as u8);
    buf.push((len & 0xFF) as u8);
    buf.extend_from_slice(&bytes[..len]);
}

pub fn build_connect_packet(client_id: &str, keepalive_secs: u16) -> Vec<u8> {
    let mut payload = Vec::new();
    push_mqtt_str(&mut payload, "MQTT");
    payload.push(4); // Protocol level 4 (MQTT 3.1.1)
    payload.push(0x02); // Clean session
    payload.push((keepalive_secs >> 8) as u8);
    payload.push((keepalive_secs & 0xFF) as u8);
    push_mqtt_str(&mut payload, client_id);

    let mut pkt = vec![0x10];
    encode_remaining_len(payload.len(), &mut pkt);
    pkt.extend_from_slice(&payload);
    pkt
}

pub fn build_subscribe_packet(packet_id: u16, topic: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push((packet_id >> 8) as u8);
    payload.push((packet_id & 0xFF) as u8);
    push_mqtt_str(&mut payload, topic);
    payload.push(0x00); // QoS 0

    let mut pkt = vec![0x82];
    encode_remaining_len(payload.len(), &mut pkt);
    pkt.extend_from_slice(&payload);
    pkt
}

pub fn build_publish_packet(topic: &str, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::new();
    push_mqtt_str(&mut payload, topic);
    payload.extend_from_slice(body);

    let mut pkt = vec![0x30];
    encode_remaining_len(payload.len(), &mut pkt);
    pkt.extend_from_slice(&payload);
    pkt
}

pub fn parse_publish_payload(packet_header: u8, body: &[u8]) -> Option<(&str, &[u8])> {
    if body.len() < 2 {
        return None;
    }
    let topic_len = ((body[0] as usize) << 8) | (body[1] as usize);
    if 2 + topic_len > body.len() {
        return None;
    }
    let topic = std::str::from_utf8(&body[2..2 + topic_len]).ok()?;
    let qos = (packet_header >> 1) & 0x03;
    let payload_offset = 2 + topic_len + if qos > 0 { 2 } else { 0 };
    if payload_offset > body.len() {
        return None;
    }
    Some((topic, &body[payload_offset..]))
}

/// Rejects weak keyless room codes (`< 12` chars without a room key) on public MQTT brokers
/// unless `allow_insecure` is explicitly enabled.
pub fn check_public_mqtt_room_code_policy(
    server: &str,
    room_code: &str,
    has_room_key: bool,
    allow_insecure: bool,
) -> Result<(), String> {
    if !allow_insecure
        && is_public_mqtt_broker(server)
        && is_weak_keyless_room_code(room_code, has_room_key)
    {
        return Err(format!(
            "room code shorter than {RECOMMENDED_PUBLIC_ROOM_CODE_LEN} chars without a passphrase/key is blocked on public MQTT brokers; set a passphrase, use a longer code, or use a self-hosted relay"
        ));
    }
    Ok(())
}

fn read_mqtt_packet(stream: &mut MqttStream) -> std::io::Result<(u8, Vec<u8>)> {
    const MAX_MQTT_PACKET_LEN: usize = 1_048_576;
    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));

    let res = (|| -> std::io::Result<(u8, Vec<u8>)> {
        let mut rem_len = 0usize;
        let mut mult = 1usize;
        let mut complete = false;
        for _ in 0..4 {
            let mut b = [0u8; 1];
            stream.read_exact(&mut b)?;
            rem_len += ((b[0] & 0x7F) as usize) * mult;
            if rem_len > MAX_MQTT_PACKET_LEN {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "MQTT packet exceeds maximum allowed size",
                ));
            }
            if (b[0] & 0x80) == 0 {
                complete = true;
                break;
            }
            mult *= 128;
        }
        if !complete {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed MQTT 4-byte Remaining Length varint",
            ));
        }
        let mut body = vec![0u8; rem_len];
        if rem_len > 0 {
            stream.read_exact(&mut body)?;
        }
        Ok((first[0], body))
    })();

    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    res
}

fn connect_mqtt_broker(server: &str, allow_insecure: bool) -> Result<(MqttStream, String), String> {
    let brokers = resolve_mqtt_brokers_with_policy(server, allow_insecure)?;
    let reply_id = format!("r{:08x}", rand::thread_rng().gen::<u32>());
    // Neutral random MQTT client_id avoids leaking project/room metadata to public brokers.
    let client_id = format!("c{:016x}", OsRng.next_u64());
    let connect_pkt = build_connect_packet(&client_id, 15);
    let mut last_err = String::from("no broker reachable");

    for broker in &brokers {
        let target = format!("{}:{}", broker.host, broker.port);
        let Ok(mut addrs) = target.to_socket_addrs() else {
            last_err = format!("{target}: DNS resolution failed");
            continue;
        };
        let Some(addr) = addrs.next() else {
            last_err = format!("{target}: no resolved address");
            continue;
        };
        if let Err(policy_err) = verify_resolved_addr_security(broker, addr) {
            return Err(policy_err);
        }
        match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
            Ok(tcp) => {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
                let mut stream = if broker.use_tls {
                    let tls_cfg = match build_rustls_client_config(broker.pin_sha256) {
                        Ok(c) => c,
                        Err(e) => {
                            last_err = format!("{target}: TLS init failed: {e}");
                            continue;
                        }
                    };
                    let server_name = match ServerName::try_from(broker.host.clone()) {
                        Ok(sn) => sn,
                        Err(_) => {
                            last_err = format!("{target}: invalid TLS server name");
                            continue;
                        }
                    };
                    let conn = match ClientConnection::new(tls_cfg, server_name) {
                        Ok(c) => c,
                        Err(e) => {
                            last_err = format!("{target}: TLS handshake setup failed: {e}");
                            continue;
                        }
                    };
                    let mut owned = StreamOwned::new(conn, tcp);
                    if let Err(e) = owned.flush() {
                        last_err = format!("{target}: TLS handshake failed: {e}");
                        continue;
                    }
                    MqttStream::Tls(Box::new(owned))
                } else {
                    MqttStream::Plain(tcp)
                };

                if stream.write_all(&connect_pkt).is_ok() && stream.flush().is_ok() {
                    match read_mqtt_packet(&mut stream) {
                        Ok((hdr, body)) if (hdr & 0xF0) == 0x20 && body.len() >= 2 && body[1] == 0 => {
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                            return Ok((stream, reply_id));
                        }
                        Ok(_) => last_err = format!("{target}: broker rejected CONNECT"),
                        Err(e) => last_err = format!("{target}: MQTT CONNACK failed: {e}"),
                    }
                } else {
                    last_err = format!("{target}: MQTT CONNECT write failed");
                }
            }
            Err(e) => last_err = format!("{target}: {e}"),
        }
    }

    Err(format!("failed to reach MQTT rendezvous ({last_err})"))
}

pub fn send_mqtt_chat(
    server: &str,
    room_code: &str,
    room_key: Option<&[u8; 32]>,
    sender: &str,
    text: &str,
) -> Result<(), String> {
    let code = normalize_room_code(room_code)?;
    check_public_mqtt_room_code_policy(server, &code, room_key.is_some(), false)?;
    let sanitized: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(250)
        .collect();
    let (mut stream, _cli_id) = connect_mqtt_broker(server, false)?;
    let all_topic = mqtt_room_all_topic(&code, room_key);
    let env_key = zeroize::Zeroizing::new(derive_mqtt_envelope_key(&code, room_key));
    let chat_json = serde_json::json!({
        "type": "chat",
        "from": sender,
        "text": sanitized.trim(),
    })
    .to_string();
    let sealed = seal_mqtt_envelope(&env_key, &all_topic, chat_json.as_bytes())?;
    stream
        .write_all(&build_publish_packet(&all_topic, &sealed))
        .map_err(|e| format!("MQTT PUBLISH failed: {e}"))?;
    let _ = stream.flush();
    std::thread::sleep(Duration::from_millis(30));
    let _ = stream.write_all(&[0xE0, 0x00]);
    let _ = stream.flush();
    Ok(())
}

pub fn send_mqtt_chat_signed(
    server: &str,
    room_code: &str,
    room_key: Option<&[u8; 32]>,
    peer_id: &str,
    identity_seed: &[u8; 32],
    sender: &str,
    text: &str,
) -> Result<(), String> {
    let code = normalize_room_code(room_code)?;
    check_public_mqtt_room_code_policy(server, &code, room_key.is_some(), false)?;
    let sanitized: String = text
        .chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .take(250)
        .collect();
    let trimmed = sanitized.trim();
    let mut chat_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut chat_nonce);
    let ts_unix = current_unix_secs();
    let (pk, sig) = sign_mqtt_chat_v1(
        &code,
        peer_id,
        identity_seed,
        &chat_nonce,
        ts_unix,
        sender,
        trimmed,
    );
    let (mut stream, _cli_id) = connect_mqtt_broker(server, false)?;
    let all_topic = mqtt_room_all_topic(&code, room_key);
    let env_key = zeroize::Zeroizing::new(derive_mqtt_envelope_key(&code, room_key));
    let chat_json = serde_json::json!({
        "type": "chat",
        "from": sender,
        "text": trimmed,
        "sig_v": 1u8,
        "peer_id": peer_id,
        "ts": ts_unix,
        "identity_pk": hex::encode(pk),
        "chat_nonce": hex::encode(chat_nonce),
        "chat_sig": hex::encode(sig),
    })
    .to_string();
    let sealed = seal_mqtt_envelope(&env_key, &all_topic, chat_json.as_bytes())?;
    stream
        .write_all(&build_publish_packet(&all_topic, &sealed))
        .map_err(|e| format!("MQTT PUBLISH failed: {e}"))?;
    let _ = stream.flush();
    std::thread::sleep(Duration::from_millis(30));
    let _ = stream.write_all(&[0xE0, 0x00]);
    let _ = stream.flush();
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ChatPayload {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default)]
    from: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    sig_v: Option<u8>,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    ts: Option<u64>,
    #[serde(default)]
    identity_pk: Option<String>,
    #[serde(default)]
    chat_nonce: Option<String>,
    #[serde(default)]
    chat_sig: Option<String>,
}

const MAX_SEEN_CHAT_NONCES: usize = 2048;

fn verify_chat_payload(
    code: &str,
    parsed: &ChatPayload,
    now_unix: u64,
    seen_nonces: &mut HashSet<([u8; 32], [u8; 16])>,
    seen_order: &mut VecDeque<([u8; 32], [u8; 16])>,
) -> Result<Option<String>, ()> {
    let has_any_sig = parsed.sig_v.is_some()
        || parsed.identity_pk.is_some()
        || parsed.chat_nonce.is_some()
        || parsed.chat_sig.is_some();
    if !has_any_sig {
        return Ok(None);
    }
    if parsed.sig_v != Some(1) {
        return Err(());
    }
    let Some(ts) = parsed.ts else {
        return Err(());
    };
    if now_unix.abs_diff(ts) > MAX_PRESENCE_TS_SKEW_SECS {
        return Err(());
    }
    let (Some(pid), Some(pk_hex), Some(nonce_hex), Some(sig_hex)) = (
        parsed.peer_id.as_deref().filter(|p| !p.is_empty()),
        parsed.identity_pk.as_deref(),
        parsed.chat_nonce.as_deref(),
        parsed.chat_sig.as_deref(),
    ) else {
        return Err(());
    };
    let (pk, nonce) = verify_mqtt_chat_v1(
        code,
        pid,
        pk_hex,
        nonce_hex,
        sig_hex,
        ts,
        &parsed.from,
        &parsed.text,
    )
    .map_err(|_| ())?;
    let key = (pk, nonce);
    if seen_nonces.contains(&key) {
        return Err(());
    }
    if seen_order.len() >= MAX_SEEN_CHAT_NONCES {
        if let Some(oldest) = seen_order.pop_front() {
            seen_nonces.remove(&oldest);
        }
    }
    seen_nonces.insert(key);
    seen_order.push_back(key);
    Ok(Some(hex::encode(pk)))
}

#[derive(Debug, Clone)]
pub enum RoomEvent {
    Connected,
    Disconnected,
    Chat {
        from: String,
        text: String,
        verified_pubkey_hex: Option<String>,
    },
    Peer(MqttMember),
    Bye(String),
}

/// Subscribes to `osf/v1/room/<CODE>/all` and invokes `on_event` for incoming chat, presence,
/// and `bye` messages until `stop` is set to `true`.
/// If `gui_presence` is `Some((peer_id, player_name))`, advertises launcher presence and replies to `who` queries.
pub(crate) fn is_valid_reply_to(reply_to: &str) -> bool {
    !reply_to.is_empty()
        && reply_to.len() <= 32
        && reply_to
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct VerifiedPeerState {
    pk: [u8; 32],
    nonce: [u8; 16],
    last_ts: u64,
}

#[derive(Debug, Default)]
pub(crate) struct RoomPresenceState {
    verified_peers: HashMap<String, VerifiedPeerState>,
    revoked_nonces: HashSet<([u8; 32], [u8; 16])>,
    revoked_order: VecDeque<([u8; 32], [u8; 16])>,
}

impl RoomPresenceState {
    fn revoke_nonce(&mut self, pk: [u8; 32], nonce: [u8; 16]) {
        let key = (pk, nonce);
        if self.revoked_nonces.contains(&key) {
            return;
        }
        if self.revoked_order.len() >= MAX_REVOKED_PRESENCE_NONCES {
            if let Some(oldest) = self.revoked_order.pop_front() {
                self.revoked_nonces.remove(&oldest);
            }
        }
        self.revoked_nonces.insert(key);
        self.revoked_order.push_back(key);
    }

    fn is_revoked(&self, pk: [u8; 32], nonce: [u8; 16]) -> bool {
        self.revoked_nonces.contains(&(pk, nonce))
    }
}

fn build_signed_presence_fields(
    msg: &mut serde_json::Value,
    code: &str,
    pid: &str,
    identity_seed: Option<&[u8; 32]>,
    hello_nonce: &[u8; 16],
) {
    if let (Some(seed), Some(obj)) = (identity_seed, msg.as_object_mut()) {
        let ts_unix = obj
            .get("ts")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(current_unix_secs);
        obj.insert("ts".into(), serde_json::Value::from(ts_unix));
        obj.insert("sig_v".into(), serde_json::Value::from(3u8));

        let msg_type = obj.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let steam_id = obj.get("steam_id").and_then(|v| v.as_u64()).unwrap_or(0);
        let app_id = obj.get("app_id").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        let direct = obj.get("direct").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let status = obj.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let connect = obj.get("connect").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let ids: Vec<u64> = obj
            .get("ids")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|x| x.as_u64()).collect())
            .unwrap_or_default();

        let fields = MqttPresenceFields {
            msg_type: &msg_type,
            steam_id,
            app_id,
            direct,
            ts_unix,
            name: &name,
            status: &status,
            connect: &connect,
            ids: &ids,
        };
        let (pk, sig) = sign_mqtt_presence_v3(code, pid, seed, hello_nonce, &fields);
        obj.insert("identity_pk".into(), serde_json::Value::String(hex::encode(pk)));
        obj.insert(
            "hello_nonce".into(),
            serde_json::Value::String(hex::encode(hello_nonce)),
        );
        obj.insert("hello_sig".into(), serde_json::Value::String(hex::encode(sig)));
    }
}

fn verify_here_payload_v3(
    code: &str,
    hp: &HerePayload,
    now_unix: u64,
) -> Result<Option<([u8; 32], [u8; 16], u64)>, ()> {
    let has_any_sig_field = hp.identity_pk.is_some()
        || hp.hello_nonce.is_some()
        || hp.hello_sig.is_some()
        || hp.sig_v.is_some();
    if !has_any_sig_field {
        return Ok(None);
    }
    if hp.sig_v != Some(3) {
        return Err(());
    }
    let Some(ts) = hp.ts else {
        return Err(());
    };
    if now_unix.abs_diff(ts) > MAX_PRESENCE_TS_SKEW_SECS {
        return Err(());
    }
    let (Some(pk_hex), Some(nonce_hex), Some(sig_hex)) = (
        hp.identity_pk.as_deref(),
        hp.hello_nonce.as_deref(),
        hp.hello_sig.as_deref(),
    ) else {
        return Err(());
    };
    let fields = MqttPresenceFields {
        msg_type: &hp.msg_type,
        steam_id: hp.steam_id,
        app_id: hp.app_id,
        direct: hp.direct,
        ts_unix: ts,
        name: &hp.name,
        status: &hp.status,
        connect: &hp.connect,
        ids: &hp.ids,
    };
    let (pk, nonce) =
        verify_mqtt_presence_v3(code, &hp.peer_id, pk_hex, nonce_hex, sig_hex, &fields)
            .map_err(|_| ())?;
    Ok(Some((pk, nonce, ts)))
}

fn apply_here_reply(
    code: &str,
    members: &mut BTreeMap<String, MqttMember>,
    parsed: HerePayload,
    now_unix: u64,
) {
    if parsed.msg_type != "here" || parsed.peer_id.is_empty() {
        return;
    }
    let Ok(sig_info) = verify_here_payload_v3(code, &parsed, now_unix) else {
        // Never degrade an invalid/tampered signed `here` to unsigned or overwrite a valid entry.
        return;
    };
    let verified_pk = sig_info.map(|(pk, _, _)| hex::encode(pk));
    if let Some(existing) = members.get(&parsed.peer_id) {
        if let Some(ref existing_pk) = existing.pubkey_hex {
            if verified_pk.as_deref() != Some(existing_pk.as_str()) {
                return;
            }
        }
    } else if members.len() >= MAX_VERIFIED_PEERS {
        return;
    }
    members.insert(
        parsed.peer_id.clone(),
        MqttMember {
            peer_id: parsed.peer_id,
            steam_id: parsed.steam_id,
            name: parsed.name,
            app_id: parsed.app_id,
            direct: parsed.direct != 0,
            status: parsed.status,
            connect: parsed.connect,
            pubkey_hex: verified_pk,
        },
    );
}

fn process_room_json_event<F>(
    code: &str,
    val: serde_json::Value,
    state: &mut RoomPresenceState,
    now_unix: u64,
    require_signed_bye: bool,
    on_event: &mut F,
) -> Option<String>
where
    F: FnMut(RoomEvent),
{
    let mtype = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
    if mtype == "who" {
        return val
            .get("reply_to")
            .and_then(|v| v.as_str())
            .filter(|r| is_valid_reply_to(r))
            .map(ToString::to_string);
    }
    if mtype == "bye" {
        let Some(pid) = val.get("peer_id").and_then(|v| v.as_str()).filter(|p| !p.is_empty())
        else {
            return None;
        };
        if let Some(&expected) = state.verified_peers.get(pid) {
            let (Some(pk_hex), Some(nonce_hex), Some(sig_hex)) = (
                val.get("identity_pk").and_then(|v| v.as_str()),
                val.get("bye_nonce").and_then(|v| v.as_str()),
                val.get("bye_sig").and_then(|v| v.as_str()),
            ) else {
                return None;
            };
            let Ok((vpk, vnonce)) = verify_mqtt_bye(code, pid, pk_hex, nonce_hex, sig_hex) else {
                return None;
            };
            if vpk != expected.pk || vnonce != expected.nonce {
                return None;
            }
            state.revoke_nonce(expected.pk, expected.nonce);
            state.verified_peers.remove(pid);
            on_event(RoomEvent::Bye(pid.to_string()));
        } else if !require_signed_bye && state.verified_peers.is_empty() {
            on_event(RoomEvent::Bye(pid.to_string()));
        }
        return None;
    }
    if mtype == "hello" || mtype == "here" {
        if let Ok(hp) = serde_json::from_value::<HerePayload>(val) {
            if hp.peer_id.is_empty() {
                return None;
            }
            let Ok(sig_info) = verify_here_payload_v3(code, &hp, now_unix) else {
                return None;
            };
            let verified_pk_hex = if let Some((pk, nonce, ts)) = sig_info {
                if state.is_revoked(pk, nonce) {
                    return None;
                }
                if let Some(&existing) = state.verified_peers.get(&hp.peer_id) {
                    if existing.pk != pk || ts < existing.last_ts {
                        return None;
                    }
                    if nonce != existing.nonce {
                        state.revoke_nonce(existing.pk, existing.nonce);
                    }
                } else if state.verified_peers.len() >= MAX_VERIFIED_PEERS {
                    return None;
                }
                state.verified_peers.insert(
                    hp.peer_id.clone(),
                    VerifiedPeerState {
                        pk,
                        nonce,
                        last_ts: ts,
                    },
                );
                Some(hex::encode(pk))
            } else {
                if require_signed_bye || state.verified_peers.contains_key(&hp.peer_id) {
                    return None;
                }
                None
            };
            on_event(RoomEvent::Peer(MqttMember {
                peer_id: hp.peer_id,
                steam_id: hp.steam_id,
                name: hp.name,
                app_id: hp.app_id,
                direct: hp.direct != 0,
                status: hp.status,
                connect: hp.connect,
                pubkey_hex: verified_pk_hex,
            }));
        }
    }
    None
}

pub fn listen_mqtt_room<F>(
    server: &str,
    room_code: &str,
    room_key: Option<&[u8; 32]>,
    gui_presence: Option<(String, String)>,
    stop: Arc<AtomicBool>,
    on_event: F,
) -> Result<(), String>
where
    F: FnMut(RoomEvent),
{
    listen_mqtt_room_with_identity(
        server,
        room_code,
        room_key,
        gui_presence,
        None,
        false,
        stop,
        on_event,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn listen_mqtt_room_with_identity<F>(
    server: &str,
    room_code: &str,
    room_key: Option<&[u8; 32]>,
    gui_presence: Option<(String, String)>,
    mut identity_seed: Option<[u8; 32]>,
    allow_insecure: bool,
    stop: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(RoomEvent),
{
    let code = normalize_room_code(room_code)?;
    check_public_mqtt_room_code_policy(server, &code, room_key.is_some(), allow_insecure)?;
    let _ = resolve_mqtt_brokers_with_policy(server, allow_insecure)?;
    let all_topic = mqtt_room_all_topic(&code, room_key);
    let env_key = zeroize::Zeroizing::new(derive_mqtt_envelope_key(&code, room_key));
    let require_signed_bye = identity_seed.is_some();

    while !stop.load(Ordering::Relaxed) {
        let Ok((mut stream, _cli_id)) = connect_mqtt_broker(server, allow_insecure) else {
            on_event(RoomEvent::Disconnected);
            std::thread::sleep(Duration::from_secs(2));
            continue;
        };
        if stream.write_all(&build_subscribe_packet(2, &all_topic)).is_err() {
            on_event(RoomEvent::Disconnected);
            std::thread::sleep(Duration::from_secs(2));
            continue;
        }
        on_event(RoomEvent::Connected);

        let mut local_hello_nonce = [0u8; 16];
        OsRng.fill_bytes(&mut local_hello_nonce);
        let mut presence_state = RoomPresenceState::default();
        let mut nonce_cache = MqttNonceReplayCache::new(MQTT_NONCE_REPLAY_CAP);
        let mut seen_chat_nonces: HashSet<([u8; 32], [u8; 16])> = HashSet::new();
        let mut seen_chat_order: VecDeque<([u8; 32], [u8; 16])> = VecDeque::new();

        if let Some((ref pid, ref pname)) = gui_presence {
            let mut hello = serde_json::json!({
                "type": "hello",
                "peer_id": pid,
                "steam_id": 0,
                "name": pname,
                "app_id": 0,
                "status": "Online (Launcher)",
                "reply": 1,
                "ids": [],
                "candidates": []
            });
            build_signed_presence_fields(
                &mut hello,
                &code,
                pid,
                identity_seed.as_ref(),
                &local_hello_nonce,
            );
            let hello_s = hello.to_string();
            if let Ok(sealed) = seal_mqtt_envelope(&env_key, &all_topic, hello_s.as_bytes()) {
                let _ = stream.write_all(&build_publish_packet(&all_topic, &sealed));
            }
        }
        let _ = stream.flush();

        let mut last_ping = Instant::now();
        let mut last_who_reply: Option<Instant> = None;
        while !stop.load(Ordering::Relaxed) {
            if last_ping.elapsed() >= Duration::from_secs(10) {
                if stream.write_all(&[0xC0, 0x00]).is_err() {
                    break;
                }
                if let Some((ref pid, ref pname)) = gui_presence {
                    let mut hello = serde_json::json!({
                        "type": "hello",
                        "peer_id": pid,
                        "steam_id": 0,
                        "name": pname,
                        "app_id": 0,
                        "status": "Online (Launcher)",
                        "reply": 0,
                        "ids": [],
                        "candidates": []
                    });
                    build_signed_presence_fields(
                        &mut hello,
                        &code,
                        pid,
                        identity_seed.as_ref(),
                        &local_hello_nonce,
                    );
                    let hello_s = hello.to_string();
                    if let Ok(sealed) = seal_mqtt_envelope(&env_key, &all_topic, hello_s.as_bytes()) {
                        let _ = stream.write_all(&build_publish_packet(&all_topic, &sealed));
                    }
                }
                let _ = stream.flush();
                last_ping = Instant::now();
            }
            match read_mqtt_packet(&mut stream) {
                Ok((phdr, pbody)) => {
                    if (phdr & 0xF0) == 0x30 {
                        if let Some((topic, raw_payload)) = parse_publish_payload(phdr, &pbody) {
                            if topic != all_topic {
                                continue;
                            }
                            let Ok((payload, env_nonce)) =
                                open_mqtt_envelope_with_nonce(&env_key, topic, raw_payload)
                            else {
                                continue;
                            };
                            if !nonce_cache.check_and_insert(env_nonce) {
                                continue;
                            }
                            if let Ok(parsed) = serde_json::from_slice::<ChatPayload>(&payload) {
                                if parsed.msg_type == "chat" && !parsed.text.is_empty() {
                                    let now_unix = current_unix_secs();
                                    let Ok(verified_pubkey_hex) = verify_chat_payload(
                                        &code,
                                        &parsed,
                                        now_unix,
                                        &mut seen_chat_nonces,
                                        &mut seen_chat_order,
                                    ) else {
                                        continue;
                                    };
                                    on_event(RoomEvent::Chat {
                                        from: parsed.from,
                                        text: parsed.text,
                                        verified_pubkey_hex,
                                    });
                                    continue;
                                }
                            }
                            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&payload) {
                                let now_unix = current_unix_secs();
                                if let Some(reply_to) = process_room_json_event(
                                    &code,
                                    val,
                                    &mut presence_state,
                                    now_unix,
                                    require_signed_bye,
                                    &mut on_event,
                                ) {
                                    if let Some((ref pid, ref pname)) = gui_presence {
                                        let can_reply = last_who_reply.is_none_or(|t| {
                                            t.elapsed() >= Duration::from_millis(500)
                                        });
                                        if can_reply {
                                            last_who_reply = Some(Instant::now());
                                            let mut here = serde_json::json!({
                                                "type": "here",
                                                "peer_id": pid,
                                                "steam_id": 0,
                                                "name": pname,
                                                "app_id": 0,
                                                "status": "Online (Launcher)",
                                                "connect": "",
                                                "direct": 0
                                            });
                                            build_signed_presence_fields(
                                                &mut here,
                                                &code,
                                                pid,
                                                identity_seed.as_ref(),
                                                &local_hello_nonce,
                                            );
                                            let here_s = here.to_string();
                                            let reply_topic = mqtt_room_peer_topic(&code, room_key, &reply_to);
                                            if let Ok(sealed) = seal_mqtt_envelope(&env_key, &reply_topic, here_s.as_bytes()) {
                                                let _ = stream.write_all(&build_publish_packet(&reply_topic, &sealed));
                                                let _ = stream.flush();
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }

        if stop.load(Ordering::Relaxed) {
            if let Some((ref pid, _)) = gui_presence {
                let mut bye = serde_json::json!({
                    "type": "bye",
                    "peer_id": pid
                });
                if let (Some(ref seed), Some(obj)) = (&identity_seed, bye.as_object_mut()) {
                    let (pk, sig) = sign_mqtt_bye(&code, pid, seed, &local_hello_nonce);
                    obj.insert("identity_pk".into(), serde_json::Value::String(hex::encode(pk)));
                    obj.insert(
                        "bye_nonce".into(),
                        serde_json::Value::String(hex::encode(local_hello_nonce)),
                    );
                    obj.insert("bye_sig".into(), serde_json::Value::String(hex::encode(sig)));
                }
                let bye_s = bye.to_string();
                if let Ok(sealed) = seal_mqtt_envelope(&env_key, &all_topic, bye_s.as_bytes()) {
                    let _ = stream.write_all(&build_publish_packet(&all_topic, &sealed));
                }
            }
        }
        let _ = stream.write_all(&[0xE0, 0x00]);
        if !stop.load(Ordering::Relaxed) {
            on_event(RoomEvent::Disconnected);
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    if let Some(ref mut seed) = identity_seed {
        seed.zeroize();
    }
    Ok(())
}

pub fn query_mqtt_room(
    server: &str,
    room_code: &str,
    room_key: Option<&[u8; 32]>,
    timeout: Duration,
) -> Result<Vec<MqttMember>, String> {
    let code = normalize_room_code(room_code)?;
    check_public_mqtt_room_code_policy(server, &code, room_key.is_some(), false)?;
    let (mut stream, cli_id) = connect_mqtt_broker(server, false)?;

    let reply_topic = mqtt_room_peer_topic(&code, room_key, &cli_id);
    let all_topic = mqtt_room_all_topic(&code, room_key);
    let env_key = zeroize::Zeroizing::new(derive_mqtt_envelope_key(&code, room_key));
    stream
        .write_all(&build_subscribe_packet(1, &reply_topic))
        .map_err(|e| format!("MQTT SUBSCRIBE failed: {e}"))?;

    let who_body = format!(r#"{{"type":"who","reply_to":"{cli_id}"}}"#);
    let sealed_who = seal_mqtt_envelope(&env_key, &all_topic, who_body.as_bytes())?;
    stream
        .write_all(&build_publish_packet(&all_topic, &sealed_who))
        .map_err(|e| format!("MQTT PUBLISH failed: {e}"))?;
    let _ = stream.flush();

    let mut members: BTreeMap<String, MqttMember> = BTreeMap::new();
    let mut nonce_cache = MqttNonceReplayCache::new(MQTT_NONCE_REPLAY_CAP);
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match read_mqtt_packet(&mut stream) {
            Ok((phdr, pbody)) => {
                if (phdr & 0xF0) == 0x30 {
                    if let Some((topic, raw_payload)) = parse_publish_payload(phdr, &pbody) {
                        if topic != reply_topic {
                            continue;
                        }
                        let Ok((payload, env_nonce)) =
                            open_mqtt_envelope_with_nonce(&env_key, topic, raw_payload)
                        else {
                            continue;
                        };
                        if !nonce_cache.check_and_insert(env_nonce) {
                            continue;
                        }
                        if let Ok(parsed) = serde_json::from_slice::<HerePayload>(&payload) {
                            apply_here_reply(&code, &mut members, parsed, current_unix_secs());
                        }
                    }
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                continue;
            }
            Err(_) => break,
        }
    }

    let _ = stream.write_all(&[0xE0, 0x00]);
    Ok(members.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remaining_length_roundtrip() {
        for len in [0usize, 1, 127, 128, 16383, 16384, 65535] {
            let mut enc = Vec::new();
            encode_remaining_len(len, &mut enc);
            let (dec, used) = decode_remaining_len(&enc).expect("valid varlen");
            assert_eq!(dec, len);
            assert_eq!(used, enc.len());
        }
    }

    #[test]
    fn publish_packet_parses_topic_and_payload() {
        let pkt = build_publish_packet("osf/v1/room/A3F91C/all", br#"{"type":"who"}"#);
        assert_eq!(pkt[0], 0x30);
        let (rem_len, hdr_bytes) = decode_remaining_len(&pkt[1..]).unwrap();
        let body = &pkt[1 + hdr_bytes..1 + hdr_bytes + rem_len];
        let (topic, payload) = parse_publish_payload(pkt[0], body).unwrap();
        assert_eq!(topic, "osf/v1/room/A3F91C/all");
        assert_eq!(payload, br#"{"type":"who"}"#);
    }

    #[test]
    fn recognizes_mqtt_and_relay_servers() {
        assert!(is_mqtt_signaling("mqtts://broker.emqx.io:8883"));
        assert!(is_mqtt_signaling("mqtt://127.0.0.1:1883"));
        assert!(is_mqtt_signaling("public"));
        assert!(is_mqtt_signaling("stun"));
        assert!(!is_mqtt_signaling("127.0.0.1:39660"));
        assert!(!is_mqtt_signaling("relay.example.com:39660"));
        assert!(!is_mqtt_signaling("tls://relay.example.com:39660"));
    }

    #[test]
    fn resolve_mqtt_brokers_does_not_fallback_to_public_for_custom_broker() {
        let custom = resolve_mqtt_brokers("mqtts://my.private.broker:8883");
        assert_eq!(custom.len(), 1);
        assert_eq!(custom[0].host, "my.private.broker");
        assert_eq!(custom[0].port, 8883);
        assert!(custom[0].use_tls);

        let local = resolve_mqtt_brokers("mqtt://127.0.0.1:1883");
        assert_eq!(local.len(), 1);
        assert_eq!(local[0].host, "127.0.0.1");
        assert!(!local[0].use_tls);

        let pub_list = resolve_mqtt_brokers("public");
        assert!(pub_list.len() >= 2);
        assert!(pub_list.iter().all(|b| b.use_tls));
    }

    #[test]
    fn validates_and_generates_variable_length_room_codes() {
        assert_eq!(generate_room_code().len(), 16);
        assert!(is_weak_keyless_room_code("A3F91C", false));
        assert!(!is_weak_keyless_room_code("A3F91C", true));
        assert!(!is_weak_keyless_room_code(&generate_room_code(), false));
        assert!(is_public_mqtt_broker("public"));
        assert!(is_public_mqtt_broker("mqtts://broker.emqx.io:8883"));
        assert!(!is_public_mqtt_broker("mqtts://my.private.broker:8883"));
        assert!(resolve_mqtt_brokers_with_policy("mqtt://broker.emqx.io:1883", false).is_err());
        assert!(resolve_mqtt_brokers_with_policy("mqtt://broker.emqx.io:1883", true).is_ok());
        for len in [6usize, 8, 16, 24, 32] {
            let code = generate_room_code_with_len(len);
            assert_eq!(code.len(), len);
            assert!(is_valid_room_code(&code));
        }
        assert_eq!(generate_room_code_with_len(2).len(), 6);
        assert_eq!(generate_room_code_with_len(99).len(), 32);

        assert!(normalize_room_code("short").is_err());
        assert!(normalize_room_code(&"A".repeat(33)).is_err());
        assert!(normalize_room_code("ABC123/#").is_err());
        assert!(normalize_room_code("ABC+123").is_err());
        assert_eq!(
            normalize_room_code("  a3f91c77bb001122  ").unwrap(),
            "A3F91C77BB001122"
        );
    }

    #[test]
    fn room_json_event_rejects_unauthenticated_and_replayed_bye() {
        let code = "ABCDEFGHJKLMNPQR";
        let seed = [0x55u8; 32];
        let nonce = [0x66u8; 16];
        let wrong_nonce = [0x77u8; 16];
        let now_unix = 1_700_000_000u64;
        let mut state = RoomPresenceState::default();
        let mut events = Vec::new();

        let mut hello = serde_json::json!({
            "type": "hello",
            "peer_id": "peer1111",
            "steam_id": 0,
            "name": "Alice",
            "app_id": 0,
            "status": "Online",
            "connect": "",
            "direct": 0,
            "ts": now_unix,
        });
        build_signed_presence_fields(&mut hello, code, "peer1111", Some(&seed), &nonce);
        process_room_json_event(code, hello, &mut state, now_unix, true, &mut |ev| {
            events.push(ev)
        });
        assert_eq!(events.len(), 1);
        assert!(matches!(&events[0], RoomEvent::Peer(m) if m.pubkey_hex.is_some()));

        // Unsigned bye must be ignored
        process_room_json_event(
            code,
            serde_json::json!({"type": "bye", "peer_id": "peer1111"}),
            &mut state,
            now_unix,
            true,
            &mut |ev| events.push(ev),
        );
        assert_eq!(events.len(), 1);

        // Wrong-nonce bye must be ignored
        let (pk, bad_sig) = sign_mqtt_bye(code, "peer1111", &seed, &wrong_nonce);
        process_room_json_event(
            code,
            serde_json::json!({
                "type": "bye",
                "peer_id": "peer1111",
                "identity_pk": hex::encode(pk),
                "bye_nonce": hex::encode(wrong_nonce),
                "bye_sig": hex::encode(bad_sig),
            }),
            &mut state,
            now_unix,
            true,
            &mut |ev| events.push(ev),
        );
        assert_eq!(events.len(), 1);

        // Properly signed bye with matching hello_nonce is accepted once
        let (pk, ok_sig) = sign_mqtt_bye(code, "peer1111", &seed, &nonce);
        process_room_json_event(
            code,
            serde_json::json!({
                "type": "bye",
                "peer_id": "peer1111",
                "identity_pk": hex::encode(pk),
                "bye_nonce": hex::encode(nonce),
                "bye_sig": hex::encode(ok_sig),
            }),
            &mut state,
            now_unix,
            true,
            &mut |ev| events.push(ev),
        );
        assert_eq!(events.len(), 2);
        assert!(matches!(&events[1], RoomEvent::Bye(pid) if pid == "peer1111"));

        // Replayed unknown bye ignored when require_signed_bye is true
        process_room_json_event(
            code,
            serde_json::json!({"type": "bye", "peer_id": "ghost999"}),
            &mut state,
            now_unix,
            true,
            &mut |ev| events.push(ev),
        );
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn room_json_event_blocks_hello_bye_replay_and_metadata_tamper() {
        let code = "ABCDEFGHJKLMNPQR";
        let seed = [0x55u8; 32];
        let nonce_1 = [0x11u8; 16];
        let nonce_2 = [0x22u8; 16];
        let now_unix = 1_700_000_000u64;
        let mut state = RoomPresenceState::default();
        let mut events = Vec::new();

        // Session 1 hello (N1)
        let mut h1 = serde_json::json!({
            "type": "hello",
            "peer_id": "peer1111",
            "steam_id": 1001,
            "name": "Alice",
            "app_id": 480,
            "status": "In-Game",
            "connect": "",
            "direct": 0,
            "ts": now_unix,
        });
        build_signed_presence_fields(&mut h1, code, "peer1111", Some(&seed), &nonce_1);

        // Tampered name must be rejected
        let mut tampered = h1.clone();
        tampered["name"] = serde_json::Value::String("Mallory".into());
        process_room_json_event(code, tampered, &mut state, now_unix, true, &mut |ev| {
            events.push(ev)
        });
        assert!(events.is_empty());

        // Stale timestamp (> 300s skew) must be rejected
        process_room_json_event(
            code,
            h1.clone(),
            &mut state,
            now_unix + 301,
            true,
            &mut |ev| events.push(ev),
        );
        assert!(events.is_empty());

        // Valid N1 accepted
        process_room_json_event(code, h1.clone(), &mut state, now_unix, true, &mut |ev| {
            events.push(ev)
        });
        assert_eq!(events.len(), 1);

        // Session 2 hello (N2) at ts = now_unix + 5 rotates nonce and revokes N1
        let mut h2 = serde_json::json!({
            "type": "hello",
            "peer_id": "peer1111",
            "steam_id": 1001,
            "name": "Alice",
            "app_id": 480,
            "status": "In-Game",
            "connect": "",
            "direct": 0,
            "ts": now_unix + 5,
        });
        build_signed_presence_fields(&mut h2, code, "peer1111", Some(&seed), &nonce_2);
        process_room_json_event(code, h2, &mut state, now_unix + 5, true, &mut |ev| {
            events.push(ev)
        });
        assert_eq!(events.len(), 2);

        // Replaying old (hello(N1), bye(N1)) must be rejected and must NOT evict N2
        process_room_json_event(code, h1, &mut state, now_unix + 6, true, &mut |ev| {
            events.push(ev)
        });
        let (pk, bye_n1_sig) = sign_mqtt_bye(code, "peer1111", &seed, &nonce_1);
        process_room_json_event(
            code,
            serde_json::json!({
                "type": "bye",
                "peer_id": "peer1111",
                "identity_pk": hex::encode(pk),
                "bye_nonce": hex::encode(nonce_1),
                "bye_sig": hex::encode(bye_n1_sig),
            }),
            &mut state,
            now_unix + 6,
            true,
            &mut |ev| events.push(ev),
        );
        assert_eq!(events.len(), 2);
        assert!(state.verified_peers.contains_key("peer1111"));

        // Regressed ts on N2 must also be rejected
        let mut h2_old = serde_json::json!({
            "type": "hello",
            "peer_id": "peer1111",
            "steam_id": 1001,
            "name": "Alice",
            "app_id": 480,
            "status": "In-Game",
            "connect": "",
            "direct": 0,
            "ts": now_unix + 4,
        });
        build_signed_presence_fields(&mut h2_old, code, "peer1111", Some(&seed), &nonce_2);
        process_room_json_event(code, h2_old, &mut state, now_unix + 6, true, &mut |ev| {
            events.push(ev)
        });
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn apply_here_reply_rejects_unsigned_or_invalid_overwrite_of_verified_member() {
        let code = "ABCDEFGHJKLMNPQR";
        let seed = [0x44u8; 32];
        let nonce = [0x33u8; 16];
        let now_unix = 1_700_000_000u64;
        let mut members = BTreeMap::new();

        let mut good = serde_json::json!({
            "type": "here",
            "peer_id": "peer1111",
            "steam_id": 1234,
            "name": "Alice",
            "app_id": 480,
            "status": "Online",
            "connect": "",
            "direct": 1,
            "ts": now_unix,
        });
        build_signed_presence_fields(&mut good, code, "peer1111", Some(&seed), &nonce);
        let good_hp: HerePayload = serde_json::from_value(good).unwrap();
        apply_here_reply(code, &mut members, good_hp, now_unix);
        assert_eq!(members.get("peer1111").unwrap().name, "Alice");
        assert!(members.get("peer1111").unwrap().pubkey_hex.is_some());

        // Unsigned overwrite must be ignored
        let unsigned: HerePayload = serde_json::from_value(serde_json::json!({
            "type": "here",
            "peer_id": "peer1111",
            "steam_id": 9999,
            "name": "Spoofer",
            "app_id": 480,
            "status": "Fake",
            "connect": "",
            "direct": 0
        }))
        .unwrap();
        apply_here_reply(code, &mut members, unsigned, now_unix);
        assert_eq!(members.get("peer1111").unwrap().name, "Alice");

        // Invalid signature overwrite must be ignored
        let invalid_sig: HerePayload = serde_json::from_value(serde_json::json!({
            "type": "here",
            "peer_id": "peer1111",
            "steam_id": 9999,
            "name": "Spoofer",
            "app_id": 480,
            "status": "Fake",
            "connect": "",
            "direct": 0,
            "sig_v": 3,
            "ts": now_unix,
            "identity_pk": hex::encode([0xAAu8; 32]),
            "hello_nonce": hex::encode(nonce),
            "hello_sig": hex::encode([0xBBu8; 64]),
        }))
        .unwrap();
        apply_here_reply(code, &mut members, invalid_sig, now_unix);
        assert_eq!(members.get("peer1111").unwrap().name, "Alice");
    }

    #[test]
    fn encodes_v1_and_v2_relay_envelopes() {
        let v1 = encode_udp_relay_envelope("a3f91c", "deadbeef", b"hi").unwrap();
        assert_eq!(&v1[..6], b"A3F91C");
        assert_eq!(&v1[6..14], b"deadbeef");
        assert_eq!(&v1[14..], b"hi");

        let long_code = "PRIVATEHOMEVPN2026ABCDEF";
        let v2 = encode_udp_relay_envelope(long_code, "deadbeef", b"hi").unwrap();
        assert_eq!(v2[0], RELAY_V2_VERSION);
        assert_eq!(v2[1] as usize, long_code.len());
        assert_eq!(&v2[2..2 + long_code.len()], long_code.as_bytes());
        assert_eq!(&v2[2 + long_code.len()..10 + long_code.len()], b"deadbeef");
        assert_eq!(&v2[10 + long_code.len()..], b"hi");
    }

    #[test]
    fn reply_to_validator_rejects_wildcards_slashes_and_oversized_tokens() {
        for bad in ["", "a/b", "a+b", "a#b", "has space", &"x".repeat(33), "../peer"] {
            assert!(!is_valid_reply_to(bad), "expected reject for {bad:?}");
        }
        for good in ["gui01234", "abc-DEF_99", &"a".repeat(32)] {
            assert!(is_valid_reply_to(good), "expected accept for {good:?}");
        }
    }

    #[test]
    fn verify_chat_payload_accepts_valid_signed_rejects_tamper_replay_and_tags_unsigned() {
        let seed = [0x55u8; 32];
        let nonce = [0x66u8; 16];
        let now_unix = 1_700_000_000u64;
        let (pk, sig) = sign_mqtt_chat_v1(
            "CHATROOM1",
            "gui00001",
            &seed,
            &nonce,
            now_unix,
            "Alice",
            "gg wp",
        );
        let pk_hex = hex::encode(pk);
        let nonce_hex = hex::encode(nonce);
        let sig_hex = hex::encode(sig);

        let mut seen = HashSet::new();
        let mut order = VecDeque::new();

        let valid = ChatPayload {
            msg_type: "chat".into(),
            from: "Alice".into(),
            text: "gg wp".into(),
            sig_v: Some(1),
            peer_id: Some("gui00001".into()),
            ts: Some(now_unix),
            identity_pk: Some(pk_hex.clone()),
            chat_nonce: Some(nonce_hex.clone()),
            chat_sig: Some(sig_hex.clone()),
        };
        assert_eq!(
            verify_chat_payload("CHATROOM1", &valid, now_unix, &mut seen, &mut order),
            Ok(Some(pk_hex.clone()))
        );
        // Replay MUST be rejected
        assert_eq!(
            verify_chat_payload("CHATROOM1", &valid, now_unix, &mut seen, &mut order),
            Err(())
        );
        // Tampered sender MUST be rejected
        let mut tampered = ChatPayload {
            msg_type: "chat".into(),
            from: "Mallory".into(),
            text: "gg wp".into(),
            sig_v: Some(1),
            peer_id: Some("gui00001".into()),
            ts: Some(now_unix),
            identity_pk: Some(pk_hex),
            chat_nonce: Some(hex::encode([0x77u8; 16])),
            chat_sig: Some(sig_hex),
        };
        assert_eq!(
            verify_chat_payload("CHATROOM1", &tampered, now_unix, &mut seen, &mut order),
            Err(())
        );
        // Expired timestamp MUST be rejected
        tampered.ts = Some(now_unix - MAX_PRESENCE_TS_SKEW_SECS - 10);
        assert_eq!(
            verify_chat_payload("CHATROOM1", &tampered, now_unix, &mut seen, &mut order),
            Err(())
        );
        // Legacy unsigned chat returns Ok(None)
        let unsigned = ChatPayload {
            msg_type: "chat".into(),
            from: "OldClient".into(),
            text: "hi".into(),
            sig_v: None,
            peer_id: None,
            ts: None,
            identity_pk: None,
            chat_nonce: None,
            chat_sig: None,
        };
        assert_eq!(
            verify_chat_payload("CHATROOM1", &unsigned, now_unix, &mut seen, &mut order),
            Ok(None)
        );
    }

    #[test]
    fn apply_here_reply_caps_members_at_max_verified_peers() {
        let mut members = BTreeMap::new();
        for i in 0..(MAX_VERIFIED_PEERS + 50) {
            apply_here_reply(
                "TESTROOM",
                &mut members,
                HerePayload {
                    msg_type: "here".to_string(),
                    peer_id: format!("peer{i:04}"),
                    name: format!("P{i}"),
                    steam_id: 0,
                    app_id: 0,
                    direct: 0,
                    status: String::new(),
                    connect: String::new(),
                    ids: Vec::new(),
                    identity_pk: None,
                    hello_nonce: None,
                    hello_sig: None,
                    sig_v: None,
                    ts: None,
                },
                1_700_000_000,
            );
        }
        assert_eq!(members.len(), MAX_VERIFIED_PEERS);

        // Updating an existing member still works at capacity without growing the map.
        apply_here_reply(
            "TESTROOM",
            &mut members,
            HerePayload {
                msg_type: "here".to_string(),
                peer_id: "peer0000".to_string(),
                name: "P0-Updated".to_string(),
                steam_id: 0,
                app_id: 0,
                direct: 0,
                status: String::new(),
                connect: String::new(),
                ids: Vec::new(),
                identity_pk: None,
                hello_nonce: None,
                hello_sig: None,
                sig_v: None,
                ts: None,
            },
            1_700_000_000,
        );
        assert_eq!(members.len(), MAX_VERIFIED_PEERS);
        assert_eq!(members["peer0000"].name, "P0-Updated");
    }
}
