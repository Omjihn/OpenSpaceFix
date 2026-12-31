//! Asynchronous MQTT 3.1.1 signaling client for serverless `osf-vlan` NAT hole-punching.
//!
//! Uses TLS (`mqtts://`), hashed v2 topics (`osf/v2/v/<topic_id>/all` and `.../peer/<ID>`),
//! and room-derived ChaCha20-Poly1305 payload envelopes so public MQTT brokers cannot read
//! signaling traffic or collide with Steamworks presence / Room Chat.

use crate::approval::OutboundSignal;
use anyhow::{anyhow, Result};
use osf_core::mqtt_crypto::{
    build_rustls_client_config, derive_mqtt_envelope_key, mqtt_vlan_all_topic,
    mqtt_vlan_peer_topic, open_mqtt_envelope_with_nonce, seal_mqtt_envelope, sign_mqtt_bye,
    verify_resolved_addr_security, MqttNonceReplayCache,
};
use osf_core::rendezvous::{
    build_connect_packet, build_publish_packet, build_subscribe_packet, normalize_room_code,
    parse_publish_payload, resolve_mqtt_brokers_with_policy,
};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde_json::Value;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

const MAX_MQTT_PACKET_LEN: usize = 1_048_576;

#[derive(Debug, Clone)]
pub enum MqttSignalIncoming {
    Signal {
        from_peer: String,
        payload: Value,
    },
    PeerLeft {
        peer_id: String,
        identity_pk: Option<String>,
        bye_nonce: Option<String>,
        bye_sig: Option<String>,
    },
    Pong,
}

pub struct MqttSignalReader {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    local_peer_id: String,
    env_key: [u8; 32],
    all_topic: String,
    me_topic: String,
    rx_buf: Vec<u8>,
    nonce_cache: MqttNonceReplayCache,
}

impl Drop for MqttSignalReader {
    fn drop(&mut self) {
        self.env_key.zeroize();
        self.rx_buf.zeroize();
    }
}

pub struct MqttSignalWriter {
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    room_code: String,
    room_key: Option<[u8; 32]>,
    env_key: [u8; 32],
    all_topic: String,
    peer_id: String,
    bye_identity: Option<([u8; 32], [u8; 16])>,
}

impl Drop for MqttSignalWriter {
    fn drop(&mut self) {
        self.env_key.zeroize();
        if let Some(ref mut rk) = self.room_key {
            rk.zeroize();
        }
        if let Some((ref mut seed, _)) = self.bye_identity {
            seed.zeroize();
        }
    }
}

/// Attempts to parse a single complete MQTT packet from `buf`.
/// Returns `Ok(Some((header, body, consumed)))`, `Ok(None)` if incomplete, or `Err(InvalidData)`
/// on malformed 4-byte Remaining Length varint or oversized packet.
fn try_parse_mqtt_packet(buf: &[u8]) -> std::io::Result<Option<(u8, Vec<u8>, usize)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let mut rem_len = 0usize;
    let mut mult = 1usize;
    let mut len_bytes = 0usize;
    let mut complete = false;
    for &b in buf[1..].iter().take(4) {
        rem_len += ((b & 0x7F) as usize) * mult;
        len_bytes += 1;
        if rem_len > MAX_MQTT_PACKET_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "MQTT packet exceeds maximum allowed size",
            ));
        }
        if (b & 0x80) == 0 {
            complete = true;
            break;
        }
        mult *= 128;
    }
    if !complete {
        if len_bytes == 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed MQTT 4-byte Remaining Length varint",
            ));
        }
        return Ok(None);
    }
    let total_len = 1 + len_bytes + rem_len;
    if buf.len() < total_len {
        return Ok(None);
    }
    let body = buf[1 + len_bytes..total_len].to_vec();
    Ok(Some((buf[0], body, total_len)))
}

async fn read_mqtt_packet_async<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    reader.read_exact(&mut first).await?;

    let mut rem_len = 0usize;
    let mut mult = 1usize;
    let mut complete = false;
    for _ in 0..4 {
        let mut b = [0u8; 1];
        reader.read_exact(&mut b).await?;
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
        reader.read_exact(&mut body).await?;
    }
    Ok((first[0], body))
}

impl MqttSignalReader {
    /// Cancel-safe read of the next relevant VLAN signaling event (`signal` or `bye`),
    /// returning `Ok(None)` on clean EOF.
    pub async fn next_event(&mut self) -> std::io::Result<Option<MqttSignalIncoming>> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((hdr, body, consumed)) = try_parse_mqtt_packet(&self.rx_buf)? {
                self.rx_buf.drain(..consumed);
                if (hdr & 0xF0) == 0xD0 {
                    return Ok(Some(MqttSignalIncoming::Pong));
                }
                if (hdr & 0xF0) != 0x30 {
                    continue;
                }
                let Some((topic, raw_payload)) = parse_publish_payload(hdr, &body) else {
                    continue;
                };
                if topic != self.all_topic && topic != self.me_topic {
                    continue;
                }
                let Ok((payload, env_nonce)) =
                    open_mqtt_envelope_with_nonce(&self.env_key, topic, raw_payload)
                else {
                    continue;
                };
                if !self.nonce_cache.check_and_insert(env_nonce) {
                    continue;
                }
                let Ok(val) = serde_json::from_slice::<Value>(&payload) else {
                    continue;
                };
                match val.get("type").and_then(Value::as_str) {
                    Some("signal") => {
                        let Some(from_peer) = val.get("from_peer").and_then(Value::as_str) else {
                            continue;
                        };
                        if from_peer == self.local_peer_id
                            || !crate::approval::is_valid_peer_id(from_peer)
                        {
                            continue;
                        }
                        if let Some(sig_payload) = val.get("payload").cloned() {
                            return Ok(Some(MqttSignalIncoming::Signal {
                                from_peer: from_peer.to_string(),
                                payload: sig_payload,
                            }));
                        }
                    }
                    Some("bye") => {
                        let Some(pid) = val.get("peer_id").and_then(Value::as_str) else {
                            continue;
                        };
                        if pid != self.local_peer_id && crate::approval::is_valid_peer_id(pid) {
                            return Ok(Some(MqttSignalIncoming::PeerLeft {
                                peer_id: pid.to_string(),
                                identity_pk: val
                                    .get("identity_pk")
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string),
                                bye_nonce: val
                                    .get("bye_nonce")
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string),
                                bye_sig: val
                                    .get("bye_sig")
                                    .and_then(Value::as_str)
                                    .map(ToString::to_string),
                            }));
                        }
                    }
                    _ => {}
                }
                continue;
            }
            if self.rx_buf.len() > MAX_MQTT_PACKET_LEN + 8 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "MQTT receive buffer exceeded maximum size",
                ));
            }
            let n = self.reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.rx_buf.extend_from_slice(&tmp[..n]);
        }
    }
}

impl MqttSignalWriter {
    pub async fn send_signal(&mut self, sig: &OutboundSignal) -> std::io::Result<()> {
        let topic = if sig.target_peer == "*" {
            self.all_topic.clone()
        } else {
            if !crate::approval::is_valid_peer_id(&sig.target_peer) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "invalid target_peer id for MQTT topic",
                ));
            }
            mqtt_vlan_peer_topic(&self.room_code, self.room_key.as_ref(), &sig.target_peer)
        };
        let msg = serde_json::json!({
            "type": "signal",
            "from_peer": self.peer_id,
            "payload": sig.payload,
        })
        .to_string();
        let sealed = seal_mqtt_envelope(&self.env_key, &topic, msg.as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let pkt = build_publish_packet(&topic, &sealed);
        self.writer.write_all(&pkt).await?;
        self.writer.flush().await
    }

    pub async fn send_ping(&mut self) -> std::io::Result<()> {
        self.writer.write_all(&[0xC0, 0x00]).await?;
        self.writer.flush().await
    }

    pub fn set_bye_identity(&mut self, seed: [u8; 32], hello_nonce: [u8; 16]) {
        if let Some((ref mut old_seed, _)) = self.bye_identity {
            old_seed.zeroize();
        }
        self.bye_identity = Some((seed, hello_nonce));
    }

    pub async fn send_bye_and_disconnect(&mut self) {
        let mut bye = serde_json::json!({
            "type": "bye",
            "peer_id": self.peer_id,
        });
        if let (Some((ref seed, ref nonce)), Some(obj)) = (&self.bye_identity, bye.as_object_mut()) {
            let (pk, sig) = sign_mqtt_bye(&self.room_code, &self.peer_id, seed, nonce);
            obj.insert("identity_pk".into(), Value::String(hex::encode(pk)));
            obj.insert("bye_nonce".into(), Value::String(hex::encode(nonce)));
            obj.insert("bye_sig".into(), Value::String(hex::encode(sig)));
        }
        let bye_s = bye.to_string();
        if let Ok(sealed) = seal_mqtt_envelope(&self.env_key, &self.all_topic, bye_s.as_bytes()) {
            let _ = self
                .writer
                .write_all(&build_publish_packet(&self.all_topic, &sealed))
                .await;
        }
        let _ = self.writer.write_all(&[0xE0, 0x00]).await;
        let _ = self.writer.flush().await;
    }
}

pub async fn connect_mqtt_signaling(
    server: &str,
    room_code: &str,
    peer_id: &str,
) -> Result<(MqttSignalReader, MqttSignalWriter, SocketAddr)> {
    connect_mqtt_signaling_with_policy(server, room_code, peer_id, None, false).await
}

pub async fn connect_mqtt_signaling_with_key(
    server: &str,
    room_code: &str,
    peer_id: &str,
    room_key: Option<[u8; 32]>,
) -> Result<(MqttSignalReader, MqttSignalWriter, SocketAddr)> {
    connect_mqtt_signaling_with_policy(server, room_code, peer_id, room_key, false).await
}

pub async fn connect_mqtt_signaling_with_policy(
    server: &str,
    room_code: &str,
    peer_id: &str,
    room_key: Option<[u8; 32]>,
    allow_insecure: bool,
) -> Result<(MqttSignalReader, MqttSignalWriter, SocketAddr)> {
    let code = normalize_room_code(room_code).map_err(|e| anyhow!(e))?;
    osf_core::rendezvous::check_public_mqtt_room_code_policy(
        server,
        &code,
        room_key.is_some(),
        allow_insecure,
    )
    .map_err(|e| anyhow!(e))?;
    let brokers = resolve_mqtt_brokers_with_policy(server, allow_insecure)
        .map_err(|e| anyhow!(e))?;
    let env_key = derive_mqtt_envelope_key(&code, room_key.as_ref());
    let all_topic = mqtt_vlan_all_topic(&code, room_key.as_ref());
    let me_topic = mqtt_vlan_peer_topic(&code, room_key.as_ref(), peer_id);

    // Neutral random MQTT client_id avoids leaking project/peer metadata to public brokers.
    let client_id = format!("c{:016x}", OsRng.next_u64());
    let connect_pkt = build_connect_packet(&client_id, 30);

    let mut last_err = String::from("no MQTT broker reachable");
    for broker in &brokers {
        let host_port = format!("{}:{}", broker.host, broker.port);
        let Ok(Ok(addrs)) =
            tokio::time::timeout(Duration::from_secs(3), lookup_host(&host_port)).await
        else {
            last_err = format!("{host_port}: DNS lookup failed");
            continue;
        };
        let mut sorted: Vec<SocketAddr> = addrs
            .filter(|a| crate::ipc::is_allowed_ipc_remote_ip(a.ip()))
            .collect();
        sorted.sort_by_key(|a| u8::from(!a.is_ipv4()));
        let Some(addr) = sorted.into_iter().next() else {
            last_err = format!("{host_port}: no allowed socket address resolved");
            continue;
        };
        if let Err(policy_err) = verify_resolved_addr_security(broker, addr) {
            return Err(anyhow!(policy_err));
        }

        let Ok(Ok(tcp)) =
            tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr)).await
        else {
            last_err = format!("{host_port}: connection timed out or refused");
            continue;
        };
        if let Ok(peer_addr) = tcp.peer_addr() {
            if !crate::ipc::is_allowed_ipc_remote_ip(peer_addr.ip()) {
                last_err = format!("{host_port}: connected peer address {} forbidden", peer_addr.ip());
                continue;
            }
        }

        let (mut reader, mut writer): (
            Box<dyn AsyncRead + Unpin + Send>,
            Box<dyn AsyncWrite + Unpin + Send>,
        ) = if broker.use_tls {
            let tls_cfg = match build_rustls_client_config(broker.pin_sha256) {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{host_port}: TLS config failed: {e}");
                    continue;
                }
            };
            let sname = match ServerName::try_from(broker.host.clone()) {
                Ok(sn) => sn,
                Err(_) => {
                    last_err = format!("{host_port}: invalid TLS server name");
                    continue;
                }
            };
            let connector = TlsConnector::from(tls_cfg);
            match tokio::time::timeout(Duration::from_secs(4), connector.connect(sname, tcp)).await
            {
                Ok(Ok(tls_stream)) => {
                    let (r, w) = tokio::io::split(tls_stream);
                    (Box::new(r), Box::new(w))
                }
                Ok(Err(e)) => {
                    last_err = format!("{host_port}: TLS handshake failed: {e}");
                    continue;
                }
                Err(_) => {
                    last_err = format!("{host_port}: TLS handshake timed out");
                    continue;
                }
            }
        } else {
            let (r, w) = tcp.into_split();
            (Box::new(r), Box::new(w))
        };

        if writer.write_all(&connect_pkt).await.is_err() {
            last_err = format!("{host_port}: MQTT CONNECT write failed");
            continue;
        }
        match tokio::time::timeout(Duration::from_secs(3), read_mqtt_packet_async(&mut reader)).await {
            Ok(Ok((hdr, body))) if (hdr & 0xF0) == 0x20 && body.len() >= 2 && body[1] == 0 => {
                if writer
                    .write_all(&build_subscribe_packet(1, &all_topic))
                    .await
                    .is_err()
                    || writer
                        .write_all(&build_subscribe_packet(2, &me_topic))
                        .await
                        .is_err()
                    || writer.flush().await.is_err()
                {
                    last_err = format!("{host_port}: MQTT SUBSCRIBE failed");
                    continue;
                }
                return Ok((
                    MqttSignalReader {
                        reader,
                        local_peer_id: peer_id.to_string(),
                        env_key,
                        all_topic: all_topic.clone(),
                        me_topic,
                        rx_buf: Vec::new(),
                        nonce_cache: MqttNonceReplayCache::new(4096),
                    },
                    MqttSignalWriter {
                        writer,
                        room_code: code,
                        room_key,
                        env_key,
                        all_topic,
                        peer_id: peer_id.to_string(),
                        bye_identity: None,
                    },
                    addr,
                ));
            }
            Ok(Ok(_)) => last_err = format!("{host_port}: broker rejected CONNECT"),
            Ok(Err(e)) => last_err = format!("{host_port}: CONNACK failed: {e}"),
            Err(_) => last_err = format!("{host_port}: CONNACK timed out"),
        }
    }

    Err(anyhow!("failed to connect to MQTT signaling ({last_err})"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{RoomAccessCoordinator, VlanControlCommand};
    use crate::crypto::{EncryptionMode, NodeIdentity, RoomSecurityConfig};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::net::{TcpListener, UdpSocket};
    use tokio::sync::{mpsc, Mutex};

    struct BrokerState {
        next_id: usize,
        subs: HashMap<usize, (Vec<String>, mpsc::UnboundedSender<Vec<u8>>)>,
    }

    async fn spawn_loopback_mqtt_broker() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(BrokerState {
            next_id: 1,
            subs: HashMap::new(),
        }));

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let (mut r, mut w) = stream.into_split();
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let client_id = {
                        let mut st = state.lock().await;
                        let id = st.next_id;
                        st.next_id += 1;
                        st.subs.insert(id, (Vec::new(), tx));
                        id
                    };

                    let writer_task = tokio::spawn(async move {
                        while let Some(pkt) = rx.recv().await {
                            if w.write_all(&pkt).await.is_err() {
                                break;
                            }
                        }
                    });

                    while let Ok((hdr, body)) = read_mqtt_packet_async(&mut r).await {
                        let pkt_type = hdr & 0xF0;
                        match pkt_type {
                            0x10 => {
                                let st = state.lock().await;
                                if let Some((_, tx)) = st.subs.get(&client_id) {
                                    let _ = tx.send(vec![0x20, 0x02, 0x00, 0x00]);
                                }
                            }
                            0x80 => {
                                if body.len() >= 4 {
                                    let pid_hi = body[0];
                                    let pid_lo = body[1];
                                    let tlen = ((body[2] as usize) << 8) | (body[3] as usize);
                                    if 4 + tlen <= body.len() {
                                        if let Ok(topic) =
                                            std::str::from_utf8(&body[4..4 + tlen])
                                        {
                                            let mut st = state.lock().await;
                                            if let Some((topics, tx)) = st.subs.get_mut(&client_id)
                                            {
                                                topics.push(topic.to_string());
                                                let _ = tx.send(vec![0x90, 0x03, pid_hi, pid_lo, 0x00]);
                                            }
                                        }
                                    }
                                }
                            }
                            0x30 => {
                                if let Some((topic, payload)) = parse_publish_payload(hdr, &body) {
                                    let pkt = build_publish_packet(topic, payload);
                                    let st = state.lock().await;
                                    for (topics, tx) in st.subs.values() {
                                        if topics.iter().any(|t| t == topic) {
                                            let _ = tx.send(pkt.clone());
                                        }
                                    }
                                }
                            }
                            0xC0 => {
                                let st = state.lock().await;
                                if let Some((_, tx)) = st.subs.get(&client_id) {
                                    let _ = tx.send(vec![0xD0, 0x00]);
                                }
                            }
                            0xE0 => break,
                            _ => {}
                        }
                    }

                    state.lock().await.subs.remove(&client_id);
                    writer_task.abort();
                });
            }
        });

        addr
    }

    #[tokio::test]
    async fn serverless_mqtt_signaling_establishes_e2ee_and_direct_punch_without_ip_leak() {
        let broker_addr = spawn_loopback_mqtt_broker().await;
        let mqtt_url = format!("mqtt://{broker_addr}");
        let room_code = "MQTTP2P7";
        let sec = RoomSecurityConfig::default();

        let (mut r_a, mut w_a, _) = connect_mqtt_signaling(&mqtt_url, room_code, "aaaa1111")
            .await
            .expect("peer A connects");
        let (mut r_b, mut w_b, _) = connect_mqtt_signaling(&mqtt_url, room_code, "bbbb2222")
            .await
            .expect("peer B connects");

        let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lan_a = udp_a.local_addr().unwrap();
        let lan_b = udp_b.local_addr().unwrap();

        let id_a = NodeIdentity::generate();
        let id_b = NodeIdentity::generate();
        let pk_a = id_a.public_key_bytes();
        let pk_b = id_b.public_key_bytes();

        let mut coord_a = RoomAccessCoordinator::new(
            room_code,
            "aaaa1111".to_string(),
            "Groog".to_string(),
            id_a,
            &sec,
            true,
            Some("aaaa1111".to_string()),
            Some("203.0.113.10:40001".parse().unwrap()),
            Some(lan_a),
        )
        .unwrap();
        let mut coord_b = RoomAccessCoordinator::new(
            room_code,
            "bbbb2222".to_string(),
            "Player".to_string(),
            id_b,
            &sec,
            true,
            Some("bbbb2222".to_string()),
            Some("198.51.100.20:40002".parse().unwrap()),
            Some(lan_b),
        )
        .unwrap();

        for sig in &coord_a.initial_actions().signals {
            w_a.send_signal(sig).await.unwrap();
        }
        for sig in &coord_b.initial_actions().signals {
            w_b.send_signal(sig).await.unwrap();
        }

        for _ in 0..8 {
            let mut progressed = false;
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_a.next_event()).await
            {
                assert!(!payload.to_string().contains("198.51.100.20"));
                for sig in &coord_a.on_signal(&from_peer, &payload).signals {
                    w_a.send_signal(sig).await.unwrap();
                }
                progressed = true;
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_b.next_event()).await
            {
                assert!(!payload.to_string().contains("203.0.113.10"));
                for sig in &coord_b.on_signal(&from_peer, &payload).signals {
                    w_b.send_signal(sig).await.unwrap();
                }
                progressed = true;
            }
            if !progressed {
                break;
            }
        }

        // Open room: both peers must be pending mutual approval with NO active E2EE session yet
        assert_eq!(coord_a.pending_peers_snapshot().len(), 1);
        assert_eq!(coord_b.pending_peers_snapshot().len(), 1);
        assert!(!coord_a.has_active_session("bbbb2222"));
        assert!(!coord_b.has_active_session("aaaa1111"));

        // Both mutually approve each other
        for sig in &coord_a
            .handle_command(VlanControlCommand::ApprovePeer {
                pubkey: pk_b,
                add_to_allowlist: false,
            })
            .signals
        {
            w_a.send_signal(sig).await.unwrap();
        }
        for sig in &coord_b
            .handle_command(VlanControlCommand::ApprovePeer {
                pubkey: pk_a,
                add_to_allowlist: false,
            })
            .signals
        {
            w_b.send_signal(sig).await.unwrap();
        }

        for _ in 0..16 {
            if coord_a.has_active_session("bbbb2222") && coord_b.has_active_session("aaaa1111") {
                break;
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(50), r_a.next_event()).await
            {
                assert!(!payload.to_string().contains("198.51.100.20"));
                for sig in &coord_a.on_signal(&from_peer, &payload).signals {
                    w_a.send_signal(sig).await.unwrap();
                }
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(50), r_b.next_event()).await
            {
                assert!(!payload.to_string().contains("203.0.113.10"));
                for sig in &coord_b.on_signal(&from_peer, &payload).signals {
                    w_b.send_signal(sig).await.unwrap();
                }
            }
        }

        assert!(coord_a.has_active_session("bbbb2222"));
        assert!(coord_b.has_active_session("aaaa1111"));

        // Direct OSFPv2 authenticated NAT punch over UDP
        let punch = coord_a.encode_punch_for_peer("bbbb2222", false).unwrap();
        udp_a.send_to(&punch, lan_b).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), udp_b.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, lan_a);
        let verified = coord_b.verify_incoming_punch(&buf[..n]).unwrap();
        assert_eq!(verified.sender_peer_id, "aaaa1111");
    }

    #[tokio::test]
    async fn serverless_mqtt_blocks_stranger_without_ip_leak_and_verifies_owner() {
        let broker_addr = spawn_loopback_mqtt_broker().await;
        let mqtt_url = format!("mqtt://{broker_addr}");
        let id_owner = NodeIdentity::generate();
        let id_friend = NodeIdentity::generate();
        let id_stranger = NodeIdentity::generate();

        // Part A: Stranger on same MQTT room code -> Friend detects OwnershipMismatch with zero IP leak
        let room_bad = "MQTTBADOWNER2026";
        let sec_friend = RoomSecurityConfig {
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
        let sec_open = RoomSecurityConfig::default();

        let (mut r_s, mut w_s, _) = connect_mqtt_signaling(&mqtt_url, room_bad, "ssss1111")
            .await
            .unwrap();
        let (mut r_f, mut w_f, _) = connect_mqtt_signaling(&mqtt_url, room_bad, "ffff2222")
            .await
            .unwrap();

        let mut coord_s = RoomAccessCoordinator::new(
            room_bad,
            "ssss1111".to_string(),
            "Stranger".to_string(),
            id_stranger,
            &sec_open,
            true,
            Some("ssss1111".to_string()),
            Some("198.51.100.77:41001".parse().unwrap()),
            None,
        )
        .unwrap();
        let mut coord_f = RoomAccessCoordinator::new(
            room_bad,
            "ffff2222".to_string(),
            "Friend".to_string(),
            id_friend.clone(),
            &sec_friend,
            false,
            None,
            Some("203.0.113.88:41002".parse().unwrap()),
            None,
        )
        .unwrap();

        for sig in &coord_s.initial_actions().signals {
            w_s.send_signal(sig).await.unwrap();
        }
        for sig in &coord_f.initial_actions().signals {
            w_f.send_signal(sig).await.unwrap();
        }

        for _ in 0..10 {
            let mut progressed = false;
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_s.next_event()).await
            {
                assert!(!payload.to_string().contains("203.0.113.88"));
                for sig in &coord_s.on_signal(&from_peer, &payload).signals {
                    w_s.send_signal(sig).await.unwrap();
                }
                progressed = true;
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_f.next_event()).await
            {
                assert!(!payload.to_string().contains("198.51.100.77"));
                for sig in &coord_f.on_signal(&from_peer, &payload).signals {
                    w_f.send_signal(sig).await.unwrap();
                }
                progressed = true;
            }
            if coord_f.is_ownership_mismatched() || !progressed {
                break;
            }
        }
        // On decentralized MQTT (host_peer_id = None), a stranger must NOT latch OwnershipMismatch
        // (which would DoS the member); instead the member stays safely in AwaitingOwner with zero IP leak.
        assert!(!coord_f.is_ownership_mismatched());
        assert!(!coord_f.is_ownership_satisfied());
        assert!(!coord_f.has_active_session("ssss1111"));

        // Part B: Real owner on MQTT -> Friend completes challenge/proof + E2EE + OSFPv2 punch
        let room_ok = "MQTTOKOWNER2026X";
        let sec_owner = RoomSecurityConfig {
            passphrase: Some("mqtt-perm-vault-pass".to_string()),
            allowed_pubkeys: vec![id_owner.public_key_bytes(), id_friend.public_key_bytes()],
            approved_pubkeys: Vec::new(),
            co_host_pubkeys: Vec::new(),
            expected_owner_pubkey: Some(id_owner.public_key_bytes()),
            require_manual_approval: false,
            explicit_auto_approve_requested: true,
            encryption: EncryptionMode::Required,
            identity_path: None,
            identity_override: None,
        };

        let (mut r_o, mut w_o, _) = connect_mqtt_signaling(&mqtt_url, room_ok, "oooo1111")
            .await
            .unwrap();
        let (mut r_f2, mut w_f2, _) = connect_mqtt_signaling(&mqtt_url, room_ok, "ffff3333")
            .await
            .unwrap();

        let udp_o = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_f2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let lan_o = udp_o.local_addr().unwrap();
        let lan_f2 = udp_f2.local_addr().unwrap();

        let mut coord_o = RoomAccessCoordinator::new(
            room_ok,
            "oooo1111".to_string(),
            "Owner".to_string(),
            id_owner,
            &sec_owner,
            true,
            Some("oooo1111".to_string()),
            Some("198.51.100.10:42001".parse().unwrap()),
            Some(lan_o),
        )
        .unwrap();
        let mut coord_f2 = RoomAccessCoordinator::new(
            room_ok,
            "ffff3333".to_string(),
            "Friend".to_string(),
            id_friend,
            &sec_owner,
            false,
            None,
            Some("203.0.113.20:42002".parse().unwrap()),
            Some(lan_f2),
        )
        .unwrap();

        for sig in &coord_f2.initial_actions().signals {
            w_f2.send_signal(sig).await.unwrap();
        }
        for sig in &coord_o.initial_actions().signals {
            w_o.send_signal(sig).await.unwrap();
        }

        for _ in 0..20 {
            if coord_o.has_active_session("ffff3333") && coord_f2.has_active_session("oooo1111") {
                break;
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_o.next_event()).await
            {
                assert!(!payload.to_string().contains("203.0.113.20"));
                for sig in &coord_o.on_signal(&from_peer, &payload).signals {
                    w_o.send_signal(sig).await.unwrap();
                }
            }
            if let Ok(Ok(Some(MqttSignalIncoming::Signal { from_peer, payload }))) =
                tokio::time::timeout(Duration::from_millis(40), r_f2.next_event()).await
            {
                assert!(!payload.to_string().contains("198.51.100.10"));
                for sig in &coord_f2.on_signal(&from_peer, &payload).signals {
                    w_f2.send_signal(sig).await.unwrap();
                }
            }
        }

        assert!(coord_f2.is_ownership_satisfied());
        assert!(!coord_f2.is_ownership_mismatched());
        assert!(coord_o.has_active_session("ffff3333"));
        assert!(coord_f2.has_active_session("oooo1111"));

        let punch = coord_f2.encode_punch_for_peer("oooo1111", false).unwrap();
        udp_f2.send_to(&punch, lan_o).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), udp_o.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, lan_f2);
        let verified = coord_o.verify_incoming_punch(&buf[..n]).unwrap();
        assert_eq!(verified.sender_peer_id, "ffff3333");
    }

    #[tokio::test]
    async fn mqtt_reader_emits_pong_and_continues_decoding_publish() {
        let room_code = "MQTTPONG2026TEST";
        let env_key = derive_mqtt_envelope_key(room_code, None);
        let all_topic = mqtt_vlan_all_topic(room_code, None);
        let me_topic = mqtt_vlan_peer_topic(room_code, None, "aaaa1111");
        let msg = serde_json::json!({
            "type": "signal",
            "from_peer": "bbbb2222",
            "payload": { "kind": "test_ping" }
        })
        .to_string();
        let sealed = seal_mqtt_envelope(&env_key, &all_topic, msg.as_bytes()).unwrap();
        let pub_pkt = build_publish_packet(&all_topic, &sealed);

        let mut stream = Vec::new();
        // PINGRESP followed by a sealed PUBLISH packet
        stream.extend_from_slice(&[0xD0, 0x00]);
        stream.extend_from_slice(&pub_pkt);

        let mut reader = MqttSignalReader {
            reader: Box::new(std::io::Cursor::new(stream)),
            local_peer_id: "aaaa1111".to_string(),
            env_key,
            all_topic,
            me_topic,
            rx_buf: Vec::new(),
            nonce_cache: MqttNonceReplayCache::new(4096),
        };

        let first = reader.next_event().await.unwrap();
        assert!(matches!(first, Some(MqttSignalIncoming::Pong)));

        let second = reader.next_event().await.unwrap();
        match second {
            Some(MqttSignalIncoming::Signal { from_peer, payload }) => {
                assert_eq!(from_peer, "bbbb2222");
                assert_eq!(payload.get("kind").and_then(Value::as_str), Some("test_ping"));
            }
            other => panic!("expected Signal after Pong, got {other:?}"),
        }

        assert!(reader.next_event().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn mqtt_signal_reader_drops_replayed_v2_envelope() {
        let room_code = "REPLAYROOM2026";
        let env_key = derive_mqtt_envelope_key(room_code, None);
        let all_topic = mqtt_vlan_all_topic(room_code, None);
        let me_topic = mqtt_vlan_peer_topic(room_code, None, "aaaa1111");
        let msg = serde_json::json!({
            "type": "signal",
            "from_peer": "bbbb2222",
            "payload": { "kind": "vlan_ready" }
        })
        .to_string();
        let sealed = seal_mqtt_envelope(&env_key, &me_topic, msg.as_bytes()).unwrap();
        let pkt = build_publish_packet(&me_topic, &sealed);

        let mut wire = Vec::with_capacity(pkt.len() * 2);
        wire.extend_from_slice(&pkt);
        wire.extend_from_slice(&pkt);

        let mut reader = MqttSignalReader {
            reader: Box::new(std::io::Cursor::new(wire)),
            local_peer_id: "aaaa1111".to_string(),
            env_key,
            all_topic,
            me_topic,
            rx_buf: Vec::new(),
            nonce_cache: MqttNonceReplayCache::new(4096),
        };

        let first = reader.next_event().await.unwrap();
        assert!(matches!(first, Some(MqttSignalIncoming::Signal { .. })));

        let second = reader.next_event().await.unwrap();
        assert!(
            second.is_none(),
            "replayed v2 MQTT envelope must be dropped, got: {second:?}"
        );
    }
}
