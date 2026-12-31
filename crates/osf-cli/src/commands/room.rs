use super::{load_config_for_dir, sanitize_dir_path, save_config_to_dll_dirs};
use anyhow::{bail, Context, Result};
use osf_core::config::OsfConfig;
use osf_core::diagnostics::diagnose_network;
use osf_core::patcher::resolve_config_paths;
use osf_core::rendezvous::{
    generate_room_code_with_len, is_mqtt_signaling, is_weak_keyless_room_code,
    normalize_room_code, query_mqtt_room, send_mqtt_chat, MAX_ROOM_CODE_LEN, MIN_ROOM_CODE_LEN,
};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

fn resolve_config_room_key(cfg: &OsfConfig, room_code: &str) -> Option<[u8; 32]> {
    if let Some(hex_key) = cfg.room_key.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Ok(k) = osf_core::mqtt_crypto::parse_room_key_hex(hex_key) {
            return Some(k);
        }
    }
    if let Some(pass) = cfg
        .room_passphrase
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if let Ok(k) = osf_core::mqtt_crypto::derive_manual_room_key(room_code, pass) {
            return Some(k);
        }
    }
    None
}

const MAX_SIGNAL_RESPONSE_BYTES: usize = 64 * 1024;

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Result<String> {
    use std::io::Read;
    let mut line = String::new();
    let n = reader.take((max_bytes + 1) as u64).read_line(&mut line)?;
    if n == 0 {
        bail!("osf-relay closed connection without response");
    }
    if line.len() > max_bytes {
        bail!("osf-relay response exceeds maximum size limit ({max_bytes} bytes)");
    }
    Ok(line)
}

fn send_signal_request(server: &str, allow_insecure: bool, req: &Value) -> Result<Value> {
    let ep = osf_core::mqtt_crypto::parse_relay_signaling_endpoint(
        server.trim(),
        39660,
        allow_insecure,
    )
    .map_err(|e| anyhow::anyhow!("invalid osf-relay address '{server}': {e}"))?;
    let tcp = TcpStream::connect((ep.host.as_str(), ep.port)).with_context(|| {
        format!(
            "failed to connect to osf-relay signaling at {}://{}:{}",
            if ep.use_tls { "tls" } else { "tcp" },
            ep.host,
            ep.port
        )
    })?;
    osf_core::mqtt_crypto::verify_resolved_addr_security(&ep, tcp.peer_addr()?)
        .map_err(|e| anyhow::anyhow!(e))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut payload = serde_json::to_string(req)?;
    payload.push('\n');

    let line = if ep.use_tls {
        let tls_cfg = osf_core::mqtt_crypto::build_rustls_client_config(ep.pin_sha256)
            .map_err(|e| anyhow::anyhow!("TLS config error: {e}"))?;
        let server_name = rustls::pki_types::ServerName::try_from(ep.host.clone())
            .map_err(|e| anyhow::anyhow!("invalid TLS server name '{}': {e}", ep.host))?;
        let conn = rustls::ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| anyhow::anyhow!("TLS handshake init failed: {e}"))?;
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        tls_stream.write_all(payload.as_bytes())?;
        tls_stream.flush()?;
        let mut reader = BufReader::new(tls_stream);
        read_bounded_line(&mut reader, MAX_SIGNAL_RESPONSE_BYTES)?
    } else {
        let mut stream = tcp;
        stream.write_all(payload.as_bytes())?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        read_bounded_line(&mut reader, MAX_SIGNAL_RESPONSE_BYTES)?
    };
    let val: Value = serde_json::from_str(line.trim())?;
    if val["type"] == "error" {
        let msg = val["message"].as_str().unwrap_or("unknown relay error");
        bail!("osf-relay error: {msg}");
    }
    Ok(val)
}

fn print_room_members(code: &str, resp: &Value) {
    let exists = resp["exists"].as_bool().unwrap_or(false);
    if !exists {
        println!(
            "Room {code}: not found on relay (it will be created when the first player launches)."
        );
        return;
    }
    let members = resp["members"].as_array();
    let count = resp["member_count"]
        .as_u64()
        .map(|c| c as usize)
        .unwrap_or_else(|| members.map_or(0, Vec::len));
    println!("Room {code}: {count} active player(s)");
    if let Some(list) = members {
        if list.is_empty() && count > 0 {
            println!("  (member details hidden for unauthenticated queries)");
            return;
        }
        for m in list {
            let name = m["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("<unnamed>");
            let sid = m["steam_id"].as_u64().unwrap_or(0);
            let pid = m["peer_id"].as_str().unwrap_or("?");
            let app = m["app_id"].as_u64().unwrap_or(0);
            let udp = if m["udp_active"].as_bool().unwrap_or(false) {
                "udp:ready"
            } else {
                "tcp:ready"
            };
            println!("  - {name} (SteamID: {sid}, Peer: {pid}, AppID: {app}, {udp})");
        }
    }
}

pub fn handle_create_room(
    game_dir: Option<PathBuf>,
    signal: Option<String>,
    relay: Option<String>,
    player_name: Option<String>,
    code: Option<String>,
    length: usize,
) -> Result<()> {
    let game_dir = game_dir.map(sanitize_dir_path);
    let (mut cfg, target_dir) = load_config_for_dir(game_dir.as_deref());
    if let Some(sig) = signal {
        cfg.signaling_server = sig;
    }
    if let Some(rel) = relay {
        cfg.relay_server = rel;
    }
    if let Some(pn) = player_name {
        cfg.player_name = pn;
    }
    let clamped_len = length.clamp(MIN_ROOM_CODE_LEN, MAX_ROOM_CODE_LEN);

    if is_mqtt_signaling(&cfg.signaling_server) {
        let code_val = match code {
            Some(c) => normalize_room_code(&c).map_err(|e| anyhow::anyhow!(e))?,
            None => generate_room_code_with_len(clamped_len),
        };
        let diag = diagnose_network(&cfg.stun_servers, Duration::from_millis(1500));
        cfg.room_code = code_val.clone();
        if is_weak_keyless_room_code(&code_val, resolve_config_room_key(&cfg, &code_val).is_some())
        {
            eprintln!(
                "WARNING [SECURITY]: Short keyless room code ({} chars) on MQTT allows offline topic enumeration; use a 16+ char room code or set RoomPassphrase for private rooms.",
                code_val.len()
            );
        }
        println!("Room Created: {code_val} (Serverless STUN + Public Rendezvous)");
        println!("NAT Type:     {:?}", diag.nat_type);
        if let Some(ep) = diag.public_endpoints.first() {
            println!("STUN Mapped:  {ep}");
        }
        if let Some(dir) = target_dir {
            let saved_path = save_config_to_dll_dirs(&dir, &cfg)?;
            println!("Saved RoomCode={code_val} to {}", saved_path.display());
        } else {
            println!("Friend joins with: openspacefix join-room {code_val} --game-dir \"<GAME_DIR>\"");
        }
    } else {
        let requested_code = match code {
            Some(c) => Some(normalize_room_code(&c).map_err(|e| anyhow::anyhow!(e))?),
            None => None,
        };
        let resp = send_signal_request(
            &cfg.signaling_server,
            cfg.allow_insecure_signaling,
            &serde_json::json!({
                "type": "reserve_room",
                "code": requested_code,
                "length": clamped_len,
            }),
        )?;
        let code_val = resp["code"]
            .as_str()
            .context("missing room code in relay response")?
            .to_string();
        cfg.room_code = code_val.clone();

        println!("Room Created: {code_val}");
        println!("Signaling:    {}", cfg.signaling_server);
        println!("Relay:        {}", cfg.relay_server);
        if let Some(dir) = target_dir {
            let saved_path = save_config_to_dll_dirs(&dir, &cfg)?;
            println!("Saved RoomCode={code_val} to {}", saved_path.display());
        } else {
            println!("Share this code with friends: openspacefix join-room {code_val} --game-dir \"<GAME_DIR>\"");
        }
    }
    Ok(())
}

pub fn handle_join_room(
    code: String,
    game_dir: Option<PathBuf>,
    signal: Option<String>,
    relay: Option<String>,
    player_name: Option<String>,
    steam_id: Option<u64>,
) -> Result<()> {
    let game_dir = game_dir.map(sanitize_dir_path);
    let normalized = normalize_room_code(&code).map_err(|e| anyhow::anyhow!(e))?;
    let (mut cfg, target_dir) = load_config_for_dir(game_dir.as_deref());
    if let Some(sig) = signal {
        cfg.signaling_server = sig;
    }
    if let Some(rel) = relay {
        cfg.relay_server = rel;
    }
    if let Some(pn) = player_name {
        cfg.player_name = pn;
    }
    if let Some(sid) = steam_id {
        cfg.steam_id = sid;
    }
    cfg.room_code = normalized.clone();

    if is_mqtt_signaling(&cfg.signaling_server) {
        let room_key = resolve_config_room_key(&cfg, &normalized);
        if is_weak_keyless_room_code(&normalized, room_key.is_some()) {
            eprintln!(
                "WARNING [SECURITY]: Short keyless room code ({} chars) on MQTT allows offline topic enumeration; use a 16+ char room code or set RoomPassphrase for private rooms.",
                normalized.len()
            );
        }
        match query_mqtt_room(
            &cfg.signaling_server,
            &normalized,
            room_key.as_ref(),
            Duration::from_millis(700),
        ) {
            Ok(members) if members.is_empty() => {
                println!("Room {normalized}: ready (0 active in-game players right now).");
            }
            Ok(members) => {
                println!("Room {normalized}: {} active player(s)", members.len());
                for m in members {
                    let name = if m.name.is_empty() {
                        "<unnamed>"
                    } else {
                        &m.name
                    };
                    let mode = if m.direct {
                        "p2p:direct"
                    } else {
                        "rendezvous:ready"
                    };
                    println!(
                        "  - {name} (SteamID: {}, Peer: {}, AppID: {}, {mode})",
                        m.steam_id, m.peer_id, m.app_id
                    );
                }
            }
            Err(e) => {
                println!("Room {normalized}: saved locally (rendezvous lookup skipped: {e}).");
            }
        }
    } else {
        let resp = send_signal_request(
            &cfg.signaling_server,
            cfg.allow_insecure_signaling,
            &serde_json::json!({
                "type": "query_room",
                "code": normalized,
            }),
        )?;
        print_room_members(&normalized, &resp);
    }

    if let Some(dir) = target_dir {
        let saved_path = save_config_to_dll_dirs(&dir, &cfg)?;
        println!("Saved RoomCode={normalized} to {}", saved_path.display());
    }
    Ok(())
}

pub fn handle_friends(
    code: Option<String>,
    game_dir: Option<PathBuf>,
    signal: Option<String>,
) -> Result<()> {
    let game_dir = game_dir.map(sanitize_dir_path);
    let (cfg, _) = load_config_for_dir(game_dir.as_deref());
    let sig = signal.unwrap_or_else(|| cfg.signaling_server.clone());
    let room_code = code
        .map(|c| c.trim().to_ascii_uppercase())
        .unwrap_or_else(|| cfg.room_code.clone());
    if room_code.is_empty() {
        bail!("no room code specified (pass --code or set RoomCode in openspacefix.ini)");
    }
    if is_mqtt_signaling(&sig) {
        let room_key = resolve_config_room_key(&cfg, &room_code);
        let members = query_mqtt_room(
            &sig,
            &room_code,
            room_key.as_ref(),
            Duration::from_millis(700),
        )
        .map_err(|e| anyhow::anyhow!(e))?;
        println!("Room {room_code}: {} active player(s)", members.len());
        for m in members {
            let name = if m.name.is_empty() {
                "<unnamed>"
            } else {
                &m.name
            };
            let mode = if m.direct {
                "p2p:direct"
            } else {
                "rendezvous:ready"
            };
            let status_part = if m.status.is_empty() {
                String::new()
            } else {
                format!(" — {}", m.status)
            };
            let join_part = if m.connect.is_empty() {
                ""
            } else {
                " [joinable]"
            };
            println!(
                "  - {name} (SteamID: {}, Peer: {}, AppID: {}, {mode}){status_part}{join_part}",
                m.steam_id, m.peer_id, m.app_id
            );
        }
    } else {
        let resp = send_signal_request(
            &sig,
            cfg.allow_insecure_signaling,
            &serde_json::json!({
                "type": "query_room",
                "code": room_code,
            }),
        )?;
        print_room_members(&room_code, &resp);
    }
    Ok(())
}

pub fn handle_chat(
    message: String,
    code: Option<String>,
    game_dir: Option<PathBuf>,
    signal: Option<String>,
    name: Option<String>,
) -> Result<()> {
    let loaded_cfg = game_dir
        .as_ref()
        .and_then(|gd| {
            resolve_config_paths(&sanitize_dir_path(gd.clone()))
                .into_iter()
                .find(|p| p.is_file())
        })
        .and_then(|p| OsfConfig::from_file(&p).ok());
    let room_code = code
        .or_else(|| loaded_cfg.as_ref().map(|c| c.room_code.clone()))
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("provide --code <ROOM> or --game-dir with openspacefix.ini")
        })?;
    let sig = signal
        .or_else(|| loaded_cfg.as_ref().map(|c| c.signaling_server.clone()))
        .unwrap_or_else(|| OsfConfig::default().signaling_server);
    let sender = name
        .or_else(|| loaded_cfg.as_ref().map(|c| c.player_name.clone()))
        .unwrap_or_else(|| OsfConfig::default().player_name);
    if is_mqtt_signaling(&sig) {
        let room_key = loaded_cfg
            .as_ref()
            .and_then(|c| resolve_config_room_key(c, &room_code));
        send_mqtt_chat(&sig, &room_code, room_key.as_ref(), &sender, &message)
            .map_err(|e| anyhow::anyhow!(e))?;
        println!("Sent to room {room_code} as {sender}: {message}");
    } else {
        bail!("chat is currently supported for MQTT rooms (auto/public signaling)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    #[test]
    fn send_signal_request_rejects_oversized_response_line() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            let _ = reader.read_line(&mut req_line);
            let mut writer = stream;
            let mut big = vec![b'a'; 128 * 1024];
            big.push(b'\n');
            let _ = writer.write_all(&big);
            let _ = writer.flush();
        });

        let res = send_signal_request(
            &addr.to_string(),
            true,
            &serde_json::json!({ "type": "ping" }),
        );
        let _ = srv.join();
        let err = res.expect_err("expected oversized response error");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("exceed") || msg.contains("large") || msg.contains("limit"),
            "expected size-limit error, got: {err}"
        );
    }
}
