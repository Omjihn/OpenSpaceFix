use osf_relay::{room, signaling, udp_relay};
use serde_json::Value;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

async fn read_json_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> Value {
    let mut line = String::new();
    let n = timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("timed out reading signaling line")
        .expect("I/O error reading signaling line");
    assert!(n > 0, "unexpected EOF on signaling stream");
    serde_json::from_str(line.trim()).expect("valid JSON line from signaling server")
}

async fn write_json_line(writer: &mut tokio::net::tcp::OwnedWriteHalf, value: &Value) {
    let mut raw = serde_json::to_string(value).unwrap();
    raw.push('\n');
    writer.write_all(raw.as_bytes()).await.unwrap();
}

#[tokio::test]
async fn end_to_end_signaling_and_udp_relay_between_two_peers() {
    let registry = room::new_registry();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    // Connect Peer A and create a room
    let stream_a = TcpStream::connect(signal_addr).await.unwrap();
    let (ra, mut wa) = stream_a.into_split();
    let mut reader_a = BufReader::new(ra);

    write_json_line(&mut wa, &serde_json::json!({"type": "create_room"})).await;
    let created = read_json_line(&mut reader_a).await;
    assert_eq!(created["type"], "room_created");
    let room_code = created["code"].as_str().unwrap().to_string();
    let peer_a_id = created["peer_id"].as_str().unwrap().to_string();
    let token_a: [u8; 16] = hex::decode(created["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(room_code.len(), 16);
    assert_eq!(peer_a_id.len(), 8);

    // Connect Peer B and join Peer A's room
    let stream_b = TcpStream::connect(signal_addr).await.unwrap();
    let (rb, mut wb) = stream_b.into_split();
    let mut reader_b = BufReader::new(rb);

    write_json_line(
        &mut wb,
        &serde_json::json!({"type": "join_room", "code": room_code}),
    )
    .await;

    let joined = read_json_line(&mut reader_b).await;
    assert_eq!(joined["type"], "joined_room");
    let peer_b_id = joined["peer_id"].as_str().unwrap().to_string();
    let token_b: [u8; 16] = hex::decode(joined["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(joined["existing_peers"], serde_json::json!([peer_a_id]));

    let peer_joined = read_json_line(&mut reader_a).await;
    assert_eq!(peer_joined["type"], "peer_joined");
    assert_eq!(peer_joined["peer_id"], peer_b_id);

    // Exchange ICE signal message from A -> B
    write_json_line(
        &mut wa,
        &serde_json::json!({
            "type": "signal",
            "target_peer": peer_b_id,
            "payload": {"ice": "candidate:1 1 UDP 2122252543 203.0.113.42 7624 typ srflx"}
        }),
    )
    .await;
    let sig_msg = read_json_line(&mut reader_b).await;
    assert_eq!(sig_msg["type"], "signal");
    assert_eq!(sig_msg["from_peer"], peer_a_id);
    assert!(sig_msg["payload"]["ice"].as_str().unwrap().contains("7624"));

    // Simulate UDP relay fallback between Peer A and Peer B
    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Peer A sends an empty-payload authenticated v3 keepalive to register its UDP endpoint
    let keepalive_a = udp_relay::encode_relay_packet(&room_code, &peer_a_id, &token_a, 1, b"").unwrap();
    udp_a.send_to(&keepalive_a, relay_addr).await.unwrap();

    // Give the relay a brief moment to process A's registration before B sends
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Peer B sends an encrypted/game payload via the v3 authenticated relay
    let pkt_b =
        udp_relay::encode_relay_packet(&room_code, &peer_b_id, &token_b, 1, b"HELLO_FROM_PEER_B")
            .unwrap();
    udp_b.send_to(&pkt_b, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 256];
    let (n_a, _) = timeout(Duration::from_secs(2), udp_a.recv_from(&mut recv_buf))
        .await
        .expect("Peer A timed out waiting for relayed packet")
        .unwrap();
    assert_eq!(&recv_buf[..8], peer_b_id.as_bytes());
    assert_eq!(&recv_buf[8..n_a], b"HELLO_FROM_PEER_B");

    // Attacker tries to hijack Peer A's relay endpoint with a wrong token -> must be ignored
    let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let hijack =
        udp_relay::encode_relay_packet(&room_code, &peer_a_id, &[0xFFu8; 16], 99, b"HIJACK").unwrap();
    attacker.send_to(&hijack, relay_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // Peer A replies back to Peer B through the relay
    let pkt_a =
        udp_relay::encode_relay_packet(&room_code, &peer_a_id, &token_a, 2, b"ACK_FROM_PEER_A")
            .unwrap();
    udp_a.send_to(&pkt_a, relay_addr).await.unwrap();

    let (n_b, _) = timeout(Duration::from_secs(2), udp_b.recv_from(&mut recv_buf))
        .await
        .expect("Peer B timed out waiting for relayed reply")
        .unwrap();
    assert_eq!(&recv_buf[..8], peer_a_id.as_bytes());
    assert_eq!(&recv_buf[8..n_b], b"ACK_FROM_PEER_A");

    // Disconnect Peer B and verify Peer A receives peer_left
    drop(wb);
    drop(reader_b);
    let left = read_json_line(&mut reader_a).await;
    assert_eq!(left["type"], "peer_left");
    assert_eq!(left["peer_id"], peer_b_id);

    sig_handle.abort();
    udp_handle.abort();
}

#[tokio::test]
async fn reserve_join_or_create_query_and_wildcard_signal() {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });

    // Reserve a room and disconnect (reservation must keep the room alive)
    let stream_res = TcpStream::connect(signal_addr).await.unwrap();
    let (rr, mut wr) = stream_res.into_split();
    let mut reader_r = BufReader::new(rr);
    write_json_line(
        &mut wr,
        &serde_json::json!({"type": "reserve_room", "code": "L3THAL"}),
    )
    .await;
    let created = read_json_line(&mut reader_r).await;
    assert_eq!(created["type"], "room_created");
    assert_eq!(created["code"], "L3THAL");
    drop(wr);
    drop(reader_r);

    // Peer A joins via join_or_create_room with persona metadata
    let stream_a = TcpStream::connect(signal_addr).await.unwrap();
    let (ra, mut wa) = stream_a.into_split();
    let mut reader_a = BufReader::new(ra);
    write_json_line(
        &mut wa,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": "L3THAL",
            "steam_id": 76561198000000001u64,
            "name": "Alice",
            "app_id": 1966720
        }),
    )
    .await;
    let joined_a = read_json_line(&mut reader_a).await;
    assert_eq!(joined_a["type"], "joined_room");
    assert_eq!(joined_a["code"], "L3THAL");

    // Peer B joins via join_or_create_room
    let stream_b = TcpStream::connect(signal_addr).await.unwrap();
    let (rb, mut wb) = stream_b.into_split();
    let mut reader_b = BufReader::new(rb);
    write_json_line(
        &mut wb,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": "L3THAL",
            "steam_id": 76561198000000002u64,
            "name": "Bob",
            "app_id": 1966720
        }),
    )
    .await;

    let joined_b = read_json_line(&mut reader_b).await;
    assert_eq!(joined_b["type"], "joined_room");
    let peer_a_update_for_b = read_json_line(&mut reader_b).await;
    assert_eq!(peer_a_update_for_b["type"], "peer_updated");
    assert_eq!(peer_a_update_for_b["name"], "Alice");

    let peer_b_joined_for_a = read_json_line(&mut reader_a).await;
    assert_eq!(peer_b_joined_for_a["type"], "peer_joined");
    let peer_b_update_for_a = read_json_line(&mut reader_a).await;
    assert_eq!(peer_b_update_for_a["type"], "peer_updated");
    assert_eq!(peer_b_update_for_a["name"], "Bob");

    // Wildcard signal broadcast from A -> B
    write_json_line(
        &mut wa,
        &serde_json::json!({
            "type": "signal",
            "target_peer": "*",
            "payload": {"kind": "gbe", "hex": "deadbeef"}
        }),
    )
    .await;
    let sig_b = read_json_line(&mut reader_b).await;
    assert_eq!(sig_b["type"], "signal");
    assert_eq!(sig_b["payload"]["hex"], "deadbeef");

    // Joined member QueryRoom returns full member list
    write_json_line(
        &mut wa,
        &serde_json::json!({"type": "query_room", "code": "L3THAL"}),
    )
    .await;
    let status = read_json_line(&mut reader_a).await;
    assert_eq!(status["type"], "room_status");
    assert_eq!(status["exists"], true);
    assert_eq!(status["member_count"], 2);
    assert_eq!(status["members"].as_array().unwrap().len(), 2);

    // Unauthenticated outsider QueryRoom returns ONLY {exists, member_count}
    let (ro, mut wo) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_o = BufReader::new(ro);
    write_json_line(
        &mut wo,
        &serde_json::json!({"type": "query_room", "code": "L3THAL"}),
    )
    .await;
    let red = read_json_line(&mut reader_o).await;
    assert_eq!(red["type"], "room_status");
    assert_eq!(red["exists"], true);
    assert_eq!(red["member_count"], 2);
    assert!(red.get("host_peer_id").is_none());
    assert!(red.get("owner_pubkey").is_none());
    assert_eq!(red["members"].as_array().unwrap().len(), 0);

    sig_handle.abort();
}

#[tokio::test]
async fn long_room_code_v2_udp_relay_and_host_failover() {
    let registry = room::new_registry();

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let stream_a = TcpStream::connect(signal_addr).await.unwrap();
    let (ra, mut wa) = stream_a.into_split();
    let mut reader_a = BufReader::new(ra);

    write_json_line(
        &mut wa,
        &serde_json::json!({"type": "create_room", "length": 24}),
    )
    .await;
    let created = read_json_line(&mut reader_a).await;
    assert_eq!(created["type"], "room_created");
    let room_code = created["code"].as_str().unwrap().to_string();
    let peer_a_id = created["peer_id"].as_str().unwrap().to_string();
    let token_a: [u8; 16] = hex::decode(created["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(room_code.len(), 24);
    assert_eq!(created["is_host"], true);
    assert_eq!(created["host_peer_id"], peer_a_id);

    let stream_b = TcpStream::connect(signal_addr).await.unwrap();
    let (rb, mut wb) = stream_b.into_split();
    let mut reader_b = BufReader::new(rb);
    write_json_line(
        &mut wb,
        &serde_json::json!({"type": "join_room", "code": room_code}),
    )
    .await;
    let joined_b = read_json_line(&mut reader_b).await;
    assert_eq!(joined_b["type"], "joined_room");
    assert_eq!(joined_b["is_host"], false);
    assert_eq!(joined_b["host_peer_id"], peer_a_id);
    let peer_b_id = joined_b["peer_id"].as_str().unwrap().to_string();
    let token_b: [u8; 16] = hex::decode(joined_b["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let _ = read_json_line(&mut reader_a).await; // peer_joined

    // Forward UDP packets over v3 authenticated relay header
    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ka_a = udp_relay::encode_relay_packet(&room_code, &peer_a_id, &token_a, 1, b"").unwrap();
    udp_a.send_to(&ka_a, relay_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let pkt_b =
        udp_relay::encode_relay_packet(&room_code, &peer_b_id, &token_b, 1, b"SECRET_V2_PAYLOAD")
            .unwrap();
    udp_b.send_to(&pkt_b, relay_addr).await.unwrap();

    let mut recv_buf = [0u8; 256];
    let (n_a, _) = timeout(Duration::from_secs(2), udp_a.recv_from(&mut recv_buf))
        .await
        .expect("Peer A timed out on v2 relay")
        .unwrap();
    assert_eq!(&recv_buf[..8], peer_b_id.as_bytes());
    assert_eq!(&recv_buf[8..n_a], b"SECRET_V2_PAYLOAD");

    // Host A leaves -> Peer B is notified and promoted to host
    drop(wa);
    drop(reader_a);
    let left = read_json_line(&mut reader_b).await;
    assert_eq!(left["type"], "peer_left");
    assert_eq!(left["peer_id"], peer_a_id);
    assert_eq!(left["host_peer_id"], peer_b_id);

    sig_handle.abort();
    udp_handle.abort();
}

async fn read_until_type(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    expected_type: &str,
) -> Value {
    for _ in 0..16 {
        let msg = read_json_line(reader).await;
        if msg["type"].as_str() == Some(expected_type) {
            return msg;
        }
    }
    panic!("did not receive signaling message of type '{expected_type}' within 16 frames");
}

#[tokio::test]
async fn co_host_priority_failover_and_non_host_set_co_hosts_ignored() {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });

    let room_code = "COHOSTFAILOVER16";
    let sk_c1 = ed25519_dalek::SigningKey::from_bytes(&[0x11u8; 32]);
    let sk_c2 = ed25519_dalek::SigningKey::from_bytes(&[0x22u8; 32]);
    let pk1 = hex::encode(sk_c1.verifying_key().to_bytes());
    let pk2 = hex::encode(sk_c2.verifying_key().to_bytes());

    // 1. Host joins first
    let (rh, mut wh) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Host"
        }),
    )
    .await;
    let joined_h = read_until_type(&mut reader_h, "joined_room").await;
    assert_eq!(joined_h["is_host"], true);
    let host_pid = joined_h["peer_id"].as_str().unwrap().to_string();

    // 2. Regular joins second (earliest non-host joiner, tries to spoof pk1 WITHOUT auth_sig)
    let (rr, mut wr) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_r = BufReader::new(rr);
    write_json_line(
        &mut wr,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Regular",
            "pubkey_hex": pk1
        }),
    )
    .await;
    let joined_r = read_until_type(&mut reader_r, "joined_room").await;
    assert_eq!(joined_r["is_host"], false);
    let regular_pid = joined_r["peer_id"].as_str().unwrap().to_string();

    // 3. CoHost2 joins third with verified Ed25519 challenge-response
    let (rc2, mut wc2) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_c2 = BufReader::new(rc2);
    write_json_line(&mut wc2, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_c2 = read_until_type(&mut reader_c2, "challenge").await;
    let pid_c2_chal = chal_c2["peer_id"].as_str().unwrap().to_string();
    let sig_c2 = sign_relay_challenge("join_or_create_room", room_code, &pid_c2_chal, chal_c2["nonce"].as_str().unwrap(), &sk_c2, None);
    write_json_line(
        &mut wc2,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "CoHost2",
            "pubkey_hex": pk2,
            "auth_sig": sig_c2
        }),
    )
    .await;
    let joined_c2 = read_until_type(&mut reader_c2, "joined_room").await;
    let co2_pid = joined_c2["peer_id"].as_str().unwrap().to_string();

    // 4. CoHost1 joins fourth with verified Ed25519 challenge-response
    let (rc1, mut wc1) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_c1 = BufReader::new(rc1);
    write_json_line(&mut wc1, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_c1 = read_until_type(&mut reader_c1, "challenge").await;
    let pid_c1_chal = chal_c1["peer_id"].as_str().unwrap().to_string();
    let sig_c1 = sign_relay_challenge("join_or_create_room", room_code, &pid_c1_chal, chal_c1["nonce"].as_str().unwrap(), &sk_c1, None);
    write_json_line(
        &mut wc1,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "CoHost1",
            "pubkey_hex": pk1,
            "auth_sig": sig_c1
        }),
    )
    .await;
    let joined_c1 = read_until_type(&mut reader_c1, "joined_room").await;
    let co1_pid = joined_c1["peer_id"].as_str().unwrap().to_string();

    // Regular tries to hijack co-host list -> ignored
    write_json_line(
        &mut wr,
        &serde_json::json!({
            "type": "set_co_hosts",
            "co_hosts": [regular_pid]
        }),
    )
    .await;

    // Host sets ordered priority [PK1 (uppercase), PK2]
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "set_co_hosts",
            "co_hosts": [pk1.to_ascii_uppercase(), pk2]
        }),
    )
    .await;

    // Confirm server processed set_co_hosts before disconnecting Host
    write_json_line(
        &mut wh,
        &serde_json::json!({"type": "query_room", "code": room_code}),
    )
    .await;
    let status = read_until_type(&mut reader_h, "room_status").await;
    assert_eq!(status["host_peer_id"], host_pid);

    // Drop Host -> CoHost1 (priority #1) is promoted, NOT Regular
    drop(wh);
    drop(reader_h);
    for r in [&mut reader_c1, &mut reader_c2, &mut reader_r] {
        let left = read_until_type(r, "peer_left").await;
        assert_eq!(left["peer_id"], host_pid);
        assert_eq!(left["host_peer_id"], co1_pid);
    }

    write_json_line(
        &mut wc1,
        &serde_json::json!({"type": "query_room", "code": room_code}),
    )
    .await;
    let status_after = read_until_type(&mut reader_c1, "room_status").await;
    assert_eq!(status_after["host_peer_id"], co1_pid);

    // Drop CoHost1 -> CoHost2 (priority #2) is promoted
    drop(wc1);
    drop(reader_c1);
    for r in [&mut reader_c2, &mut reader_r] {
        let left = read_until_type(r, "peer_left").await;
        assert_eq!(left["peer_id"], co1_pid);
        assert_eq!(left["host_peer_id"], co2_pid);
    }

    // Drop CoHost2 -> Regular (last remaining) is promoted
    drop(wc2);
    drop(reader_c2);
    let left = read_until_type(&mut reader_r, "peer_left").await;
    assert_eq!(left["peer_id"], co2_pid);
    assert_eq!(left["host_peer_id"], regular_pid);

    sig_handle.abort();
}

#[tokio::test]
async fn udp_relay_three_peer_fanout_and_cross_room_isolation() {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_v2 = "ROOMFANOUT24CHARV2TEST01";
    let room_other = "ISOL8D";

    let mut peer_ids = Vec::new();
    let mut peer_tokens: Vec<[u8; 16]> = Vec::new();
    let mut streams = Vec::new();
    for code in [room_v2, room_v2, room_v2, room_other] {
        let (r, mut w) = TcpStream::connect(signal_addr).await.unwrap().into_split();
        let mut reader = BufReader::new(r);
        write_json_line(
            &mut w,
            &serde_json::json!({"type": "join_or_create_room", "code": code}),
        )
        .await;
        let joined = read_until_type(&mut reader, "joined_room").await;
        peer_ids.push(joined["peer_id"].as_str().unwrap().to_string());
        peer_tokens.push(
            hex::decode(joined["udp_token"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        );
        streams.push((reader, w));
    }
    let (pid_a, pid_b, pid_c, pid_d) = (&peer_ids[0], &peer_ids[1], &peer_ids[2], &peer_ids[3]);
    let (tok_a, tok_b, tok_c, tok_d) = (&peer_tokens[0], &peer_tokens[1], &peer_tokens[2], &peer_tokens[3]);

    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_d = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    for (sock, code, pid, tok) in [
        (&udp_a, room_v2, pid_a, tok_a),
        (&udp_b, room_v2, pid_b, tok_b),
        (&udp_c, room_v2, pid_c, tok_c),
        (&udp_d, room_other, pid_d, tok_d),
    ] {
        let ka = udp_relay::encode_relay_packet(code, pid, tok, 1, b"").unwrap();
        sock.send_to(&ka, relay_addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(25)).await;

    let pkt = udp_relay::encode_relay_packet(room_v2, pid_a, tok_a, 2, b"PAYLOAD_FROM_A").unwrap();
    udp_a.send_to(&pkt, relay_addr).await.unwrap();

    let mut buf = [0u8; 256];
    for sock in [&udp_b, &udp_c] {
        let (n, _) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("peer timed out waiting for fanout packet")
            .unwrap();
        assert_eq!(&buf[..8], pid_a.as_bytes());
        assert_eq!(&buf[8..n], b"PAYLOAD_FROM_A");
    }

    // No self-loopback to A and no cross-room leak to D
    assert!(timeout(Duration::from_millis(150), udp_a.recv_from(&mut buf))
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(150), udp_d.recv_from(&mut buf))
        .await
        .is_err());

    // Spoofed packet with unknown peer_id is dropped
    let spoof = udp_relay::encode_relay_packet(room_v2, "dead9999", tok_a, 1, b"SPOOFED").unwrap();
    udp_d.send_to(&spoof, relay_addr).await.unwrap();
    assert!(timeout(Duration::from_millis(150), udp_b.recv_from(&mut buf))
        .await
        .is_err());
    assert!(timeout(Duration::from_millis(150), udp_c.recv_from(&mut buf))
        .await
        .is_err());

    drop(streams);
    sig_handle.abort();
    udp_handle.abort();
}

#[tokio::test]
async fn signaling_leave_room_rejoin_and_error_handling() {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });

    let (rh, mut wh) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);

    // Invalid JSON -> error
    wh.write_all(b"{not-valid-json\n").await.unwrap();
    let err_json = read_json_line(&mut reader_h).await;
    assert_eq!(err_json["type"], "error");

    // Too short, too long, and non-existent room codes -> error
    for code in ["ABC", &"X".repeat(33), "ZZZZZZ"] {
        write_json_line(
            &mut wh,
            &serde_json::json!({"type": "join_room", "code": code}),
        )
        .await;
        let err_msg = read_json_line(&mut reader_h).await;
        assert_eq!(err_msg["type"], "error");
    }

    // Host and Guest join LEAVE1
    write_json_line(
        &mut wh,
        &serde_json::json!({"type": "join_or_create_room", "code": "LEAVE1"}),
    )
    .await;
    let joined_h = read_until_type(&mut reader_h, "joined_room").await;
    let host_pid = joined_h["peer_id"].as_str().unwrap().to_string();

    let (rg, mut wg) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_g = BufReader::new(rg);
    write_json_line(
        &mut wg,
        &serde_json::json!({"type": "join_or_create_room", "code": "LEAVE1"}),
    )
    .await;
    let joined_g = read_until_type(&mut reader_g, "joined_room").await;
    let guest_pid = joined_g["peer_id"].as_str().unwrap().to_string();

    // Host explicitly sends leave_room while keeping TCP open
    write_json_line(&mut wh, &serde_json::json!({"type": "leave_room"})).await;
    let left = read_until_type(&mut reader_g, "peer_left").await;
    assert_eq!(left["peer_id"], host_pid);
    assert_eq!(left["host_peer_id"], guest_pid);

    // Host connection remains usable for ping and creating a 12-char room
    write_json_line(&mut wh, &serde_json::json!({"type": "ping"})).await;
    let pong = read_until_type(&mut reader_h, "pong").await;
    assert_eq!(pong["type"], "pong");

    write_json_line(
        &mut wh,
        &serde_json::json!({"type": "create_room", "length": 12}),
    )
    .await;
    let created = read_until_type(&mut reader_h, "room_created").await;
    assert_eq!(created["code"].as_str().unwrap().len(), 12);

    sig_handle.abort();
}

fn sign_relay_challenge(
    action: &str,
    room_code: &str,
    peer_id: &str,
    nonce_hex: &str,
    sk: &ed25519_dalek::SigningKey,
    co_hosts: Option<&[String]>,
) -> String {
    use ed25519_dalek::Signer;
    let nonce_bytes = hex::decode(nonce_hex).unwrap();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);
    let pk = sk.verifying_key().to_bytes();
    let digest =
        room::relay_owner_auth_transcript(action, room_code, peer_id, &nonce, &pk, co_hosts);
    hex::encode(sk.sign(&digest).to_bytes())
}

#[tokio::test]
async fn bound_room_ownership_persistence_rejects_hijack_and_reclaims_host() {
    use ed25519_dalek::SigningKey;

    let sk_owner = SigningKey::from_bytes(&[0x11u8; 32]);
    let pk_owner = hex::encode(sk_owner.verifying_key().to_bytes());
    let sk_co = SigningKey::from_bytes(&[0x22u8; 32]);
    let pk_co = hex::encode(sk_co.verifying_key().to_bytes());
    let sk_hijack = SigningKey::from_bytes(&[0x33u8; 32]);
    let pk_hijack = hex::encode(sk_hijack.verifying_key().to_bytes());

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let store_path = std::env::temp_dir().join(format!("osf_e2e_ownership_{nanos}.json"));
    let _ = std::fs::remove_file(&store_path);

    let room_code = "PERMANENTOWNEDROOM2026";

    // Phase 1: Start relay with OwnershipStore; Owner binds room + co-host
    let reg1 = room::new_registry();
    let store1 = room::OwnershipStore::load_into_registry(store_path.clone(), &reg1)
        .await
        .unwrap();
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let sig1 = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener_with_store(listener1, reg1, Some(store1)).await;
    });

    let (ro, mut wo) = TcpStream::connect(addr1).await.unwrap().into_split();
    let mut reader_o = BufReader::new(ro);
    write_json_line(&mut wo, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_o = read_json_line(&mut reader_o).await;
    assert_eq!(chal_o["type"], "challenge");
    let pid_o = chal_o["peer_id"].as_str().unwrap().to_string();
    let sig_o = sign_relay_challenge(
        "join_or_create_room",
        room_code,
        &pid_o,
        chal_o["nonce"].as_str().unwrap(),
        &sk_owner,
        Some(&[pk_co.clone()]),
    );

    write_json_line(
        &mut wo,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Owner",
            "pubkey_hex": pk_owner,
            "owner_pubkey": pk_owner,
            "expected_owner_pubkey": pk_owner,
            "auth_sig": sig_o,
            "co_hosts": [pk_co],
        }),
    )
    .await;
    let joined_o = read_until_type(&mut reader_o, "joined_room").await;
    assert_eq!(joined_o["is_host"], true);
    assert_eq!(joined_o["owner_pubkey"], pk_owner);

    // Hijacker tries to claim ownership or overwrite owner_pubkey -> rejected!
    let (rh, mut wh) = TcpStream::connect(addr1).await.unwrap().into_split();
    let mut reader_h = BufReader::new(rh);
    write_json_line(&mut wh, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_h = read_json_line(&mut reader_h).await;
    let pid_h = chal_h["peer_id"].as_str().unwrap().to_string();
    let sig_h1 = sign_relay_challenge(
        "claim_room_ownership",
        room_code,
        &pid_h,
        chal_h["nonce"].as_str().unwrap(),
        &sk_hijack,
        None,
    );

    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "claim_room_ownership",
            "code": room_code,
            "owner_pubkey": pk_hijack,
            "auth_sig": sig_h1,
        }),
    )
    .await;
    let err_claim = read_json_line(&mut reader_h).await;
    assert_eq!(err_claim["type"], "error");
    assert_eq!(err_claim["code"], "ownership_mismatch");
    assert!(
        err_claim.get("owner_pubkey").is_none() || err_claim["owner_pubkey"].is_null(),
        "unauthorized claim_room_ownership must redact owner_pubkey"
    );

    // Hijacker tries reserve_room without valid owner signature -> rejected with redacted owner_pubkey
    write_json_line(
        &mut wh,
        &serde_json::json!({
            "type": "reserve_room",
            "code": room_code,
            "owner_pubkey": pk_hijack,
        }),
    )
    .await;
    let err_res = read_json_line(&mut reader_h).await;
    assert_eq!(err_res["type"], "error");
    assert_eq!(err_res["code"], "ownership_mismatch");
    assert!(
        err_res.get("owner_pubkey").is_none() || err_res["owner_pubkey"].is_null(),
        "unauthorized reserve_room must redact owner_pubkey"
    );

    drop(wh);
    drop(reader_h);
    drop(wo);
    drop(reader_o);
    sig1.abort();

    // Phase 2: Simulated relay restart loading OwnershipStore from disk
    let reg2 = room::new_registry();
    let store2 = room::OwnershipStore::load_into_registry(store_path.clone(), &reg2)
        .await
        .unwrap();
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let sig2 = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener_with_store(listener2, reg2, Some(store2)).await;
    });

    // Friend expecting wrong owner key is rejected immediately
    let (rf, mut wf) = TcpStream::connect(addr2).await.unwrap().into_split();
    let mut reader_f = BufReader::new(rf);
    write_json_line(
        &mut wf,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "WrongExpectation",
            "expected_owner_pubkey": pk_hijack,
        }),
    )
    .await;
    let err_wrong = read_json_line(&mut reader_f).await;
    assert_eq!(err_wrong["type"], "error");
    assert_eq!(err_wrong["code"], "ownership_mismatch");
    assert!(
        err_wrong.get("owner_pubkey").is_none() || err_wrong["owner_pubkey"].is_null(),
        "unauthenticated ownership_mismatch must not leak owner_pubkey"
    );
    drop(wf);
    drop(reader_f);

    // Hijacker joins empty persisted room -> NEVER promoted to host!
    let (rh2, mut wh2) = TcpStream::connect(addr2).await.unwrap().into_split();
    let mut reader_h2 = BufReader::new(rh2);
    write_json_line(
        &mut wh2,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Hijacker",
            "pubkey_hex": pk_hijack,
        }),
    )
    .await;
    let joined_h2 = read_until_type(&mut reader_h2, "joined_room").await;
    assert_eq!(joined_h2["is_host"], false);
    assert!(joined_h2.get("host_peer_id").is_none() || joined_h2["host_peer_id"].is_null());
    assert!(
        joined_h2.get("owner_pubkey").is_none() || joined_h2["owner_pubkey"].is_null(),
        "unauthenticated joiner must not learn owner_pubkey: {joined_h2}"
    );

    // Hijacker tries set_co_hosts -> ignored
    write_json_line(
        &mut wh2,
        &serde_json::json!({
            "type": "set_co_hosts",
            "co_hosts": [pk_hijack],
        }),
    )
    .await;

    // Verified co-host joins -> promoted over Hijacker
    let (rco, mut wco) = TcpStream::connect(addr2).await.unwrap().into_split();
    let mut reader_co = BufReader::new(rco);
    write_json_line(&mut wco, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_co = read_json_line(&mut reader_co).await;
    let pid_co = chal_co["peer_id"].as_str().unwrap().to_string();
    let sig_co = sign_relay_challenge(
        "join_or_create_room",
        room_code,
        &pid_co,
        chal_co["nonce"].as_str().unwrap(),
        &sk_co,
        None,
    );
    write_json_line(
        &mut wco,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "CoHost",
            "pubkey_hex": pk_co,
            "expected_owner_pubkey": pk_owner,
            "auth_sig": sig_co,
        }),
    )
    .await;
    let joined_co = read_until_type(&mut reader_co, "joined_room").await;
    assert_eq!(joined_co["is_host"], true);
    assert_eq!(joined_co["host_peer_id"], pid_co);

    // Legitimate owner reconnects -> reclaims host over co-host
    let (ro2, mut wo2) = TcpStream::connect(addr2).await.unwrap().into_split();
    let mut reader_o2 = BufReader::new(ro2);
    write_json_line(&mut wo2, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_o2 = read_json_line(&mut reader_o2).await;
    let pid_o2 = chal_o2["peer_id"].as_str().unwrap().to_string();
    let sig_o2 = sign_relay_challenge(
        "join_or_create_room",
        room_code,
        &pid_o2,
        chal_o2["nonce"].as_str().unwrap(),
        &sk_owner,
        None,
    );
    write_json_line(
        &mut wo2,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "name": "Owner",
            "pubkey_hex": pk_owner,
            "owner_pubkey": pk_owner,
            "expected_owner_pubkey": pk_owner,
            "auth_sig": sig_o2,
        }),
    )
    .await;
    let joined_o2 = read_until_type(&mut reader_o2, "joined_room").await;
    assert_eq!(joined_o2["is_host"], true);
    assert_eq!(joined_o2["host_peer_id"], pid_o2);

    sig2.abort();
    let _ = std::fs::remove_file(&store_path);
}

#[tokio::test]
async fn stranger_occupying_unbound_room_blocks_ownership_claim() {
    use ed25519_dalek::SigningKey;

    let sk_owner = SigningKey::from_bytes(&[0x44u8; 32]);
    let pk_owner = hex::encode(sk_owner.verifying_key().to_bytes());
    let room_code = "UNBOUNDCLAIM2026";

    let reg = room::new_registry();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(listener, reg).await;
    });

    // Stranger occupies unbound room
    let (rs, mut ws) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut reader_s = BufReader::new(rs);
    write_json_line(
        &mut ws,
        &serde_json::json!({"type": "join_or_create_room", "code": room_code, "name": "Stranger"}),
    )
    .await;
    let joined_s = read_until_type(&mut reader_s, "joined_room").await;
    assert_eq!(joined_s["is_host"], true);

    // Owner tries to claim/bind occupied room -> rejected with ownership_mismatch
    let (ro, mut wo) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut reader_o = BufReader::new(ro);
    write_json_line(&mut wo, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_o = read_json_line(&mut reader_o).await;
    let pid_o = chal_o["peer_id"].as_str().unwrap().to_string();
    let sig_o = sign_relay_challenge(
        "claim_room_ownership",
        room_code,
        &pid_o,
        chal_o["nonce"].as_str().unwrap(),
        &sk_owner,
        None,
    );

    write_json_line(
        &mut wo,
        &serde_json::json!({
            "type": "claim_room_ownership",
            "code": room_code,
            "owner_pubkey": pk_owner,
            "auth_sig": sig_o,
        }),
    )
    .await;
    let err_claim = read_json_line(&mut reader_o).await;
    assert_eq!(err_claim["type"], "error");
    assert_eq!(err_claim["code"], "ownership_mismatch");

    // Joining with owner_pubkey while occupied is also rejected
    write_json_line(&mut wo, &serde_json::json!({"type": "request_challenge"})).await;
    let chal_o2 = read_json_line(&mut reader_o).await;
    let sig_o2 = sign_relay_challenge(
        "join_or_create_room",
        room_code,
        &pid_o,
        chal_o2["nonce"].as_str().unwrap(),
        &sk_owner,
        None,
    );
    write_json_line(
        &mut wo,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": room_code,
            "pubkey_hex": pk_owner,
            "owner_pubkey": pk_owner,
            "auth_sig": sig_o2,
        }),
    )
    .await;
    let err_join = read_json_line(&mut reader_o).await;
    assert_eq!(err_join["type"], "error");
    assert_eq!(err_join["code"], "ownership_mismatch");

    sig_handle.abort();
}

const TEST_TLS_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmzCCAUGgAwIBAgIUGORqfyHGVNcY3dQtGUZEJE3jdq4wCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyMjE1NDE1OVoYDzIxMjYxMTI4
MTU0MTU5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAT4OtmA+rB2FbGAiECHjNY6osiVUCsdaS0n7n+m3WLQzuBSfV3FXKhS
FVJIFsrdbbvoFrmAnGex5e37coraIcgYo28wbTAdBgNVHQ4EFgQUj9s19DWzcO2f
yMP8JoU9r+8VqckwHwYDVR0jBBgwFoAUj9s19DWzcO2fyMP8JoU9r+8VqckwDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDSAAwRQIhAJv/8lwGIBGdILuGpfcgZGpNaSgyhdhxPTHv3KJwCVc2AiBb
qwvIOmXH91Qzzf2JnObSJ2wZCqVjY94JDL4k6+RlAw==
-----END CERTIFICATE-----
";

const TEST_TLS_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgaRNgZ7THXJ9eN+jc
YAue/j940/uw5rPmCvURlaCJmp6hRANCAAT4OtmA+rB2FbGAiECHjNY6osiVUCsd
aS0n7n+m3WLQzuBSfV3FXKhSFVJIFsrdbbvoFrmAnGex5e37coraIcgY
-----END PRIVATE KEY-----
";

const TEST_TLS_CERT_SHA256_HEX: &str =
    "b22807d4115845b99c944f8dd2876709c13d322c38207312c2e38a3e2ca0238c";

#[tokio::test]
async fn tls_signaling_pinned_client_succeeds_and_wrong_pin_fails() {
    let dir = std::env::temp_dir().join(format!(
        "osf_relay_tls_test_{}_{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, TEST_TLS_CERT_PEM).unwrap();
    std::fs::write(&key_path, TEST_TLS_KEY_PEM).unwrap();

    let acceptor = signaling::load_tls_acceptor(&cert_path, &key_path)
        .expect("test TLS cert/key must load cleanly");

    let registry = room::new_registry();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener_with_store_and_tls(
            listener,
            registry,
            None,
            Some(acceptor),
        )
        .await;
    });

    // Matching leaf SHA-256 pin succeeds
    let pin_ok: [u8; 32] = hex::decode(TEST_TLS_CERT_SHA256_HEX)
        .unwrap()
        .try_into()
        .unwrap();
    let cfg_ok = osf_core::mqtt_crypto::build_rustls_client_config(Some(pin_ok)).unwrap();
    let connector_ok = tokio_rustls::TlsConnector::from(cfg_ok);
    let tcp_ok = TcpStream::connect(addr).await.unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut tls_ok = connector_ok
        .connect(server_name.clone(), tcp_ok)
        .await
        .expect("pinned TLS signaling handshake should succeed");
    tls_ok
        .write_all(b"{\"type\":\"create_room\"}\n")
        .await
        .unwrap();
    let mut reader = BufReader::new(tls_ok);
    let mut line = String::new();
    let n = timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    assert!(n > 0);
    let resp: Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(resp["type"], "room_created");

    // Wrong pin must be rejected
    let cfg_bad = osf_core::mqtt_crypto::build_rustls_client_config(Some([0xAAu8; 32])).unwrap();
    let connector_bad = tokio_rustls::TlsConnector::from(cfg_bad);
    let tcp_bad = TcpStream::connect(addr).await.unwrap();
    assert!(
        connector_bad.connect(server_name, tcp_bad).await.is_err(),
        "TLS client with wrong certificate pin must fail handshake"
    );

    sig_handle.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn unauthenticated_query_room_is_rate_limited_per_ip() {
    let registry = room::new_registry();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(listener, registry).await;
    });

    let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut reader = BufReader::new(r);

    for i in 0..5 {
        write_json_line(
            &mut w,
            &serde_json::json!({"type": "query_room", "code": "ABCDEF"}),
        )
        .await;
        let resp = read_json_line(&mut reader).await;
        assert_eq!(resp["type"], "room_status", "request {i} should succeed");
        assert_eq!(resp["exists"], false);
        assert_eq!(resp["member_count"], 0);
        assert_eq!(resp["members"].as_array().unwrap().len(), 0);
    }

    write_json_line(
        &mut w,
        &serde_json::json!({"type": "query_room", "code": "ABCDEF"}),
    )
    .await;
    let limited = read_json_line(&mut reader).await;
    assert_eq!(limited["type"], "error");
    assert!(
        limited["message"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("rate"),
        "6th query_room should be rate-limited, got: {limited}"
    );

    sig_handle.abort();
}

#[tokio::test]
async fn udp_relay_replay_hijack_and_forged_flood_isolation() {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_code = "REPLAYPROTECT2026";
    let (ra, mut wa) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_a = BufReader::new(ra);
    write_json_line(
        &mut wa,
        &serde_json::json!({"type": "join_or_create_room", "code": room_code}),
    )
    .await;
    let joined_a = read_until_type(&mut reader_a, "joined_room").await;
    let pid_a = joined_a["peer_id"].as_str().unwrap().to_string();
    let tok_a: [u8; 16] = hex::decode(joined_a["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let (rb, mut wb) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_b = BufReader::new(rb);
    write_json_line(
        &mut wb,
        &serde_json::json!({"type": "join_or_create_room", "code": room_code}),
    )
    .await;
    let joined_b = read_until_type(&mut reader_b, "joined_room").await;
    let pid_b = joined_b["peer_id"].as_str().unwrap().to_string();
    let tok_b: [u8; 16] = hex::decode(joined_b["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    let udp_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_a_new = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Register A (seq=1) and B (seq=1)
    udp_a
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 1, b"").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    udp_b
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_b, &tok_b, 1, b"").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    // A sends seq=5 and seq=4 (out-of-order within window on same bound socket) -> both accepted
    let pkt_a5 =
        udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 5, b"MSG_5").unwrap();
    let pkt_a4 =
        udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 4, b"MSG_4").unwrap();
    udp_a.send_to(&pkt_a5, relay_addr).await.unwrap();
    udp_a.send_to(&pkt_a4, relay_addr).await.unwrap();

    let mut buf = [0u8; 256];
    let (n1, _) = timeout(Duration::from_secs(2), udp_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..n1], b"MSG_5");
    let (n2, _) = timeout(Duration::from_secs(2), udp_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..n2], b"MSG_4");

    // Attacker replays captured pkt_a5 from a different UDP port -> dropped, cannot hijack udp_addr
    udp_attacker.send_to(&pkt_a5, relay_addr).await.unwrap();
    assert!(timeout(Duration::from_millis(100), udp_b.recv_from(&mut buf))
        .await
        .is_err());

    // Even a fresh-for-window out-of-order counter (seq=3) from a different port cannot migrate udp_addr
    let pkt_a3 =
        udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 3, b"STALE_MIGRATE").unwrap();
    udp_attacker.send_to(&pkt_a3, relay_addr).await.unwrap();
    assert!(timeout(Duration::from_millis(100), udp_b.recv_from(&mut buf))
        .await
        .is_err());

    // Verify B -> A still routes to original udp_a (not udp_attacker)
    udp_b
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_b, &tok_b, 2, b"TO_ORIG_A").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    let (na, _) = timeout(Duration::from_secs(2), udp_a.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..na], b"TO_ORIG_A");

    // Legitimate NAT rebind from udp_a_new with strictly higher counter (seq=6) succeeds
    udp_a_new
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 6, b"REBOUND").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    let (nb, _) = timeout(Duration::from_secs(2), udp_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..nb], b"REBOUND");
    udp_b
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_b, &tok_b, 3, b"TO_NEW_A").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    let (na2, _) = timeout(Duration::from_secs(2), udp_a_new.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..na2], b"TO_NEW_A");

    // Forged unauthenticated packet flood must NOT exhaust room_limits for legitimate A <-> B
    let forged =
        udp_relay::encode_relay_packet(room_code, &pid_a, &[0xABu8; 16], 100, b"FORGED").unwrap();
    for _ in 0..300 {
        let _ = udp_attacker.send_to(&forged, relay_addr).await;
    }
    tokio::time::sleep(Duration::from_millis(25)).await;
    udp_a_new
        .send_to(
            &udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 7, b"STILL_ALIVE").unwrap(),
            relay_addr,
        )
        .await
        .unwrap();
    let (n_ok, _) = timeout(Duration::from_secs(2), udp_b.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[8..n_ok], b"STILL_ALIVE");

    sig_handle.abort();
    udp_handle.abort();
}

#[tokio::test]
async fn idle_persisted_room_hidden_and_require_owner_pubkey_enforced() {
    use ed25519_dalek::SigningKey;

    let sk_owner = SigningKey::from_bytes(&[0x77u8; 32]);
    let pk_owner = hex::encode(sk_owner.verifying_key().to_bytes());
    let room_code = "IDLEPERSISTED2026";

    let reg = room::new_registry();
    {
        let mut g = reg.write().await;
        let mut r = room::Room::default();
        r.owner_pubkey = Some(pk_owner.clone());
        g.insert(room_code.to_string(), r);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener_with_options(
            listener,
            reg,
            None,
            None,
            signaling::SignalingOptions {
                require_owner_pubkey: true,
            },
        )
        .await;
    });

    let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut reader = BufReader::new(r);

    // Unjoined QueryRoom on idle persisted owner_pubkey room returns exists: false
    write_json_line(
        &mut w,
        &serde_json::json!({"type": "query_room", "code": room_code}),
    )
    .await;
    let status = read_json_line(&mut reader).await;
    assert_eq!(status["type"], "room_status");
    assert_eq!(status["exists"], false);
    assert_eq!(status["member_count"], 0);

    // create_room rejected under require_owner_pubkey
    write_json_line(&mut w, &serde_json::json!({"type": "create_room"})).await;
    let err_create = read_json_line(&mut reader).await;
    assert_eq!(err_create["type"], "error");

    // Unbound join_or_create_room rejected under require_owner_pubkey
    write_json_line(
        &mut w,
        &serde_json::json!({"type": "join_or_create_room", "code": "NEWUNBOUNDROOM26"}),
    )
    .await;
    let err_join = read_json_line(&mut reader).await;
    assert_eq!(err_join["type"], "error");

    // Bound join_or_create_room with valid owner signature succeeds
    write_json_line(&mut w, &serde_json::json!({"type": "request_challenge"})).await;
    let chal = read_json_line(&mut reader).await;
    let pid = chal["peer_id"].as_str().unwrap().to_string();
    let sig = sign_relay_challenge(
        "join_or_create_room",
        "NEWBOUNDROOM2026",
        &pid,
        chal["nonce"].as_str().unwrap(),
        &sk_owner,
        None,
    );
    write_json_line(
        &mut w,
        &serde_json::json!({
            "type": "join_or_create_room",
            "code": "NEWBOUNDROOM2026",
            "pubkey_hex": pk_owner,
            "owner_pubkey": pk_owner,
            "auth_sig": sig,
        }),
    )
    .await;
    let joined = read_until_type(&mut reader, "joined_room").await;
    assert_eq!(joined["is_host"], true);

    sig_handle.abort();
}

#[tokio::test]
async fn rejects_duplicate_udp_addr_oversized_payload_and_invalid_co_hosts() {
    let registry = room::new_registry();
    let sig_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = sig_listener.local_addr().unwrap();
    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_handle = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(sig_listener, reg_sig).await;
    });
    let reg_udp = registry.clone();
    let udp_handle = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, reg_udp).await;
    });

    let room_code = "HARDENEDRELAY26";
    // Peer A joins
    let (ra, mut wa) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_a = BufReader::new(ra);
    write_json_line(
        &mut wa,
        &serde_json::json!({"type": "join_or_create_room", "code": room_code, "name": "A"}),
    )
    .await;
    let joined_a = read_until_type(&mut reader_a, "joined_room").await;
    let pid_a = joined_a["peer_id"].as_str().unwrap().to_string();
    let tok_a: [u8; 16] = hex::decode(joined_a["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // Host rejects oversized / invalid co_hosts
    let too_many: Vec<String> = (0..=room::MAX_CO_HOSTS)
        .map(|i| format!("peer{i:04}"))
        .collect();
    write_json_line(
        &mut wa,
        &serde_json::json!({"type": "set_co_hosts", "co_hosts": too_many}),
    )
    .await;
    let err_co = read_until_type(&mut reader_a, "error").await;
    assert!(err_co["message"].as_str().unwrap().contains("co_hosts"));

    // Peer B joins
    let (rb, mut wb) = TcpStream::connect(signal_addr).await.unwrap().into_split();
    let mut reader_b = BufReader::new(rb);
    write_json_line(
        &mut wb,
        &serde_json::json!({"type": "join_or_create_room", "code": room_code, "name": "B"}),
    )
    .await;
    let joined_b = read_until_type(&mut reader_b, "joined_room").await;
    let pid_b = joined_b["peer_id"].as_str().unwrap().to_string();
    let tok_b: [u8; 16] = hex::decode(joined_b["udp_token"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();

    // Peer A binds shared_udp socket
    let shared_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let shared_addr = shared_udp.local_addr().unwrap();
    let bind_a = udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 1, b"").unwrap();
    shared_udp.send_to(&bind_a, relay_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    // Peer B attempts to bind the exact same udp_addr -> must be rejected
    let bind_b = udp_relay::encode_relay_packet(room_code, &pid_b, &tok_b, 1, b"").unwrap();
    shared_udp.send_to(&bind_b, relay_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    {
        let guard = registry.read().await;
        let r = guard.get(room_code).unwrap();
        assert_eq!(r.peers[&pid_a].udp_addr, Some(shared_addr));
        assert_eq!(r.peers[&pid_b].udp_addr, None);
    }

    // Peer B binds its own distinct UDP socket
    let udp_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bind_b2 = udp_relay::encode_relay_packet(room_code, &pid_b, &tok_b, 2, b"").unwrap();
    udp_b.send_to(&bind_b2, relay_addr).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;

    // Oversized UDP payload (> MAX_UDP_RELAY_PAYLOAD) must be dropped
    let big_payload = vec![0x5Au8; udp_relay::MAX_UDP_RELAY_PAYLOAD + 1];
    let big_pkt =
        udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 2, &big_payload).unwrap();
    shared_udp.send_to(&big_pkt, relay_addr).await.unwrap();
    let mut recv_buf = vec![0u8; 4096];
    let res = tokio::time::timeout(
        std::time::Duration::from_millis(120),
        udp_b.recv_from(&mut recv_buf),
    )
    .await;
    assert!(res.is_err(), "oversized payload must not be forwarded");

    // Normal payload still forwards
    let small_pkt = udp_relay::encode_relay_packet(room_code, &pid_a, &tok_a, 3, b"hello").unwrap();
    shared_udp.send_to(&small_pkt, relay_addr).await.unwrap();
    let (n, _) = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        udp_b.recv_from(&mut recv_buf),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&recv_buf[..n], format!("{pid_a}hello").as_bytes());

    sig_handle.abort();
    udp_handle.abort();
}
