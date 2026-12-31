use osf_relay::{room, signaling, udp_relay};
use osf_vlan::{
    parse_pubkey_hex, run_userspace_session_with_channels, run_userspace_transfer_listener,
    send_path_over_stream, NodeIdentity, RoomSecurityConfig, TransferDecision, VlanControlCommand,
    VlanEvent, VlanFilterConfig, VlanSessionConfig, VlanStats, VlanTransportMode,
    OSF_FILE_TRANSFER_PORT,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot};

fn temp_test_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "osf_e2e_userspace_{tag}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_local_relay() -> (
    std::net::SocketAddr,
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let registry = room::new_registry();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signal_addr = tcp_listener.local_addr().unwrap();

    let udp_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = udp_socket.local_addr().unwrap();

    let reg_sig = registry.clone();
    let sig_h = tokio::spawn(async move {
        let _ = signaling::serve_signaling_listener(tcp_listener, reg_sig).await;
    });
    let udp_h = tokio::spawn(async move {
        let _ = udp_relay::serve_udp_socket(udp_socket, registry).await;
    });

    (signal_addr, relay_addr, sig_h, udp_h)
}

#[tokio::test]
async fn e2e_userspace_file_and_folder_transfer_with_host_approval() {
    let dir = temp_test_dir("approval");
    let recv_dir = dir.join("received");
    std::fs::create_dir_all(&recv_dir).unwrap();

    let (signal_addr, relay_addr, sig_h, udp_h) = start_local_relay().await;
    let room_code = "NOTUNAPPROVAL2026".to_string();

    let host_id = NodeIdentity::generate();
    let peer_id = NodeIdentity::generate();
    let peer_pk = peer_id.public_key_bytes();

    // Host session (open room -> mandatory manual host approval)
    let mut cfg_h = VlanSessionConfig {
        room_code: room_code.clone(),
        signal_addr: Some(signal_addr),
        mqtt_signal: None,
        relay_addr: Some(relay_addr),
        stun_server: None,
        player_name: "HostNode".to_string(),
        transport_mode: VlanTransportMode::Auto,
        security: RoomSecurityConfig {
            identity_override: Some(host_id),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg_h.mtu = 1340;
    let filter_h = Arc::new(RwLock::new(VlanFilterConfig::default()));
    let stop_h = Arc::new(AtomicBool::new(false));
    let stats_h = Arc::new(VlanStats::default());
    let (ctrl_tx_h, ctrl_rx_h) = mpsc::unbounded_channel();
    let (ev_tx_h, mut ev_rx_h) = mpsc::unbounded_channel();
    let (net_tx_h, net_rx_h) = oneshot::channel();

    let h_sess = tokio::spawn(run_userspace_session_with_channels(
        cfg_h,
        filter_h,
        Arc::clone(&stop_h),
        Arc::clone(&stats_h),
        Some(ctrl_rx_h),
        Some(ev_tx_h),
        net_tx_h,
    ));
    let net_h = tokio::time::timeout(Duration::from_secs(5), net_rx_h)
        .await
        .expect("host net ready")
        .unwrap();

    // Wait briefly so Host registers as host on signaling first
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Peer session
    let mut cfg_p = VlanSessionConfig {
        room_code: room_code.clone(),
        signal_addr: Some(signal_addr),
        mqtt_signal: None,
        relay_addr: Some(relay_addr),
        stun_server: None,
        player_name: "LaptopPeer".to_string(),
        transport_mode: VlanTransportMode::Auto,
        security: RoomSecurityConfig {
            identity_override: Some(peer_id),
            ..Default::default()
        },
        ..Default::default()
    };
    cfg_p.mtu = 1340;
    let filter_p = Arc::new(RwLock::new(VlanFilterConfig::default()));
    let stop_p = Arc::new(AtomicBool::new(false));
    let stats_p = Arc::new(VlanStats::default());
    let (ev_tx_p, mut ev_rx_p) = mpsc::unbounded_channel();
    let (net_tx_p, net_rx_p) = oneshot::channel();

    let p_sess = tokio::spawn(run_userspace_session_with_channels(
        cfg_p,
        filter_p,
        Arc::clone(&stop_p),
        Arc::clone(&stats_p),
        None,
        Some(ev_tx_p),
        net_tx_p,
    ));
    let net_p = tokio::time::timeout(Duration::from_secs(5), net_rx_p)
        .await
        .expect("peer net ready")
        .unwrap();

    assert!(stats_h.userspace_only.load(Ordering::Relaxed));
    assert!(stats_p.userspace_only.load(Ordering::Relaxed));

    // Wait for Host to see pending approval request from LaptopPeer
    let pending = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = ev_rx_h.recv().await {
            if let VlanEvent::PeerPendingApproval(info) = ev {
                return info;
            }
        }
        panic!("host event channel closed before pending peer");
    })
    .await
    .expect("pending peer arrived");
    assert_eq!(parse_pubkey_hex(&pending.pubkey_hex).unwrap(), peer_pk);

    // Before approval: unapproved peer traffic cannot complete a userspace TCP handshake
    let pre_approval_attempt = tokio::time::timeout(
        Duration::from_millis(600),
        net_h.connect(net_p.local_ip(), OSF_FILE_TRANSFER_PORT),
    )
    .await;
    assert!(
        pre_approval_attempt.is_err() || pre_approval_attempt.unwrap().is_err(),
        "unapproved peer must not establish OSFT stream"
    );

    // Host approves Peer by Ed25519 key
    ctrl_tx_h
        .send(VlanControlCommand::ApprovePeer {
            pubkey: peer_pk,
            add_to_allowlist: false,
        })
        .unwrap();

    // Wait until BOTH sides complete E2EE PeerSessionEstablished
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = ev_rx_h.recv().await {
            if matches!(ev, VlanEvent::PeerSessionEstablished { .. }) {
                break;
            }
        }
    })
    .await
    .expect("host E2EE session established");

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = ev_rx_p.recv().await {
            if matches!(ev, VlanEvent::PeerSessionEstablished { .. }) {
                break;
            }
        }
    })
    .await
    .expect("peer E2EE session established");

    // Start Peer transfer listener auto-accepting incoming offers into recv_dir
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let recv_dir_c = recv_dir.clone();
    let listener_stop = Arc::new(AtomicBool::new(false));
    let p_listener = tokio::spawn(run_userspace_transfer_listener(
        Arc::clone(&net_p),
        Arc::clone(&listener_stop),
        move |req| {
            let save_path = if req.offer.is_folder {
                recv_dir_c.clone()
            } else {
                recv_dir_c.join(&req.offer.item_name)
            };
            let _ = req
                .decision_tx
                .send(TransferDecision::Accept { save_path });
        },
        |_prog| {},
        move |tid, res| {
            let _ = done_tx.send((tid, res));
        },
    ));

    // 1. Send a 2 MB binary file from Host -> Peer over NO-TUN userspace OSFE/OSFT
    let src_file = dir.join("payload_2mb.bin");
    let payload: Vec<u8> = (0usize..(2 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xff) as u8)
        .collect();
    std::fs::write(&src_file, &payload).unwrap();

    let stream = net_h
        .connect(net_p.local_ip(), OSF_FILE_TRANSFER_PORT)
        .await
        .expect("host connects over userspace smoltcp");
    let cancel = Arc::new(AtomicBool::new(false));
    let send_out = send_path_over_stream(
        stream,
        "tx-file-1".to_string(),
        "HostNode".to_string(),
        src_file,
        cancel,
        |_| {},
    )
    .await
    .expect("file transfer succeeds over userspace OSFE");

    let (rx_tid, rx_res) = tokio::time::timeout(Duration::from_secs(10), done_rx.recv())
        .await
        .expect("receiver completed within timeout")
        .expect("done channel open");
    assert_eq!(rx_tid, "tx-file-1");
    let rx_out = rx_res.expect("receiver verified SHA-256");
    assert_eq!(rx_out.overall_sha256_hex, send_out.overall_sha256_hex);
    assert_eq!(
        std::fs::read(recv_dir.join("payload_2mb.bin")).unwrap(),
        payload
    );

    // 2. Send a nested folder (including an empty subdirectory) from Host -> Peer
    let src_folder = dir.join("ModPack");
    std::fs::create_dir_all(src_folder.join("sub/nested")).unwrap();
    std::fs::create_dir_all(src_folder.join("empty_dir")).unwrap();
    let cfg_bytes = b"port=25565\nmax_players=8\n".to_vec();
    let blob_bytes = vec![0x5au8; 320 * 1024];
    std::fs::write(src_folder.join("config.ini"), &cfg_bytes).unwrap();
    std::fs::write(src_folder.join("sub/nested/assets.pak"), &blob_bytes).unwrap();

    let folder_stream = net_h
        .connect(net_p.local_ip(), OSF_FILE_TRANSFER_PORT)
        .await
        .expect("host connects second transfer over userspace smoltcp");
    let folder_out = send_path_over_stream(
        folder_stream,
        "tx-dir-2".to_string(),
        "HostNode".to_string(),
        src_folder,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .await
    .expect("folder transfer succeeds over userspace OSFE");

    let (rx_tid2, rx_res2) = tokio::time::timeout(Duration::from_secs(10), done_rx.recv())
        .await
        .expect("receiver folder completed within timeout")
        .expect("done channel open");
    assert_eq!(rx_tid2, "tx-dir-2");
    let rx_out2 = rx_res2.expect("receiver verified folder SHA-256");
    assert_eq!(rx_out2.overall_sha256_hex, folder_out.overall_sha256_hex);
    assert_eq!(
        std::fs::read(recv_dir.join("ModPack/config.ini")).unwrap(),
        cfg_bytes
    );
    assert_eq!(
        std::fs::read(recv_dir.join("ModPack/sub/nested/assets.pak")).unwrap(),
        blob_bytes
    );
    assert!(recv_dir.join("ModPack/empty_dir").is_dir());

    // Clean shutdown
    listener_stop.store(true, Ordering::Relaxed);
    stop_h.store(true, Ordering::Relaxed);
    stop_p.store(true, Ordering::Relaxed);
    tokio::time::timeout(Duration::from_secs(5), p_listener)
        .await
        .expect("listener stopped cleanly")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), h_sess)
        .await
        .expect("host session stopped cleanly")
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), p_sess)
        .await
        .expect("peer session stopped cleanly")
        .unwrap()
        .unwrap();

    sig_h.abort();
    udp_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn e2e_userspace_transfer_over_relay_only_mode() {
    let dir = temp_test_dir("relay_only");
    let recv_dir = dir.join("received");
    std::fs::create_dir_all(&recv_dir).unwrap();

    let (signal_addr, relay_addr, sig_h, udp_h) = start_local_relay().await;
    let room_code = "NOTUNRELAYONLY2026".to_string();

    let host_id = NodeIdentity::generate();
    let peer_id = NodeIdentity::generate();

    let make_cfg = |name: &str, id: NodeIdentity| VlanSessionConfig {
        room_code: room_code.clone(),
        signal_addr: Some(signal_addr),
        mqtt_signal: None,
        relay_addr: Some(relay_addr),
        stun_server: None,
        player_name: name.to_string(),
        mtu: 1340,
        transport_mode: VlanTransportMode::RelayOnly,
        security: RoomSecurityConfig {
            passphrase: Some("relay-only-secret-2026".to_string()),
            require_manual_approval: false,
            explicit_auto_approve_requested: true,
            identity_override: Some(id),
            ..Default::default()
        },
        ..Default::default()
    };

    let stop_h = Arc::new(AtomicBool::new(false));
    let stats_h = Arc::new(VlanStats::default());
    let (ev_tx_h, mut ev_rx_h) = mpsc::unbounded_channel();
    let (net_tx_h, net_rx_h) = oneshot::channel();
    let h_sess = tokio::spawn(run_userspace_session_with_channels(
        make_cfg("RelayHost", host_id),
        Arc::new(RwLock::new(VlanFilterConfig::default())),
        Arc::clone(&stop_h),
        Arc::clone(&stats_h),
        None,
        Some(ev_tx_h),
        net_tx_h,
    ));
    let net_h = tokio::time::timeout(Duration::from_secs(5), net_rx_h)
        .await
        .expect("host ready")
        .unwrap();

    tokio::time::sleep(Duration::from_millis(80)).await;

    let stop_p = Arc::new(AtomicBool::new(false));
    let stats_p = Arc::new(VlanStats::default());
    let (ev_tx_p, mut ev_rx_p) = mpsc::unbounded_channel();
    let (net_tx_p, net_rx_p) = oneshot::channel();
    let p_sess = tokio::spawn(run_userspace_session_with_channels(
        make_cfg("RelayPeer", peer_id),
        Arc::new(RwLock::new(VlanFilterConfig::default())),
        Arc::clone(&stop_p),
        Arc::clone(&stats_p),
        None,
        Some(ev_tx_p),
        net_tx_p,
    ));
    let net_p = tokio::time::timeout(Duration::from_secs(5), net_rx_p)
        .await
        .expect("peer ready")
        .unwrap();

    for ev_rx in [&mut ev_rx_h, &mut ev_rx_p] {
        tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(ev) = ev_rx.recv().await {
                if matches!(ev, VlanEvent::PeerSessionEstablished { .. }) {
                    break;
                }
            }
        })
        .await
        .expect("relay-only E2EE session established");
    }

    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let recv_dir_c = recv_dir.clone();
    let listener_stop = Arc::new(AtomicBool::new(false));
    let p_listener = tokio::spawn(run_userspace_transfer_listener(
        Arc::clone(&net_p),
        Arc::clone(&listener_stop),
        move |req| {
            let save_path = recv_dir_c.join(&req.offer.item_name);
            let _ = req
                .decision_tx
                .send(TransferDecision::Accept { save_path });
        },
        |_| {},
        move |tid, res| {
            let _ = done_tx.send((tid, res));
        },
    ));

    let src_file = dir.join("relay_blob.bin");
    let data = vec![0xa5u8; 512 * 1024];
    std::fs::write(&src_file, &data).unwrap();

    let stream = net_h
        .connect(net_p.local_ip(), OSF_FILE_TRANSFER_PORT)
        .await
        .expect("connects over RelayOnly userspace stack");
    let out = send_path_over_stream(
        stream,
        "tx-relay-1".to_string(),
        "RelayHost".to_string(),
        src_file,
        Arc::new(AtomicBool::new(false)),
        |_| {},
    )
    .await
    .expect("relay transfer succeeds");

    let (tid, res) = tokio::time::timeout(Duration::from_secs(10), done_rx.recv())
        .await
        .expect("receiver finished")
        .unwrap();
    assert_eq!(tid, "tx-relay-1");
    assert_eq!(res.unwrap().overall_sha256_hex, out.overall_sha256_hex);
    assert_eq!(std::fs::read(recv_dir.join("relay_blob.bin")).unwrap(), data);
    assert!(stats_h.relay_tx_packets.load(Ordering::Relaxed) > 0);
    assert_eq!(stats_h.direct_tx_packets.load(Ordering::Relaxed), 0);

    listener_stop.store(true, Ordering::Relaxed);
    stop_h.store(true, Ordering::Relaxed);
    stop_p.store(true, Ordering::Relaxed);
    let _ = tokio::time::timeout(Duration::from_secs(5), p_listener).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), h_sess).await;
    let _ = tokio::time::timeout(Duration::from_secs(5), p_sess).await;

    sig_h.abort();
    udp_h.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
