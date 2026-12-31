//! Pure-Rust userspace Layer-3/4 Host-to-LAN bridge proxy (`smoltcp` TCP + Tokio UDP NAT).
//!
//! Zero OS IP forwarding, zero `iptables`/`nftables`/WinNAT setup, and works identically on
//! Windows and Linux (including bridging SMB `:445` without colliding with Windows `srv2.sys`
//! and bridging `127.0.0.1:<port>` localhost-only services via mapped virtual ports).

use crate::bridge::LanBridgeConfig;
use crate::packet::{build_ipv4_udp_packet, parse_ipv4, Ipv4PacketInfo, TransportProto};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, CongestionControl, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

pub const MAX_BRIDGE_TCP_CONNS: usize = 64;
pub const MAX_BRIDGE_TCP_PER_PEER: usize = 16;
pub const BRIDGE_TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const BRIDGE_TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const BRIDGE_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const BRIDGE_SOCKET_BUF_SIZE: usize = 64 * 1024;
const BRIDGE_PIPE_BUF_SIZE: usize = 32 * 1024;

pub const MAX_BRIDGE_UDP_SESSIONS: usize = 128;
pub const MAX_BRIDGE_UDP_PER_PEER: usize = 32;
pub const BRIDGE_UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct BridgeIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl BridgeIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct BridgeRxToken(Vec<u8>);

impl phy::RxToken for BridgeRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct BridgeTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> phy::TxToken for BridgeTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for BridgeIpDevice {
    type RxToken<'a>
        = BridgeRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = BridgeTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((BridgeRxToken(pkt), BridgeTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(BridgeTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

type TcpTuple = (Ipv4Addr, u16, Ipv4Addr, u16);

const BRIDGE_DATA_CHANNEL_CAPACITY: usize = 1024;
const BRIDGE_CTRL_CHANNEL_CAPACITY: usize = 64;

enum BridgeCtrlCmd {
    UpdateConfig(LanBridgeConfig),
    RemovePeer(String),
}

enum TcpBridgeCmd {
    Packet {
        peer_id: String,
        peer_pubkey: [u8; 32],
        tuple: TcpTuple,
        is_syn: bool,
        lan_ip: Ipv4Addr,
        lan_port: u16,
        rule_index: usize,
        pkt: Vec<u8>,
    },
}

struct TcpBridgeConn {
    handle: SocketHandle,
    peer_id: String,
    peer_pubkey: [u8; 32],
    lan_ip: Ipv4Addr,
    lan_port: u16,
    rule_index: usize,
    created_at: Instant,
    last_active: Instant,
    backend_started: bool,
    to_lan_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_lan_rx: Option<mpsc::Receiver<Vec<u8>>>,
    pending_to_vlan: Option<(Vec<u8>, usize)>,
    lan_closed: bool,
    lan_eof_sent: bool,
    lan_abort: Arc<AtomicBool>,
    lan_connect_failed: Arc<AtomicBool>,
    any_bytes_forwarded: bool,
}

type UdpNatKey = (String, Ipv4Addr, u16, Ipv4Addr, u16);

struct UdpNatEntry {
    peer_pubkey: [u8; 32],
    lan_ip: Ipv4Addr,
    lan_port: u16,
    rule_index: usize,
    socket: Arc<UdpSocket>,
    last_active: Arc<RwLock<Instant>>,
    abort: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

enum UdpBridgeCmd {
    Datagram {
        peer_id: String,
        peer_pubkey: [u8; 32],
        peer_ip: Ipv4Addr,
        peer_port: u16,
        virtual_dst_ip: Ipv4Addr,
        virtual_dst_port: u16,
        lan_ip: Ipv4Addr,
        lan_port: u16,
        rule_index: usize,
        payload: Vec<u8>,
    },
}

/// Thread-safe handle to the userspace Host-to-LAN bridge proxy engine.
pub struct BridgeProxyHandle {
    local_ip: Ipv4Addr,
    config: Arc<RwLock<LanBridgeConfig>>,
    tcp_tx: mpsc::Sender<TcpBridgeCmd>,
    tcp_ctrl_tx: mpsc::Sender<BridgeCtrlCmd>,
    udp_tx: mpsc::Sender<UdpBridgeCmd>,
    udp_ctrl_tx: mpsc::Sender<BridgeCtrlCmd>,
    active_conns: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    tcp_thread: Option<std::thread::JoinHandle<()>>,
    udp_task: Option<tokio::task::JoinHandle<()>>,
}

impl BridgeProxyHandle {
    /// Starts the userspace TCP (`smoltcp`) and UDP NAT bridge proxy.
    ///
    /// Outbound reply IPv4 packets are sent on `reply_tx` as `(target_peer_id, ipv4_packet)`.
    pub fn start(
        local_ip: Ipv4Addr,
        mtu: u16,
        initial_cfg: LanBridgeConfig,
        reply_tx: mpsc::Sender<(String, Vec<u8>)>,
        rt_handle: tokio::runtime::Handle,
        stop: Arc<AtomicBool>,
        session_stop: Arc<AtomicBool>,
    ) -> anyhow::Result<Self> {
        Self::start_with_handshake_timeout(
            local_ip,
            mtu,
            initial_cfg,
            reply_tx,
            rt_handle,
            stop,
            session_stop,
            BRIDGE_TCP_HANDSHAKE_TIMEOUT,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_handshake_timeout(
        local_ip: Ipv4Addr,
        mtu: u16,
        initial_cfg: LanBridgeConfig,
        reply_tx: mpsc::Sender<(String, Vec<u8>)>,
        rt_handle: tokio::runtime::Handle,
        stop: Arc<AtomicBool>,
        session_stop: Arc<AtomicBool>,
        handshake_timeout: Duration,
    ) -> anyhow::Result<Self> {
        let config = Arc::new(RwLock::new(initial_cfg.clone()));
        let active_conns = Arc::new(AtomicU64::new(0));
        let (tcp_tx, tcp_rx) = mpsc::channel(BRIDGE_DATA_CHANNEL_CAPACITY);
        let (tcp_ctrl_tx, tcp_ctrl_rx) = mpsc::channel(BRIDGE_CTRL_CHANNEL_CAPACITY);
        let (udp_tx, udp_rx) = mpsc::channel(BRIDGE_DATA_CHANNEL_CAPACITY);
        let (udp_ctrl_tx, udp_ctrl_rx) = mpsc::channel(BRIDGE_CTRL_CHANNEL_CAPACITY);

        let tcp_reply = reply_tx.clone();
        let tcp_rt = rt_handle.clone();
        let tcp_stop = Arc::clone(&stop);
        let tcp_sstop = Arc::clone(&session_stop);
        let tcp_active = Arc::clone(&active_conns);
        let tcp_init_cfg = initial_cfg.clone();

        let tcp_thread = std::thread::Builder::new()
            .name("osf-vlan-bridge".to_string())
            .spawn(move || {
                run_bridge_tcp_thread(
                    local_ip,
                    mtu,
                    tcp_init_cfg,
                    tcp_ctrl_rx,
                    tcp_rx,
                    tcp_reply,
                    tcp_rt,
                    tcp_stop,
                    tcp_sstop,
                    tcp_active,
                    handshake_timeout,
                );
            })
            .map_err(|e| anyhow::anyhow!("failed to spawn osf-vlan-bridge thread: {e}"))?;

        let udp_stop = Arc::clone(&stop);
        let udp_sstop = Arc::clone(&session_stop);
        let udp_active = Arc::clone(&active_conns);
        let udp_task = rt_handle.spawn(run_bridge_udp_task(
            initial_cfg,
            udp_ctrl_rx,
            udp_rx,
            reply_tx,
            udp_stop,
            udp_sstop,
            udp_active,
        ));

        Ok(Self {
            local_ip,
            config,
            tcp_tx,
            tcp_ctrl_tx,
            udp_tx,
            udp_ctrl_tx,
            active_conns,
            stop,
            tcp_thread: Some(tcp_thread),
            udp_task: Some(udp_task),
        })
    }

    pub fn active_conns(&self) -> u64 {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn update_config(&self, next_cfg: LanBridgeConfig) {
        *self.config.write().unwrap() = next_cfg.clone();
        let _ = self
            .tcp_ctrl_tx
            .try_send(BridgeCtrlCmd::UpdateConfig(next_cfg.clone()));
        let _ = self
            .udp_ctrl_tx
            .try_send(BridgeCtrlCmd::UpdateConfig(next_cfg));
    }

    pub fn remove_peer(&self, peer_id: &str) {
        let _ = self
            .tcp_ctrl_tx
            .try_send(BridgeCtrlCmd::RemovePeer(peer_id.to_string()));
        let _ = self
            .udp_ctrl_tx
            .try_send(BridgeCtrlCmd::RemovePeer(peer_id.to_string()));
    }

    /// Inspects an authenticated inbound IPv4 packet. If it matches an active bridge rule,
    /// hands it off to the TCP/UDP bridge engine and returns `true` (skipping host TUN write).
    pub fn handle_inbound_packet(
        &self,
        peer_id: &str,
        sender_pubkey: &[u8; 32],
        pkt: &[u8],
        info: &Ipv4PacketInfo,
    ) -> bool {
        let matched = {
            let cfg = self.config.read().unwrap();
            cfg.resolve_inbound(self.local_ip, info, sender_pubkey)
        };
        let Some(m) = matched else {
            return false;
        };
        if pkt.len() < 20 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return false;
        }
        let (Some(sp), Some(dp)) = (info.src_port, info.dst_port) else {
            return false;
        };

        match info.proto {
            TransportProto::Tcp => {
                if total_len < ihl + 14 {
                    return false;
                }
                let flags = pkt[ihl + 13];
                let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
                let _ = self.tcp_tx.try_send(TcpBridgeCmd::Packet {
                    peer_id: peer_id.to_string(),
                    peer_pubkey: *sender_pubkey,
                    tuple: (info.src_ip, sp, info.dst_ip, dp),
                    is_syn,
                    lan_ip: m.lan_ip,
                    lan_port: m.lan_port,
                    rule_index: m.rule_index,
                    pkt: pkt[..total_len].to_vec(),
                });
                true
            }
            TransportProto::Udp => {
                if total_len < ihl + 8 {
                    return false;
                }
                let payload = pkt[ihl + 8..total_len].to_vec();
                let _ = self.udp_tx.try_send(UdpBridgeCmd::Datagram {
                    peer_id: peer_id.to_string(),
                    peer_pubkey: *sender_pubkey,
                    peer_ip: info.src_ip,
                    peer_port: sp,
                    virtual_dst_ip: info.dst_ip,
                    virtual_dst_port: dp,
                    lan_ip: m.lan_ip,
                    lan_port: m.lan_port,
                    rule_index: m.rule_index,
                    payload,
                });
                true
            }
            _ => false,
        }
    }
}

impl Drop for BridgeProxyHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.udp_task.take() {
            t.abort();
        }
        if let Some(h) = self.tcp_thread.take() {
            let _ = h.join();
        }
    }
}

fn create_bridge_tcp_socket() -> tcp::Socket<'static> {
    let rx = tcp::SocketBuffer::new(vec![0u8; BRIDGE_SOCKET_BUF_SIZE]);
    let tx = tcp::SocketBuffer::new(vec![0u8; BRIDGE_SOCKET_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx, tx);
    sock.set_nagle_enabled(false);
    sock.set_congestion_control(CongestionControl::Cubic);
    sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
    sock
}

#[allow(clippy::too_many_arguments)]
fn run_bridge_tcp_thread(
    local_ip: Ipv4Addr,
    mtu: u16,
    _initial_cfg: LanBridgeConfig,
    mut ctrl_rx: mpsc::Receiver<BridgeCtrlCmd>,
    mut cmd_rx: mpsc::Receiver<TcpBridgeCmd>,
    reply_tx: mpsc::Sender<(String, Vec<u8>)>,
    rt_handle: tokio::runtime::Handle,
    stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicU64>,
    handshake_timeout: Duration,
) {
    let started_at = Instant::now();
    let to_smol_instant = |now: Instant| -> SmolInstant {
        let micros = now.saturating_duration_since(started_at).as_micros() as i64;
        SmolInstant::from_micros(micros)
    };

    let mut device = BridgeIpDevice::new(mtu.max(576) as usize);
    let mut iface_cfg = Config::new(HardwareAddress::Ip);
    iface_cfg.random_seed = {
        use rand::RngCore;
        rand::rngs::OsRng.next_u64()
    };
    let mut iface = Interface::new(iface_cfg, &mut device, to_smol_instant(Instant::now()));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_ip), 24));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(local_ip);

    let mut sockets = SocketSet::new(vec![]);
    let mut conns: HashMap<TcpTuple, TcpBridgeConn> = HashMap::new();
    let mut scratch = vec![0u8; BRIDGE_PIPE_BUF_SIZE];

    while !stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::SeqCst) {
        let now = Instant::now();
        let mut did_work = false;

        while let Ok(ctrl) = ctrl_rx.try_recv() {
            did_work = true;
            match ctrl {
                BridgeCtrlCmd::UpdateConfig(next_cfg) => {
                    let mut remove_keys = Vec::new();
                    for (tuple, conn) in &conns {
                        if !next_cfg.is_session_allowed(
                            conn.rule_index,
                            conn.lan_ip,
                            conn.lan_port,
                            TransportProto::Tcp,
                            &conn.peer_pubkey,
                        ) {
                            remove_keys.push(*tuple);
                        }
                    }
                    for k in remove_keys {
                        if let Some(c) = conns.remove(&k) {
                            c.lan_abort.store(true, Ordering::Release);
                            sockets.get_mut::<tcp::Socket>(c.handle).abort();
                            sockets.remove(c.handle);
                            active_conns.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                }
                BridgeCtrlCmd::RemovePeer(pid) => {
                    let remove_keys: Vec<TcpTuple> = conns
                        .iter()
                        .filter(|(_, c)| c.peer_id == pid)
                        .map(|(k, _)| *k)
                        .collect();
                    for k in remove_keys {
                        if let Some(c) = conns.remove(&k) {
                            c.lan_abort.store(true, Ordering::Release);
                            sockets.get_mut::<tcp::Socket>(c.handle).abort();
                            sockets.remove(c.handle);
                            active_conns.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }

        while let Ok(cmd) = cmd_rx.try_recv() {
            did_work = true;
            match cmd {
                TcpBridgeCmd::Packet {
                    peer_id,
                    peer_pubkey,
                    tuple,
                    is_syn,
                    lan_ip,
                    lan_port,
                    rule_index,
                    pkt,
                } => {
                    if let Some(existing) = conns.get_mut(&tuple) {
                        if existing.backend_started {
                            existing.last_active = now;
                        }
                        device.rx_queue.push_back(pkt);
                        let _ = iface.poll(to_smol_instant(now), &mut device, &mut sockets);
                        continue;
                    }
                    if !is_syn {
                        continue;
                    }
                    if conns.len() >= MAX_BRIDGE_TCP_CONNS {
                        continue;
                    }
                    let peer_count = conns.values().filter(|c| c.peer_id == peer_id).count();
                    if peer_count >= MAX_BRIDGE_TCP_PER_PEER {
                        continue;
                    }
                    let mut sock = create_bridge_tcp_socket();
                    let listen_ep = IpListenEndpoint {
                        addr: Some(IpAddress::Ipv4(tuple.2)),
                        port: tuple.3,
                    };
                    if sock.listen(listen_ep).is_err() {
                        continue;
                    }
                    let handle = sockets.add(sock);
                    device.rx_queue.push_back(pkt);
                    // Poll immediately so this exact socket claims the 4-tuple SYN before the next packet.
                    let _ = iface.poll(to_smol_instant(now), &mut device, &mut sockets);
                    let state = sockets.get::<tcp::Socket>(handle).state();
                    if matches!(state, TcpState::Closed | TcpState::Listen) {
                        sockets.remove(handle);
                        continue;
                    }
                    conns.insert(
                        tuple,
                        TcpBridgeConn {
                            handle,
                            peer_id,
                            peer_pubkey,
                            lan_ip,
                            lan_port,
                            rule_index,
                            created_at: now,
                            last_active: now,
                            backend_started: false,
                            to_lan_tx: None,
                            from_lan_rx: None,
                            pending_to_vlan: None,
                            lan_closed: false,
                            lan_eof_sent: false,
                            lan_abort: Arc::new(AtomicBool::new(false)),
                            lan_connect_failed: Arc::new(AtomicBool::new(false)),
                            any_bytes_forwarded: false,
                        },
                    );
                    active_conns.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        let _ = iface.poll(to_smol_instant(now), &mut device, &mut sockets);

        // Drain outbound IPv4 packets from smoltcp and route them back to the owning peer.
        while let Some(out_pkt) = device.tx_queue.pop_front() {
            did_work = true;
            if let Some(info) = parse_ipv4(&out_pkt) {
                if let (Some(sp), Some(dp)) = (info.src_port, info.dst_port) {
                    let rev_tuple = (info.dst_ip, dp, info.src_ip, sp);
                    if let Some(conn) = conns.get(&rev_tuple) {
                        let _ = reply_tx.try_send((conn.peer_id.clone(), out_pkt));
                    }
                }
            }
        }

        let mut finished = Vec::new();
        for (tuple, conn) in conns.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(conn.handle);
            let state = sock.state();

            if !conn.backend_started && state == TcpState::Established {
                conn.backend_started = true;
                conn.last_active = now;
                let (to_lan_tx, mut to_lan_rx) = mpsc::channel::<Vec<u8>>(32);
                let (from_lan_tx, from_lan_rx) = mpsc::channel::<Vec<u8>>(32);
                conn.to_lan_tx = Some(to_lan_tx);
                conn.from_lan_rx = Some(from_lan_rx);
                let target = SocketAddrV4::new(conn.lan_ip, conn.lan_port);
                let abort = Arc::clone(&conn.lan_abort);
                let connect_failed = Arc::clone(&conn.lan_connect_failed);
                rt_handle.spawn(async move {
                    let connect_res =
                        tokio::time::timeout(BRIDGE_TCP_CONNECT_TIMEOUT, TcpStream::connect(target))
                            .await;
                    let Ok(Ok(stream)) = connect_res else {
                        connect_failed.store(true, Ordering::Release);
                        return;
                    };
                    let _ = stream.set_nodelay(true);
                    let (mut rd, mut wr) = stream.into_split();
                    let abort_r = Arc::clone(&abort);
                    let reader = tokio::spawn(async move {
                        let mut buf = vec![0u8; BRIDGE_PIPE_BUF_SIZE];
                        loop {
                            if abort_r.load(Ordering::Acquire) {
                                break;
                            }
                            match rd.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if from_lan_tx.send(buf[..n].to_vec()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    let abort_w = Arc::clone(&abort);
                    let writer = tokio::spawn(async move {
                        while let Some(chunk) = to_lan_rx.recv().await {
                            if abort_w.load(Ordering::Acquire) {
                                break;
                            }
                            if wr.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = wr.shutdown().await;
                    });
                    let _ = tokio::join!(reader, writer);
                });
            }

            if sock.can_recv() {
                let mut lan_tx_closed = false;
                if let Some(ref tx) = conn.to_lan_tx {
                    match tx.try_reserve() {
                        Ok(permit) => {
                            if let Ok(n) = sock.recv_slice(&mut scratch) {
                                if n > 0 {
                                    conn.last_active = now;
                                    conn.any_bytes_forwarded = true;
                                    did_work = true;
                                    permit.send(scratch[..n].to_vec());
                                }
                            }
                        }
                        Err(mpsc::error::TrySendError::Full(())) => {
                            // Leave bytes in smoltcp RX buffer so TCP window backpressures sender.
                        }
                        Err(mpsc::error::TrySendError::Closed(())) => {
                            lan_tx_closed = true;
                        }
                    }
                }
                if lan_tx_closed {
                    conn.to_lan_tx = None;
                    sock.abort();
                    finished.push(*tuple);
                    continue;
                }
            } else if matches!(state, TcpState::CloseWait) {
                conn.to_lan_tx = None;
            }

            if sock.can_send() {
                if let Some((ref data, ref mut offset)) = conn.pending_to_vlan {
                    while *offset < data.len() {
                        match sock.send_slice(&data[*offset..]) {
                            Ok(sent) if sent > 0 => {
                                *offset += sent;
                                conn.last_active = now;
                                conn.any_bytes_forwarded = true;
                                did_work = true;
                            }
                            _ => break,
                        }
                    }
                    if *offset >= data.len() {
                        conn.pending_to_vlan = None;
                    }
                }

                while conn.pending_to_vlan.is_none() && !conn.lan_closed && sock.can_send() {
                    let Some(ref mut rx) = conn.from_lan_rx else {
                        break;
                    };
                    match rx.try_recv() {
                        Ok(data) => {
                            conn.last_active = now;
                            conn.any_bytes_forwarded = true;
                            did_work = true;
                            let mut offset = 0;
                            while offset < data.len() {
                                match sock.send_slice(&data[offset..]) {
                                    Ok(sent) if sent > 0 => offset += sent,
                                    _ => break,
                                }
                            }
                            if offset < data.len() {
                                conn.pending_to_vlan = Some((data, offset));
                                break;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            conn.lan_closed = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
            }
            if conn.lan_connect_failed.load(Ordering::Acquire) && !conn.any_bytes_forwarded {
                did_work = true;
                sock.abort();
                finished.push(*tuple);
                continue;
            }
            if conn.lan_closed
                && conn.pending_to_vlan.is_none()
                && !conn.lan_eof_sent
                && matches!(state, TcpState::Established | TcpState::CloseWait)
            {
                conn.lan_eof_sent = true;
                sock.close();
            }

            let handshake_expired = !conn.backend_started
                && now.saturating_duration_since(conn.created_at) > handshake_timeout;
            let idle_expired =
                now.saturating_duration_since(conn.last_active) > BRIDGE_TCP_IDLE_TIMEOUT;
            if state == TcpState::Closed || handshake_expired || idle_expired {
                finished.push(*tuple);
            }
        }

        if !finished.is_empty() {
            did_work = true;
            for k in finished {
                if let Some(c) = conns.remove(&k) {
                    c.lan_abort.store(true, Ordering::Release);
                    sockets.get_mut::<tcp::Socket>(c.handle).abort();
                    sockets.remove(c.handle);
                    active_conns.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }

        // Flush any FIN/ACK/RST generated above right away.
        let _ = iface.poll(to_smol_instant(Instant::now()), &mut device, &mut sockets);
        while let Some(out_pkt) = device.tx_queue.pop_front() {
            if let Some(info) = parse_ipv4(&out_pkt) {
                if let (Some(sp), Some(dp)) = (info.src_port, info.dst_port) {
                    let rev_tuple = (info.dst_ip, dp, info.src_ip, sp);
                    if let Some(conn) = conns.get(&rev_tuple) {
                        let _ = reply_tx.try_send((conn.peer_id.clone(), out_pkt));
                    }
                }
            }
        }

        if !did_work {
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    for (_, c) in conns.drain() {
        c.lan_abort.store(true, Ordering::Release);
        active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn run_bridge_udp_task(
    _initial_cfg: LanBridgeConfig,
    mut ctrl_rx: mpsc::Receiver<BridgeCtrlCmd>,
    mut cmd_rx: mpsc::Receiver<UdpBridgeCmd>,
    reply_tx: mpsc::Sender<(String, Vec<u8>)>,
    stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
    active_conns: Arc<AtomicU64>,
) {
    let mut sessions: HashMap<UdpNatKey, UdpNatEntry> = HashMap::new();
    let mut reap_tick = tokio::time::interval(Duration::from_secs(10));

    while !stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::SeqCst) {
        tokio::select! {
            biased;
            ctrl_opt = ctrl_rx.recv() => {
                let Some(ctrl) = ctrl_opt else {
                    break;
                };
                match ctrl {
                    BridgeCtrlCmd::UpdateConfig(next_cfg) => {
                        let drop_keys: Vec<UdpNatKey> = sessions
                            .iter()
                            .filter(|(_, e)| {
                                !next_cfg.is_session_allowed(
                                    e.rule_index,
                                    e.lan_ip,
                                    e.lan_port,
                                    TransportProto::Udp,
                                    &e.peer_pubkey,
                                )
                            })
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in drop_keys {
                            if let Some(e) = sessions.remove(&k) {
                                e.abort.store(true, Ordering::Release);
                                e.task.abort();
                                active_conns.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                    }
                    BridgeCtrlCmd::RemovePeer(pid) => {
                        let drop_keys: Vec<UdpNatKey> = sessions
                            .iter()
                            .filter(|(k, _)| k.0 == pid)
                            .map(|(k, _)| k.clone())
                            .collect();
                        for k in drop_keys {
                            if let Some(e) = sessions.remove(&k) {
                                e.abort.store(true, Ordering::Release);
                                e.task.abort();
                                active_conns.fetch_sub(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            }
            _ = reap_tick.tick() => {
                let now = Instant::now();
                let expired: Vec<UdpNatKey> = sessions
                    .iter()
                    .filter(|(_, e)| {
                        e.abort.load(Ordering::Acquire)
                            || now.saturating_duration_since(*e.last_active.read().unwrap())
                                > BRIDGE_UDP_IDLE_TIMEOUT
                    })
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in expired {
                    if let Some(e) = sessions.remove(&k) {
                        e.abort.store(true, Ordering::Release);
                        e.task.abort();
                        active_conns.fetch_sub(1, Ordering::Relaxed);
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    break;
                };
                match cmd {
                    UdpBridgeCmd::Datagram {
                        peer_id,
                        peer_pubkey,
                        peer_ip,
                        peer_port,
                        virtual_dst_ip,
                        virtual_dst_port,
                        lan_ip,
                        lan_port,
                        rule_index,
                        payload,
                    } => {
                        let key = (peer_id.clone(), peer_ip, peer_port, virtual_dst_ip, virtual_dst_port);
                        if let Some(entry) = sessions.get(&key) {
                            *entry.last_active.write().unwrap() = Instant::now();
                            let _ = entry.socket.send(&payload).await;
                            continue;
                        }
                        if sessions.len() >= MAX_BRIDGE_UDP_SESSIONS {
                            continue;
                        }
                        let peer_count = sessions.keys().filter(|k| k.0 == peer_id).count();
                        if peer_count >= MAX_BRIDGE_UDP_PER_PEER {
                            continue;
                        }
                        let bind_ip = if lan_ip.is_loopback() {
                            Ipv4Addr::LOCALHOST
                        } else {
                            Ipv4Addr::UNSPECIFIED
                        };
                        let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0)).await else {
                            continue;
                        };
                        if sock.connect(SocketAddrV4::new(lan_ip, lan_port)).await.is_err() {
                            continue;
                        }
                        let sock = Arc::new(sock);
                        let _ = sock.send(&payload).await;
                        let last_active = Arc::new(RwLock::new(Instant::now()));
                        let abort = Arc::new(AtomicBool::new(false));
                        let sock_r = Arc::clone(&sock);
                        let la_r = Arc::clone(&last_active);
                        let abort_r = Arc::clone(&abort);
                        let tx_r = reply_tx.clone();
                        let pid_r = peer_id.clone();
                        let task = tokio::spawn(async move {
                            let mut buf = vec![0u8; 2048];
                            while !abort_r.load(Ordering::Acquire) {
                                match tokio::time::timeout(BRIDGE_UDP_IDLE_TIMEOUT, sock_r.recv(&mut buf)).await {
                                    Ok(Ok(n)) if n > 0 => {
                                        *la_r.write().unwrap() = Instant::now();
                                        let pkt = build_ipv4_udp_packet(
                                            virtual_dst_ip,
                                            peer_ip,
                                            virtual_dst_port,
                                            peer_port,
                                            &buf[..n],
                                        );
                                        if tx_r.send((pid_r.clone(), pkt)).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            abort_r.store(true, Ordering::Release);
                        });
                        sessions.insert(
                            key,
                            UdpNatEntry {
                                peer_pubkey,
                                lan_ip,
                                lan_port,
                                rule_index,
                                socket: sock,
                                last_active,
                                abort,
                                task,
                            },
                        );
                        active_conns.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    for (_, e) in sessions.drain() {
        e.abort.store(true, Ordering::Release);
        e.task.abort();
        active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::{BridgePeerAccess, Ipv4Cidr, LanBridgeRule};
    use crate::presets::{PortRange, RuleProtocol};

    #[tokio::test]
    async fn udp_bridge_forwards_mapped_localhost_and_tears_down_on_disable() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok((n, src)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], src).await;
            }
        });

        let local_ip = Ipv4Addr::new(10, 66, 0, 10);
        let peer_ip = Ipv4Addr::new(10, 66, 0, 25);
        let peer_pk = [0x42u8; 32];
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "Local UDP Echo".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Udp,
                port_range: PortRange::single(echo_port),
                virtual_port: Some(15555),
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        let (reply_tx, mut reply_rx) = mpsc::channel(16);
        let stop = Arc::new(AtomicBool::new(false));
        let sstop = Arc::new(AtomicBool::new(false));
        let handle = BridgeProxyHandle::start(
            local_ip,
            1340,
            cfg,
            reply_tx,
            tokio::runtime::Handle::current(),
            Arc::clone(&stop),
            Arc::clone(&sstop),
        )
        .unwrap();

        let pkt = build_ipv4_udp_packet(peer_ip, local_ip, 50123, 15555, b"hello-bridge");
        let info = parse_ipv4(&pkt).unwrap();
        assert!(handle.handle_inbound_packet("peer0001", &peer_pk, &pkt, &info));

        let (to_peer, reply_pkt) = tokio::time::timeout(Duration::from_secs(3), reply_rx.recv())
            .await
            .expect("timed out waiting for UDP bridge reply")
            .unwrap();
        assert_eq!(to_peer, "peer0001");
        let rinfo = parse_ipv4(&reply_pkt).unwrap();
        assert_eq!(rinfo.src_ip, local_ip);
        assert_eq!(rinfo.dst_ip, peer_ip);
        assert_eq!(rinfo.src_port, Some(15555));
        assert_eq!(rinfo.dst_port, Some(50123));
        assert_eq!(&reply_pkt[28..], b"hello-bridge");

        // Disable bridge -> active UDP NAT session must be torn down.
        handle.update_config(LanBridgeConfig::default());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(handle.active_conns(), 0);
        stop.store(true, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn tcp_bridge_forwards_mapped_localhost_end_to_end() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = sock.read(&mut buf).await {
                        let _ = sock.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let bridge_ip = Ipv4Addr::new(10, 66, 0, 10);
        let client_ip = Ipv4Addr::new(10, 66, 0, 25);
        let client_pk = [0x24u8; 32];
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "Local TCP Echo".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(backend_port),
                virtual_port: Some(18096),
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        let (reply_tx, mut reply_rx) = mpsc::channel::<(String, Vec<u8>)>(64);
        let stop = Arc::new(AtomicBool::new(false));
        let sstop = Arc::new(AtomicBool::new(false));
        let bridge = Arc::new(
            BridgeProxyHandle::start(
                bridge_ip,
                1340,
                cfg,
                reply_tx,
                tokio::runtime::Handle::current(),
                Arc::clone(&stop),
                Arc::clone(&sstop),
            )
            .unwrap(),
        );

        let (client_port, client_net, _client_thread) =
            crate::userspace_net::UserspaceNetStack::start(
                client_ip,
                1340,
                0,
                Arc::clone(&stop),
                Arc::clone(&sstop),
            )
            .unwrap();

        // Wire client userspace TX -> bridge RX
        let br_c = Arc::clone(&bridge);
        let cport_tx = Arc::clone(&client_port);
        let stop_tx = Arc::clone(&stop);
        let sstop_tx = Arc::clone(&sstop);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            while !stop_tx.load(Ordering::Relaxed) && !sstop_tx.load(Ordering::SeqCst) {
                if let Ok(n) = cport_tx.read_to_wire(&mut buf, &stop_tx, &sstop_tx) {
                    if n > 0 {
                        if let Some(info) = parse_ipv4(&buf[..n]) {
                            let _ = br_c.handle_inbound_packet("cli00001", &client_pk, &buf[..n], &info);
                        }
                    }
                } else {
                    break;
                }
            }
        });

        // Wire bridge TX -> client userspace RX
        let cport_rx = Arc::clone(&client_port);
        tokio::spawn(async move {
            while let Some((_pid, pkt)) = reply_rx.recv().await {
                cport_rx.push_from_wire(&pkt);
            }
        });

        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            client_net.connect(bridge_ip, 18096),
        )
        .await
        .expect("timed out connecting through TCP bridge")
        .expect("TCP bridge connect failed");

        stream.write_all(b"ping-lan-bridge").await.unwrap();
        let mut resp = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut resp))
            .await
            .expect("timed out reading TCP bridge echo")
            .unwrap();
        assert_eq!(&resp[..n], b"ping-lan-bridge");

        stop.store(true, Ordering::Relaxed);
        client_port.notify_shutdown();
    }

    #[tokio::test]
    async fn tcp_bridge_accepts_direct_split_tunnel_rfc1918_syn_ack() {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{
            IpProtocol, Ipv4Address as SmolV4, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
            TcpSeqNumber,
        };

        let bridge_ip = Ipv4Addr::new(10, 66, 0, 10);
        let client_ip = Ipv4Addr::new(10, 66, 0, 25);
        let lan_target = Ipv4Addr::new(192, 168, 3, 30);
        let client_pk = [0x42u8; 32];
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "Direct Split Tunnel".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(lan_target),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(18088),
                virtual_port: None,
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        let (reply_tx, mut reply_rx) = mpsc::channel::<(String, Vec<u8>)>(64);
        let stop = Arc::new(AtomicBool::new(false));
        let sstop = Arc::new(AtomicBool::new(false));
        let bridge = BridgeProxyHandle::start(
            bridge_ip,
            1340,
            cfg,
            reply_tx,
            tokio::runtime::Handle::current(),
            Arc::clone(&stop),
            Arc::clone(&sstop),
        )
        .unwrap();

        let src_v4 = SmolV4::from(client_ip);
        let dst_v4 = SmolV4::from(lan_target);
        let tcp_repr = TcpRepr {
            src_port: 51234,
            dst_port: 18088,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(1000),
            ack_number: None,
            window_len: 64240,
            window_scale: None,
            max_seg_size: Some(1300),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: src_v4,
            dst_addr: dst_v4,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut syn_pkt = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let caps = ChecksumCapabilities::default();
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut syn_pkt);
        ip_repr.emit(&mut ip_pkt, &caps);
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(&mut tcp_pkt, &src_v4.into(), &dst_v4.into(), &caps);

        let info = parse_ipv4(&syn_pkt).expect("valid IPv4 TCP SYN");
        assert!(bridge.handle_inbound_packet("cli00001", &client_pk, &syn_pkt, &info));

        let (to_peer, reply_pkt) = tokio::time::timeout(Duration::from_secs(3), reply_rx.recv())
            .await
            .expect("timed out waiting for split-tunnel SYN-ACK")
            .expect("reply channel closed");
        assert_eq!(to_peer, "cli00001");
        let rinfo = parse_ipv4(&reply_pkt).unwrap();
        assert_eq!(rinfo.src_ip, lan_target);
        assert_eq!(rinfo.src_port, Some(18088));
        assert_eq!(rinfo.dst_ip, client_ip);
        assert_eq!(rinfo.dst_port, Some(51234));
        let ihl = ((reply_pkt[0] & 0x0f) as usize) * 4;
        let flags = reply_pkt[ihl + 13];
        assert_eq!(flags & 0x12, 0x12, "expected SYN+ACK flags, got 0x{flags:02x}");

        stop.store(true, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn bridge_tcp_preserves_multimegabyte_bidirectional_stream_without_truncation() {
        const STREAM_LEN: usize = 768 * 1024; // 12x BRIDGE_SOCKET_BUF_SIZE (64 KiB)
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut rx = vec![0u8; STREAM_LEN];
                sock.read_exact(&mut rx).await.expect("backend reads full upload");
                // Reverse-XOR transform and burst-write all 768 KiB at once to stress partial send_slice
                let reply: Vec<u8> = rx.iter().map(|b| b ^ 0xA5).collect();
                sock.write_all(&reply).await.expect("backend writes full download");
                let _ = sock.shutdown().await;
            }
        });

        let bridge_ip = Ipv4Addr::new(10, 66, 0, 10);
        let client_ip = Ipv4Addr::new(10, 66, 0, 25);
        let client_pk = [0x77u8; 32];
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "Bulk TCP Echo".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(backend_port),
                virtual_port: Some(18099),
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        let (reply_tx, mut reply_rx) = mpsc::channel::<(String, Vec<u8>)>(512);
        let stop = Arc::new(AtomicBool::new(false));
        let sstop = Arc::new(AtomicBool::new(false));
        let bridge = Arc::new(
            BridgeProxyHandle::start(
                bridge_ip,
                1340,
                cfg,
                reply_tx,
                tokio::runtime::Handle::current(),
                Arc::clone(&stop),
                Arc::clone(&sstop),
            )
            .unwrap(),
        );

        let (client_port, client_net, _client_thread) =
            crate::userspace_net::UserspaceNetStack::start(
                client_ip,
                1340,
                0,
                Arc::clone(&stop),
                Arc::clone(&sstop),
            )
            .unwrap();

        let br_c = Arc::clone(&bridge);
        let cport_tx = Arc::clone(&client_port);
        let stop_tx = Arc::clone(&stop);
        let sstop_tx = Arc::clone(&sstop);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            while !stop_tx.load(Ordering::Relaxed) && !sstop_tx.load(Ordering::SeqCst) {
                if let Ok(n) = cport_tx.read_to_wire(&mut buf, &stop_tx, &sstop_tx) {
                    if n > 0 {
                        if let Some(info) = parse_ipv4(&buf[..n]) {
                            let _ =
                                br_c.handle_inbound_packet("cli00001", &client_pk, &buf[..n], &info);
                        }
                    }
                } else {
                    break;
                }
            }
        });

        let cport_rx = Arc::clone(&client_port);
        tokio::spawn(async move {
            while let Some((_pid, pkt)) = reply_rx.recv().await {
                cport_rx.push_from_wire(&pkt);
            }
        });

        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            client_net.connect(bridge_ip, 18099),
        )
        .await
        .expect("connect timeout")
        .expect("connect failed");

        let payload: Vec<u8> = (0..STREAM_LEN)
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let expected: Vec<u8> = payload.iter().map(|b| b ^ 0xA5).collect();

        let (mut rd, mut wr) = tokio::io::split(stream);
        let send_payload = payload.clone();
        let writer = tokio::spawn(async move {
            wr.write_all(&send_payload).await.unwrap();
        });
        let mut received = Vec::with_capacity(STREAM_LEN);
        tokio::time::timeout(Duration::from_secs(12), async {
            let mut chunk = [0u8; 16 * 1024];
            while received.len() < STREAM_LEN {
                let n = rd.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
            }
        })
        .await
        .expect("timed out receiving 768 KiB stream over bridge");
        writer.await.unwrap();

        assert_eq!(received.len(), STREAM_LEN, "stream truncated!");
        assert_eq!(received, expected, "stream bytes corrupted!");

        stop.store(true, Ordering::Relaxed);
        client_port.notify_shutdown();
    }

    #[tokio::test]
    async fn bridge_tcp_reaps_half_open_syn_recv_despite_keepalive_packet_flood() {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{
            IpProtocol, Ipv4Address as SmolV4, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr,
            TcpSeqNumber,
        };

        let bridge_ip = Ipv4Addr::new(10, 66, 0, 10);
        let client_ip = Ipv4Addr::new(10, 66, 0, 25);
        let client_pk = [0x88u8; 32];
        let cfg = LanBridgeConfig {
            enabled: true,
            rules: vec![LanBridgeRule {
                label: "SYN Timeout Test".to_string(),
                enabled: true,
                target_cidr: Ipv4Cidr::host(Ipv4Addr::LOCALHOST),
                protocol: RuleProtocol::Tcp,
                port_range: PortRange::single(18090),
                virtual_port: Some(18090),
                allowed_peer: BridgePeerAccess::AnyApprovedPeer,
            }],
        };
        let (reply_tx, _reply_rx) = mpsc::channel::<(String, Vec<u8>)>(64);
        let stop = Arc::new(AtomicBool::new(false));
        let sstop = Arc::new(AtomicBool::new(false));
        let bridge = BridgeProxyHandle::start_with_handshake_timeout(
            bridge_ip,
            1340,
            cfg,
            reply_tx,
            tokio::runtime::Handle::current(),
            Arc::clone(&stop),
            Arc::clone(&sstop),
            Duration::from_millis(120),
        )
        .unwrap();

        let src_v4 = SmolV4::from(client_ip);
        let dst_v4 = SmolV4::from(bridge_ip);
        let tcp_repr = TcpRepr {
            src_port: 54321,
            dst_port: 18090,
            control: TcpControl::Syn,
            seq_number: TcpSeqNumber(5000),
            ack_number: None,
            window_len: 64240,
            window_scale: None,
            max_seg_size: Some(1300),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: src_v4,
            dst_addr: dst_v4,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut syn_pkt = vec![0u8; ip_repr.buffer_len() + tcp_repr.buffer_len()];
        let caps = ChecksumCapabilities::default();
        let mut ip_pkt = Ipv4Packet::new_unchecked(&mut syn_pkt);
        ip_repr.emit(&mut ip_pkt, &caps);
        let mut tcp_pkt = TcpPacket::new_unchecked(ip_pkt.payload_mut());
        tcp_repr.emit(&mut tcp_pkt, &src_v4.into(), &dst_v4.into(), &caps);
        let info = parse_ipv4(&syn_pkt).unwrap();

        assert!(bridge.handle_inbound_packet("cli00001", &client_pk, &syn_pkt, &info));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(bridge.active_conns(), 1);

        // Build a non-SYN packet on the exact same 4-tuple (no ACK, so handshake never completes)
        let bogus_repr = TcpRepr {
            src_port: 54321,
            dst_port: 18090,
            control: TcpControl::None,
            seq_number: TcpSeqNumber(5001),
            ack_number: None,
            window_len: 64240,
            window_scale: None,
            max_seg_size: None,
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: b"x",
        };
        let bogus_ip_repr = Ipv4Repr {
            src_addr: src_v4,
            dst_addr: dst_v4,
            next_header: IpProtocol::Tcp,
            payload_len: bogus_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut bogus_pkt = vec![0u8; bogus_ip_repr.buffer_len() + bogus_repr.buffer_len()];
        {
            let mut ip_p = Ipv4Packet::new_unchecked(&mut bogus_pkt);
            bogus_ip_repr.emit(&mut ip_p, &caps);
            let mut tcp_p = TcpPacket::new_unchecked(ip_p.payload_mut());
            bogus_repr.emit(&mut tcp_p, &src_v4.into(), &dst_v4.into(), &caps);
        }
        let bogus_info = parse_ipv4(&bogus_pkt).unwrap();

        // Repeatedly send matching 4-tuple non-SYN packets without completing handshake; must still expire!
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = bridge.handle_inbound_packet("cli00001", &client_pk, &bogus_pkt, &bogus_info);
        }
        assert_eq!(
            bridge.active_conns(),
            0,
            "half-open SYN_RECV connection must expire despite repeated packet refreshes"
        );
        stop.store(true, Ordering::Relaxed);
    }
}
