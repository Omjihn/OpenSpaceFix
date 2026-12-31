//! Pure-Rust userspace Layer-3 IPv4 + TCP stack (`smoltcp`) for TUN-less `OSFE` transfers.
//!
//! Enables unprivileged peer-to-peer file and folder transfers (`OSFT` over port `39662`) with zero
//! `wintun.dll`, `CAP_NET_ADMIN`, or OS service requirements while staying 100% wire-compatible
//! with full TUN/TAP `osf-vlan` peers.

use anyhow::{anyhow, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{self, CongestionControl, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;

const MAX_QUEUED_PACKETS: usize = 2048;
const MAX_RECYCLED_BUFS: usize = 128;
const DEFAULT_BUF_CAP: usize = 2048;
const SOCKET_BUF_SIZE: usize = 256 * 1024;
const BRIDGE_BUF_CAP: usize = 256 * 1024;
const EPHEMERAL_PORT_START: u16 = 49152;
const EPHEMERAL_PORT_END: u16 = 65535;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Default)]
struct StackWake {
    thread: Mutex<Option<std::thread::Thread>>,
    pending: AtomicBool,
}

impl StackWake {
    fn register_current_thread(&self) {
        *self.thread.lock().unwrap() = Some(std::thread::current());
    }

    fn wake(&self) {
        self.pending.store(true, Ordering::Release);
        if let Some(ref t) = *self.thread.lock().unwrap() {
            t.unpark();
        }
    }

    fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }
}

struct PacketQueue {
    queue: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
}

impl PacketQueue {
    fn new() -> Self {
        Self {
            queue: VecDeque::with_capacity(256),
            pool: Vec::with_capacity(MAX_RECYCLED_BUFS),
        }
    }

    fn take_buf(&mut self, needed: usize) -> Vec<u8> {
        if let Some(mut buf) = self.pool.pop() {
            buf.clear();
            if buf.capacity() < needed {
                buf.reserve(needed - buf.capacity());
            }
            buf
        } else {
            Vec::with_capacity(needed.max(DEFAULT_BUF_CAP))
        }
    }

    fn recycle_buf(&mut self, mut buf: Vec<u8>) {
        if self.pool.len() < MAX_RECYCLED_BUFS && buf.capacity() <= 8192 {
            buf.clear();
            self.pool.push(buf);
        }
    }
}

/// Shared bidirectional raw IPv4 packet bridge between `osf-vlan-tx`/`osf-vlan-rx` and `osf-vlan-tcp`.
pub struct UserspacePacketPort {
    rx_from_wire: Mutex<PacketQueue>,
    tx_to_wire: Mutex<PacketQueue>,
    tx_cv: Condvar,
    stack_wake: Arc<StackWake>,
}

impl UserspacePacketPort {
    fn new(stack_wake: Arc<StackWake>) -> Self {
        Self {
            rx_from_wire: Mutex::new(PacketQueue::new()),
            tx_to_wire: Mutex::new(PacketQueue::new()),
            tx_cv: Condvar::new(),
            stack_wake,
        }
    }

    /// Enqueues a decrypted inbound IPv4 packet for processing by `smoltcp`.
    pub fn push_from_wire(&self, pkt: &[u8]) {
        {
            let mut q = self.rx_from_wire.lock().unwrap();
            if q.queue.len() >= MAX_QUEUED_PACKETS {
                if let Some(old) = q.queue.pop_front() {
                    q.recycle_buf(old);
                }
            }
            let mut buf = q.take_buf(pkt.len());
            buf.extend_from_slice(pkt);
            q.queue.push_back(buf);
        }
        self.stack_wake.wake();
    }

    /// Blocks until an outbound IPv4 packet is ready from `smoltcp` or shutdown is signaled.
    pub fn read_to_wire(
        &self,
        dst: &mut [u8],
        stop: &AtomicBool,
        session_stop: &AtomicBool,
    ) -> io::Result<usize> {
        let mut q = self.tx_to_wire.lock().unwrap();
        loop {
            if stop.load(Ordering::Relaxed) || session_stop.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "userspace stack stopped",
                ));
            }
            if let Some(pkt) = q.queue.pop_front() {
                if pkt.len() > dst.len() {
                    let len = pkt.len();
                    q.recycle_buf(pkt);
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("outbound IPv4 packet too large ({len} > {})", dst.len()),
                    ));
                }
                let n = pkt.len();
                dst[..n].copy_from_slice(&pkt);
                q.recycle_buf(pkt);
                return Ok(n);
            }
            let (next_q, _) = self
                .tx_cv
                .wait_timeout(q, Duration::from_millis(100))
                .unwrap();
            q = next_q;
        }
    }

    /// Wakes both the TX wire reader thread and the `smoltcp` driver thread on shutdown.
    pub fn notify_shutdown(&self) {
        self.tx_cv.notify_all();
        self.stack_wake.wake();
    }
}

struct VirtualIpDevice {
    mtu: usize,
    rx_staging: VecDeque<Vec<u8>>,
    rx_recycled: Rc<RefCell<Vec<Vec<u8>>>>,
    tx_staging: VecDeque<Vec<u8>>,
    tx_pool: Vec<Vec<u8>>,
}

impl VirtualIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_staging: VecDeque::with_capacity(128),
            rx_recycled: Rc::new(RefCell::new(Vec::with_capacity(MAX_RECYCLED_BUFS))),
            tx_staging: VecDeque::with_capacity(128),
            tx_pool: Vec::with_capacity(MAX_RECYCLED_BUFS),
        }
    }

    fn ingest_from_port(&mut self, port: &UserspacePacketPort) {
        let mut q = port.rx_from_wire.lock().unwrap();
        while let Some(pkt) = q.queue.pop_front() {
            self.rx_staging.push_back(pkt);
        }
        let mut rec = self.rx_recycled.borrow_mut();
        while let Some(buf) = rec.pop() {
            q.recycle_buf(buf);
        }
    }

    fn flush_to_port(&mut self, port: &UserspacePacketPort) {
        if self.tx_staging.is_empty() {
            return;
        }
        let mut q = port.tx_to_wire.lock().unwrap();
        while let Some(pkt) = self.tx_staging.pop_front() {
            if q.queue.len() >= MAX_QUEUED_PACKETS {
                if let Some(old) = q.queue.pop_front() {
                    q.recycle_buf(old);
                }
            }
            q.queue.push_back(pkt);
        }
        while self.tx_pool.len() < MAX_RECYCLED_BUFS {
            if let Some(buf) = q.pool.pop() {
                self.tx_pool.push(buf);
            } else {
                break;
            }
        }
        drop(q);
        port.tx_cv.notify_one();
    }
}

struct VirtualRxToken {
    pkt: Vec<u8>,
    recycled: Rc<RefCell<Vec<Vec<u8>>>>,
}

impl phy::RxToken for VirtualRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(&self.pkt);
        let mut pool = self.recycled.borrow_mut();
        if pool.len() < MAX_RECYCLED_BUFS && self.pkt.capacity() <= 8192 {
            let mut buf = self.pkt;
            buf.clear();
            pool.push(buf);
        }
        res
    }
}

struct VirtualTxToken<'a> {
    tx_staging: &'a mut VecDeque<Vec<u8>>,
    tx_pool: &'a mut Vec<Vec<u8>>,
}

impl<'a> phy::TxToken for VirtualTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = self
            .tx_pool
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(len.max(DEFAULT_BUF_CAP)));
        buf.resize(len, 0);
        let res = f(&mut buf);
        self.tx_staging.push_back(buf);
        res
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = VirtualRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtualTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_staging.pop_front()?;
        Some((
            VirtualRxToken {
                pkt,
                recycled: Rc::clone(&self.rx_recycled),
            },
            VirtualTxToken {
                tx_staging: &mut self.tx_staging,
                tx_pool: &mut self.tx_pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtualTxToken {
            tx_staging: &mut self.tx_staging,
            tx_pool: &mut self.tx_pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct StreamRxState {
    buf: VecDeque<u8>,
    eof: bool,
    err: Option<String>,
    waker: Option<Waker>,
}

struct StreamTxState {
    buf: VecDeque<u8>,
    shutdown: bool,
    dropped: bool,
    err: Option<String>,
    waker: Option<Waker>,
}

struct StreamBridge {
    rx: Mutex<StreamRxState>,
    tx: Mutex<StreamTxState>,
    stack_wake: Arc<StackWake>,
}

impl StreamBridge {
    fn new(stack_wake: Arc<StackWake>) -> Arc<Self> {
        Arc::new(Self {
            rx: Mutex::new(StreamRxState {
                buf: VecDeque::with_capacity(64 * 1024),
                eof: false,
                err: None,
                waker: None,
            }),
            tx: Mutex::new(StreamTxState {
                buf: VecDeque::with_capacity(64 * 1024),
                shutdown: false,
                dropped: false,
                err: None,
                waker: None,
            }),
            stack_wake,
        })
    }
}

/// Async stream backed by an in-memory `smoltcp` TCP socket over `OSFE` IPv4 packets.
pub struct UserspaceTcpStream {
    bridge: Arc<StreamBridge>,
}

impl Drop for UserspaceTcpStream {
    fn drop(&mut self) {
        {
            let mut tx = self.bridge.tx.lock().unwrap();
            tx.dropped = true;
        }
        self.bridge.stack_wake.wake();
    }
}

impl AsyncRead for UserspaceTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut should_wake_stack = false;
        let res = {
            let mut rx = self.bridge.rx.lock().unwrap();
            if !rx.buf.is_empty() {
                let was_backpressured = rx.buf.len() >= BRIDGE_BUF_CAP / 2;
                let want = buf.remaining().min(rx.buf.len());
                let (s1, s2) = rx.buf.as_slices();
                let n1 = want.min(s1.len());
                buf.put_slice(&s1[..n1]);
                let rem = want - n1;
                if rem > 0 {
                    buf.put_slice(&s2[..rem]);
                }
                rx.buf.drain(..want);
                if was_backpressured {
                    should_wake_stack = true;
                }
                Poll::Ready(Ok(()))
            } else if let Some(ref err) = rx.err {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    err.clone(),
                )))
            } else if rx.eof {
                Poll::Ready(Ok(()))
            } else {
                rx.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if should_wake_stack {
            self.bridge.stack_wake.wake();
        }
        res
    }
}

impl AsyncWrite for UserspaceTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut should_wake_stack = false;
        let res = {
            let mut tx = self.bridge.tx.lock().unwrap();
            if let Some(ref err) = tx.err {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    err.clone(),
                )))
            } else if tx.shutdown {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream shutdown",
                )))
            } else if src.is_empty() {
                Poll::Ready(Ok(0))
            } else if tx.buf.len() >= BRIDGE_BUF_CAP {
                tx.waker = Some(cx.waker().clone());
                Poll::Pending
            } else {
                let avail = BRIDGE_BUF_CAP - tx.buf.len();
                let take = avail.min(src.len());
                tx.buf.extend(&src[..take]);
                should_wake_stack = true;
                Poll::Ready(Ok(take))
            }
        };
        if should_wake_stack {
            self.bridge.stack_wake.wake();
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut need_wake = false;
        let res = {
            let mut tx = self.bridge.tx.lock().unwrap();
            if let Some(ref err) = tx.err {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    err.clone(),
                )))
            } else if tx.buf.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                tx.waker = Some(cx.waker().clone());
                need_wake = true;
                Poll::Pending
            }
        };
        if need_wake {
            self.bridge.stack_wake.wake();
        }
        res
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut need_wake = false;
        let res = {
            let mut tx = self.bridge.tx.lock().unwrap();
            if !tx.shutdown {
                tx.shutdown = true;
                need_wake = true;
            }
            if let Some(ref err) = tx.err {
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    err.clone(),
                )))
            } else if tx.buf.is_empty() {
                Poll::Ready(Ok(()))
            } else {
                tx.waker = Some(cx.waker().clone());
                need_wake = true;
                Poll::Pending
            }
        };
        if need_wake {
            self.bridge.stack_wake.wake();
        }
        res
    }
}

enum StackCommand {
    Connect {
        remote_ip: Ipv4Addr,
        port: u16,
        reply_tx: oneshot::Sender<Result<UserspaceTcpStream>>,
    },
}

struct PendingConnect {
    handle: SocketHandle,
    local_port: u16,
    started_at: Instant,
    reply_tx: Option<oneshot::Sender<Result<UserspaceTcpStream>>>,
}

struct ActiveConn {
    handle: SocketHandle,
    local_port: Option<u16>,
    remote_ip: Ipv4Addr,
    bridge: Arc<StreamBridge>,
    close_initiated: bool,
}

/// Asynchronous client/listener handle for establishing userspace `OSFT` TCP streams.
pub struct UserspaceNetHandle {
    local_ip: Ipv4Addr,
    cmd_tx: UnboundedSender<StackCommand>,
    accept_rx: tokio::sync::Mutex<UnboundedReceiver<(UserspaceTcpStream, SocketAddr)>>,
    stack_wake: Arc<StackWake>,
}

impl UserspaceNetHandle {
    pub fn local_ip(&self) -> Ipv4Addr {
        self.local_ip
    }

    /// Initiates an outbound TCP connection over the userspace `smoltcp` stack.
    pub async fn connect(&self, remote_ip: Ipv4Addr, port: u16) -> Result<UserspaceTcpStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(StackCommand::Connect {
                remote_ip,
                port,
                reply_tx,
            })
            .map_err(|_| anyhow!("userspace TCP stack is closed"))?;
        self.stack_wake.wake();
        reply_rx
            .await
            .map_err(|_| anyhow!("userspace TCP stack dropped connection request"))?
    }

    /// Accepts the next inbound connection arriving on the configured listener port.
    pub async fn accept(&self) -> Option<(UserspaceTcpStream, SocketAddr)> {
        self.accept_rx.lock().await.recv().await
    }
}

/// Spawns and drives the pure-Rust `smoltcp` userspace TCP/IP stack on a dedicated OS thread.
pub struct UserspaceNetStack;

impl UserspaceNetStack {
    pub fn start(
        local_ip: Ipv4Addr,
        mtu: u16,
        listen_port: u16,
        stop: Arc<AtomicBool>,
        session_stop: Arc<AtomicBool>,
    ) -> Result<(
        Arc<UserspacePacketPort>,
        Arc<UserspaceNetHandle>,
        std::thread::JoinHandle<()>,
    )> {
        let stack_wake = Arc::new(StackWake::default());
        let port = Arc::new(UserspacePacketPort::new(Arc::clone(&stack_wake)));
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();

        let handle = Arc::new(UserspaceNetHandle {
            local_ip,
            cmd_tx,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            stack_wake: Arc::clone(&stack_wake),
        });

        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let port_c = Arc::clone(&port);
        let wake_c = Arc::clone(&stack_wake);
        let thread = std::thread::Builder::new()
            .name("osf-vlan-tcp".to_string())
            .spawn(move || {
                run_smoltcp_thread(
                    local_ip,
                    mtu,
                    listen_port,
                    port_c,
                    wake_c,
                    ready_tx,
                    cmd_rx,
                    accept_tx,
                    stop,
                    session_stop,
                );
            })
            .map_err(|e| anyhow!("failed to spawn osf-vlan-tcp thread: {e}"))?;

        let _ = ready_rx.recv();
        Ok((port, handle, thread))
    }
}

fn create_tcp_socket() -> tcp::Socket<'static> {
    let rx_buf = tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; SOCKET_BUF_SIZE]);
    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
    sock.set_nagle_enabled(false);
    sock.set_ack_delay(Some(SmolDuration::from_millis(1)));
    sock.set_congestion_control(CongestionControl::Cubic);
    sock.set_timeout(Some(SmolDuration::from_secs(120)));
    sock.set_keep_alive(Some(SmolDuration::from_secs(15)));
    sock
}

fn endpoint_to_socket_addr(ep: IpEndpoint) -> Option<SocketAddr> {
    let IpAddress::Ipv4(v4) = ep.addr;
    Some(SocketAddr::new(IpAddr::V4(v4), ep.port))
}

fn allocate_ephemeral_port(next_cursor: &mut u16, used_ports: &HashSet<u16>) -> Option<u16> {
    let total = (EPHEMERAL_PORT_END - EPHEMERAL_PORT_START) as u32 + 1;
    for _ in 0..total {
        let candidate = *next_cursor;
        *next_cursor = if candidate == EPHEMERAL_PORT_END {
            EPHEMERAL_PORT_START
        } else {
            candidate + 1
        };
        if !used_ports.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn run_smoltcp_thread(
    local_ip: Ipv4Addr,
    mtu: u16,
    listen_port: u16,
    port: Arc<UserspacePacketPort>,
    stack_wake: Arc<StackWake>,
    ready_tx: std::sync::mpsc::SyncSender<()>,
    mut cmd_rx: UnboundedReceiver<StackCommand>,
    accept_tx: UnboundedSender<(UserspaceTcpStream, SocketAddr)>,
    stop: Arc<AtomicBool>,
    session_stop: Arc<AtomicBool>,
) {
    stack_wake.register_current_thread();
    let start = Instant::now();
    let to_smol_instant = |now: Instant| -> SmolInstant {
        let micros = now.saturating_duration_since(start).as_micros() as i64;
        SmolInstant::from_micros(micros)
    };

    let mut device = VirtualIpDevice::new(mtu.max(576) as usize);
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = {
        use rand::RngCore;
        rand::rngs::OsRng.next_u64()
    };
    let mut iface = Interface::new(cfg, &mut device, to_smol_instant(Instant::now()));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(local_ip), 24));
    });

    const LISTEN_BACKLOG: usize = 4;
    const MAX_PENDING_ACCEPT: usize = 16;
    const MAX_PENDING_ACCEPT_PER_PEER: usize = 4;
    const MAX_ACTIVE_CONNS: usize = 64;
    const MAX_ACTIVE_CONNS_PER_PEER: usize = 16;
    const HALF_OPEN_TIMEOUT: Duration = Duration::from_secs(5);
    let mut sockets = SocketSet::new(vec![]);
    let mut listener_handles: Vec<SocketHandle> = Vec::with_capacity(LISTEN_BACKLOG);
    let mut pending_accept: Vec<(SocketHandle, Ipv4Addr, Instant)> = Vec::new();
    let mut pending_connects: Vec<PendingConnect> = Vec::new();
    let mut active_conns: Vec<ActiveConn> = Vec::new();
    let mut used_ephemeral_ports: HashSet<u16> = HashSet::new();
    let mut next_ephemeral_port: u16 = {
        use rand::RngCore;
        EPHEMERAL_PORT_START
            + ((rand::rngs::OsRng.next_u32() as u16) % (EPHEMERAL_PORT_END - EPHEMERAL_PORT_START))
    };
    let mut scratch_rx = vec![0u8; 64 * 1024];

    if listen_port != 0 {
        for _ in 0..LISTEN_BACKLOG {
            let mut s = create_tcp_socket();
            if s.listen(listen_port).is_ok() {
                listener_handles.push(sockets.add(s));
            }
        }
    }
    let _ = ready_tx.try_send(());

    while !stop.load(Ordering::Relaxed) && !session_stop.load(Ordering::SeqCst) {
        stack_wake.take_pending();
        let now = Instant::now();

        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                StackCommand::Connect {
                    remote_ip,
                    port: dst_port,
                    reply_tx,
                } => {
                    let Some(local_port) =
                        allocate_ephemeral_port(&mut next_ephemeral_port, &used_ephemeral_ports)
                    else {
                        let _ = reply_tx.send(Err(anyhow!("no ephemeral ports available")));
                        continue;
                    };
                    let mut sock = create_tcp_socket();
                    if let Err(err) = sock.connect(
                        iface.context(),
                        (IpAddress::Ipv4(remote_ip), dst_port),
                        local_port,
                    ) {
                        let _ = reply_tx.send(Err(anyhow!("userspace connect failed: {err:?}")));
                        continue;
                    }
                    used_ephemeral_ports.insert(local_port);
                    let h = sockets.add(sock);
                    pending_connects.push(PendingConnect {
                        handle: h,
                        local_port,
                        started_at: now,
                        reply_tx: Some(reply_tx),
                    });
                }
            }
        }

        device.ingest_from_port(&port);
        let smol_now = to_smol_instant(now);
        iface.poll(smol_now, &mut device, &mut sockets);

        // Handle passive listener transitions and replenish backlog within caps
        if listen_port != 0 {
            let mut lidx = 0;
            while lidx < listener_handles.len() {
                let h = listener_handles[lidx];
                if sockets.get::<tcp::Socket>(h).state() != TcpState::Listen {
                    listener_handles.swap_remove(lidx);
                    let remote_v4 = sockets.get::<tcp::Socket>(h).remote_endpoint().map(|ep| {
                        let IpAddress::Ipv4(v4) = ep.addr;
                        v4
                    });
                    let Some(peer_ip) = remote_v4 else {
                        sockets.get_mut::<tcp::Socket>(h).abort();
                        sockets.remove(h);
                        continue;
                    };
                    let peer_pending = pending_accept.iter().filter(|(_, ip, _)| *ip == peer_ip).count();
                    let peer_active = active_conns.iter().filter(|c| c.remote_ip == peer_ip).count();
                    if pending_accept.len() < MAX_PENDING_ACCEPT
                        && peer_pending < MAX_PENDING_ACCEPT_PER_PEER
                        && peer_active + peer_pending < MAX_ACTIVE_CONNS_PER_PEER
                        && active_conns.len() + pending_accept.len() < MAX_ACTIVE_CONNS
                    {
                        pending_accept.push((h, peer_ip, now));
                    } else {
                        sockets.get_mut::<tcp::Socket>(h).abort();
                        sockets.remove(h);
                    }
                } else {
                    lidx += 1;
                }
            }
            while listener_handles.len() < LISTEN_BACKLOG
                && active_conns.len() + pending_accept.len() < MAX_ACTIVE_CONNS
            {
                let mut s = create_tcp_socket();
                if s.listen(listen_port).is_ok() {
                    listener_handles.push(sockets.add(s));
                } else {
                    break;
                }
            }
        }

        // Advance half-open accepted sockets into established Async streams
        let mut idx = 0;
        while idx < pending_accept.len() {
            let (h, peer_ip, started_at) = pending_accept[idx];
            let timed_out = now.saturating_duration_since(started_at) >= HALF_OPEN_TIMEOUT;
            let s = sockets.get_mut::<tcp::Socket>(h);
            let state = s.state();
            if timed_out {
                pending_accept.swap_remove(idx);
                s.abort();
                sockets.remove(h);
            } else if s.may_send() || s.may_recv() {
                let remote_opt = s.remote_endpoint().and_then(endpoint_to_socket_addr);
                pending_accept.swap_remove(idx);
                if let Some(remote_addr) = remote_opt {
                    let bridge = StreamBridge::new(Arc::clone(&stack_wake));
                    let stream = UserspaceTcpStream {
                        bridge: Arc::clone(&bridge),
                    };
                    if accept_tx.send((stream, remote_addr)).is_ok() {
                        active_conns.push(ActiveConn {
                            handle: h,
                            local_port: None,
                            remote_ip: peer_ip,
                            bridge,
                            close_initiated: false,
                        });
                    } else {
                        sockets.get_mut::<tcp::Socket>(h).abort();
                        sockets.remove(h);
                    }
                } else {
                    sockets.get_mut::<tcp::Socket>(h).abort();
                    sockets.remove(h);
                }
            } else if matches!(state, TcpState::Closed | TcpState::TimeWait) {
                pending_accept.swap_remove(idx);
                sockets.remove(h);
            } else {
                idx += 1;
            }
        }

        // Advance pending outbound connect() attempts
        let mut cidx = 0;
        while cidx < pending_connects.len() {
            let timed_out = now.saturating_duration_since(pending_connects[cidx].started_at)
                >= CONNECT_TIMEOUT;
            let h = pending_connects[cidx].handle;
            let s = sockets.get_mut::<tcp::Socket>(h);
            let state = s.state();
            if s.may_send() {
                let mut pc = pending_connects.swap_remove(cidx);
                let remote_ip = s
                    .remote_endpoint()
                    .map(|ep| {
                        let IpAddress::Ipv4(v4) = ep.addr;
                        v4
                    })
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let bridge = StreamBridge::new(Arc::clone(&stack_wake));
                let stream = UserspaceTcpStream {
                    bridge: Arc::clone(&bridge),
                };
                if let Some(tx) = pc.reply_tx.take() {
                    if tx.send(Ok(stream)).is_ok() {
                        active_conns.push(ActiveConn {
                            handle: h,
                            local_port: Some(pc.local_port),
                            remote_ip,
                            bridge,
                            close_initiated: false,
                        });
                    } else {
                        used_ephemeral_ports.remove(&pc.local_port);
                        sockets.get_mut::<tcp::Socket>(h).abort();
                        sockets.remove(h);
                    }
                }
            } else if timed_out || matches!(state, TcpState::Closed | TcpState::TimeWait) {
                let mut pc = pending_connects.swap_remove(cidx);
                used_ephemeral_ports.remove(&pc.local_port);
                if timed_out {
                    s.abort();
                }
                sockets.remove(h);
                if let Some(tx) = pc.reply_tx.take() {
                    let msg = if timed_out {
                        "Connection timed out"
                    } else {
                        "Connection refused or reset by peer"
                    };
                    let _ = tx.send(Err(anyhow!("{msg}")));
                }
            } else {
                cidx += 1;
            }
        }

        // Pump active streams <-> smoltcp sockets
        let mut need_egress_poll = false;
        let mut aidx = 0;
        while aidx < active_conns.len() {
            let conn = &mut active_conns[aidx];
            let s = sockets.get_mut::<tcp::Socket>(conn.handle);

            // 1. Socket -> Stream RX bridge
            let mut rx_waker: Option<Waker> = None;
            {
                let mut rx = conn.bridge.rx.lock().unwrap();
                let mut total_pulled = 0usize;
                while s.may_recv() && rx.buf.len() < BRIDGE_BUF_CAP {
                    let space = (BRIDGE_BUF_CAP - rx.buf.len()).min(scratch_rx.len());
                    if space == 0 {
                        break;
                    }
                    match s.recv_slice(&mut scratch_rx[..space]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            rx.buf.extend(&scratch_rx[..n]);
                            total_pulled += n;
                        }
                    }
                }
                let state = s.state();
                let remote_closed = !s.may_recv()
                    && !matches!(state, TcpState::Listen | TcpState::SynSent | TcpState::SynReceived);
                let mark_eof = remote_closed && !rx.eof;
                if mark_eof {
                    rx.eof = true;
                }
                if total_pulled > 0 || mark_eof {
                    rx_waker = rx.waker.take();
                }
                if total_pulled > 0 {
                    need_egress_poll = true;
                }
            }
            if let Some(w) = rx_waker {
                w.wake();
            }

            // 2. Stream TX bridge -> Socket
            let mut tx_waker: Option<Waker> = None;
            let (dropped, shutdown_requested, tx_empty) = {
                let mut tx = conn.bridge.tx.lock().unwrap();
                let mut total_pushed = 0usize;
                while s.may_send() && !tx.buf.is_empty() {
                    let (s1, _) = tx.buf.as_slices();
                    match s.send_slice(s1) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            tx.buf.drain(..n);
                            total_pushed += n;
                        }
                    }
                }
                if total_pushed > 0 {
                    tx_waker = tx.waker.take();
                    need_egress_poll = true;
                }
                (tx.dropped, tx.shutdown, tx.buf.is_empty())
            };
            if let Some(w) = tx_waker {
                w.wake();
            }

            // 3. Half-close / drop / final cleanup
            if (shutdown_requested || dropped) && tx_empty && !conn.close_initiated {
                conn.close_initiated = true;
                s.close();
                need_egress_poll = true;
            }

            let state = s.state();
            if !s.may_send()
                && matches!(
                    state,
                    TcpState::Closed | TcpState::TimeWait | TcpState::Closing | TcpState::LastAck
                )
            {
                let mut w_tx = None;
                {
                    let mut tx = conn.bridge.tx.lock().unwrap();
                    if !tx.buf.is_empty() && tx.err.is_none() {
                        tx.err = Some(format!("TCP connection closing ({state:?})"));
                        w_tx = tx.waker.take();
                    } else if tx.shutdown && tx.buf.is_empty() {
                        w_tx = tx.waker.take();
                    }
                }
                if let Some(w) = w_tx {
                    w.wake();
                }
            }

            if state == TcpState::Closed || (dropped && state == TcpState::TimeWait) {
                if state == TcpState::TimeWait {
                    s.abort();
                }
                let removed = active_conns.swap_remove(aidx);
                sockets.remove(removed.handle);
                if let Some(lp) = removed.local_port {
                    used_ephemeral_ports.remove(&lp);
                }
                let w1 = {
                    let mut rx = removed.bridge.rx.lock().unwrap();
                    rx.eof = true;
                    rx.waker.take()
                };
                let w2 = {
                    let mut tx = removed.bridge.tx.lock().unwrap();
                    if tx.err.is_none() && (!tx.buf.is_empty() || !tx.shutdown) {
                        tx.err = Some("TCP connection closed".to_string());
                    }
                    tx.waker.take()
                };
                if let Some(w) = w1 {
                    w.wake();
                }
                if let Some(w) = w2 {
                    w.wake();
                }
            } else {
                aidx += 1;
            }
        }

        if need_egress_poll {
            iface.poll(to_smol_instant(Instant::now()), &mut device, &mut sockets);
        }

        device.flush_to_port(&port);

        if stack_wake.take_pending() {
            continue;
        }
        let delay = iface
            .poll_delay(to_smol_instant(Instant::now()), &sockets)
            .map(|d| Duration::from_micros(d.total_micros()))
            .unwrap_or(Duration::from_millis(100))
            .min(Duration::from_millis(100));
        if !delay.is_zero() {
            std::thread::park_timeout(delay);
        }
    }

    for mut pc in pending_connects {
        if let Some(tx) = pc.reply_tx.take() {
            let _ = tx.send(Err(anyhow!("userspace session stopped")));
        }
    }
    for conn in active_conns {
        let w1 = {
            let mut rx = conn.bridge.rx.lock().unwrap();
            rx.eof = true;
            rx.waker.take()
        };
        let w2 = {
            let mut tx = conn.bridge.tx.lock().unwrap();
            if tx.err.is_none() {
                tx.err = Some("userspace session stopped".to_string());
            }
            tx.waker.take()
        };
        if let Some(w) = w1 {
            w.wake();
        }
        if let Some(w) = w2 {
            w.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn two_userspace_stacks_exchange_multimegabyte_tcp_streams_with_packet_loss() {
        let stop = Arc::new(AtomicBool::new(false));
        let session_stop = Arc::new(AtomicBool::new(false));

        let ip_a = Ipv4Addr::new(10, 66, 0, 10);
        let ip_b = Ipv4Addr::new(10, 66, 0, 20);
        let listen_port = 39662u16;

        let (port_a, handle_a, th_a) = UserspaceNetStack::start(
            ip_a,
            1340,
            0,
            Arc::clone(&stop),
            Arc::clone(&session_stop),
        )
        .unwrap();
        let (port_b, handle_b, th_b) = UserspaceNetStack::start(
            ip_b,
            1340,
            listen_port,
            Arc::clone(&stop),
            Arc::clone(&session_stop),
        )
        .unwrap();

        // Pump raw IPv4 packets between A and B, dropping every 100th packet to exercise CUBIC/SACK recovery.
        let forward_ab = {
            let pa = Arc::clone(&port_a);
            let pb = Arc::clone(&port_b);
            let st = Arc::clone(&stop);
            let sst = Arc::clone(&session_stop);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                let mut seq = 0u64;
                while let Ok(n) = pa.read_to_wire(&mut buf, &st, &sst) {
                    seq += 1;
                    if seq % 100 == 42 {
                        continue;
                    }
                    pb.push_from_wire(&buf[..n]);
                }
            })
        };
        let forward_ba = {
            let pa = Arc::clone(&port_a);
            let pb = Arc::clone(&port_b);
            let st = Arc::clone(&stop);
            let sst = Arc::clone(&session_stop);
            std::thread::spawn(move || {
                let mut buf = vec![0u8; 4096];
                let mut seq = 0u64;
                while let Ok(n) = pb.read_to_wire(&mut buf, &st, &sst) {
                    seq += 1;
                    if seq % 100 == 77 {
                        continue;
                    }
                    pa.push_from_wire(&buf[..n]);
                }
            })
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let accept_task = tokio::spawn(async move {
                let mut received = Vec::new();
                for _ in 0..2 {
                    let (mut stream, remote) = handle_b.accept().await.expect("accepted");
                    assert_eq!(remote.ip(), IpAddr::V4(ip_a));
                    received.push(tokio::spawn(async move {
                        let mut data = Vec::new();
                        stream.read_to_end(&mut data).await.unwrap();
                        data
                    }));
                }
                let mut out = Vec::new();
                for j in received {
                    out.push(j.await.unwrap());
                }
                out
            });

            let payload_len = 1024 * 1024usize;
            let expected: Vec<u8> = (0..payload_len)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
                .collect();

            let mut send_tasks = Vec::new();
            for _ in 0..2 {
                let h = Arc::clone(&handle_a);
                let data = expected.clone();
                send_tasks.push(tokio::spawn(async move {
                    let mut stream = h.connect(ip_b, listen_port).await.expect("connected");
                    stream.write_all(&data).await.unwrap();
                    stream.shutdown().await.unwrap();
                }));
            }
            for s in send_tasks {
                s.await.unwrap();
            }

            let all_rx = tokio::time::timeout(Duration::from_secs(15), accept_task)
                .await
                .expect("transfers complete within timeout")
                .unwrap();
            assert_eq!(all_rx.len(), 2);
            for rx in all_rx {
                assert_eq!(rx.len(), expected.len());
                assert_eq!(rx, expected);
            }
        });

        session_stop.store(true, Ordering::SeqCst);
        port_a.notify_shutdown();
        port_b.notify_shutdown();
        let _ = forward_ab.join();
        let _ = forward_ba.join();
        let _ = th_a.join();
        let _ = th_b.join();
    }
}
