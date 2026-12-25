//! Xray-core v26.12.22's `turn` finalmask: a client-only UDP mask that
//! carries datagrams through a shared TURN allocation on a configured server.
mod stun;

use crate::SocketProtector;
use quinn::{udp, AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::poll_fn,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering},
        Arc, Mutex, Weak,
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::ReadBuf,
    net::UdpSocket,
    sync::{oneshot, watch, Notify},
};
use zeroize::Zeroizing;

use stun::{
    AuthAttrs, Message, ATTR_DATA, ATTR_LIFETIME, ATTR_NONCE, ATTR_REALM, ATTR_XOR_PEER_ADDRESS,
    ATTR_XOR_RELAYED_ADDRESS, CLASS_ERROR, CLASS_INDICATION, CLASS_REQUEST, CLASS_SUCCESS,
    HEADER_LEN, METHOD_ALLOCATE, METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA,
    METHOD_REFRESH, METHOD_SEND,
};

pub use stun::parse_server;
pub(crate) use stun::resolve_server;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const MIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_LIFETIME: u64 = 600;
const MIN_LIFETIME: u64 = 60;
const MAX_LIFETIME: u64 = 3600;
const DEFAULT_IDLE: u64 = 300;
const MIN_IDLE: u64 = 1;
const TICK_INTERVAL: Duration = Duration::from_secs(2);
const PERM_LIFETIME: Duration = Duration::from_secs(300);
const PERM_RENEW: Duration = Duration::from_secs(60);
const CHAN_LIFETIME: Duration = Duration::from_secs(300);
const CHAN_RENEW: Duration = Duration::from_secs(60);
const BIND_AFTER: u32 = 4;
const BIND_RETRY: Duration = Duration::from_secs(30);
const MAX_PERM_BATCH: usize = 8;
const CHANNEL_MIN: u16 = 0x4000;
const CHANNEL_MAX: u16 = 0x7fff;
const MAX_PACKET_SIZE: usize = 65507 - 64;
const MAX_CONN_QUEUE: usize = 256;
const MAX_QUEUE_BACKLOG: usize = 256;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "turn: allocation closed")
}

fn timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "turn: request timeout")
}

/// One TURN server and its long-term credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnServer {
    pub server: String,
    pub username: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for TurnServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnServer")
            .field("server", &self.server)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The `turn` UDP mask's client settings.
#[derive(Clone, PartialEq, Eq)]
pub struct TurnConfig {
    pub servers: Vec<TurnServer>,
    pub timeout_ms: i64,
    pub lifetime_secs: i64,
    pub idle_secs: i64,
    pub no_channel_bind: bool,
    /// Optional socket options applied to the TURN allocation UDP socket,
    /// mirroring the carrier's `sockopt`.
    pub socket_options: Option<Arc<crate::SocketOptions>>,
    /// Network-change signal: a fresh protected socket and a new allocation are
    /// made on the same TURN server; failure closes the allocation.
    pub network_changes: Option<crate::NetworkChanges>,
}

impl fmt::Debug for TurnConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnConfig")
            .field("servers", &self.servers)
            .field("timeout_ms", &self.timeout_ms)
            .field("lifetime_secs", &self.lifetime_secs)
            .field("idle_secs", &self.idle_secs)
            .field("no_channel_bind", &self.no_channel_bind)
            .field("socket_options", &self.socket_options)
            .field("network_changes", &self.network_changes.is_some())
            .finish()
    }
}

impl TurnConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.servers.is_empty() {
            return Err(invalid("turn: no server configured"));
        }
        for server in &self.servers {
            parse_server(&server.server).map_err(|error| {
                invalid(format!(
                    "invalid \"servers\" entry: {}: {error}",
                    server.server
                ))
            })?;
            if server.username.is_empty() || server.password.is_empty() {
                return Err(invalid(format!(
                    "\"username\" and \"password\" are required for {}",
                    server.server
                )));
            }
        }
        Ok(())
    }

    fn timeout(&self) -> Duration {
        if self.timeout_ms <= 0 {
            return DEFAULT_TIMEOUT;
        }
        clamp_duration(
            Duration::from_millis(self.timeout_ms as u64),
            MIN_TIMEOUT,
            MAX_TIMEOUT,
        )
    }

    fn requested_lifetime(&self) -> Duration {
        if self.lifetime_secs <= 0 {
            return Duration::from_secs(DEFAULT_LIFETIME);
        }
        clamp_duration(
            Duration::from_secs(self.lifetime_secs as u64),
            Duration::from_secs(MIN_LIFETIME),
            Duration::from_secs(MAX_LIFETIME),
        )
    }

    fn idle(&self) -> Duration {
        if self.idle_secs <= 0 {
            return Duration::from_secs(DEFAULT_IDLE);
        }
        clamp_duration(
            Duration::from_secs(self.idle_secs as u64),
            Duration::from_secs(MIN_IDLE),
            Duration::from_secs(MAX_LIFETIME),
        )
    }
}

fn clamp_duration(duration: Duration, low: Duration, high: Duration) -> Duration {
    duration.clamp(low, high)
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// One allocation shared by every connection made from the same config.
struct Entry {
    state: Mutex<EntryState>,
    notify: Notify,
}

struct EntryState {
    allocation: Option<Arc<Allocation>>,
    building: bool,
    last_error: Option<(io::ErrorKind, String)>,
}

fn entries() -> &'static Mutex<HashMap<String, Arc<Entry>>> {
    static ENTRIES: std::sync::OnceLock<Mutex<HashMap<String, Arc<Entry>>>> =
        std::sync::OnceLock::new();
    ENTRIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn entry_for(key: &str) -> Arc<Entry> {
    let mut map = entries().lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = map.get(key) {
        return entry.clone();
    }
    let entry = Arc::new(Entry {
        state: Mutex::new(EntryState {
            allocation: None,
            building: false,
            last_error: None,
        }),
        notify: Notify::new(),
    });
    map.insert(key.to_owned(), entry.clone());
    entry
}

async fn acquire_allocation(
    config: Arc<TurnConfig>,
    protector: Option<Arc<dyn SocketProtector>>,
) -> io::Result<Arc<Allocation>> {
    config.validate()?;
    let key = format!("{:p}", Arc::as_ptr(&config));
    let entry = entry_for(&key);
    let mut waited = false;
    loop {
        let waiting = {
            let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(allocation) = &state.allocation {
                if !allocation.closed.load(Ordering::Acquire) {
                    allocation.retain();
                    return Ok(allocation.clone());
                }
            }
            if state.building {
                Some(entry.notify.notified())
            } else {
                if waited {
                    let (kind, message) = state
                        .last_error
                        .clone()
                        .unwrap_or((io::ErrorKind::Other, "turn: allocation failed".to_owned()));
                    return Err(io::Error::new(kind, message));
                }
                state.building = true;
                state.last_error = None;
                None
            }
        };
        if let Some(notified) = waiting {
            waited = true;
            notified.await;
            continue;
        }
        let built =
            Allocation::start(config.clone(), protector.clone(), Arc::downgrade(&entry)).await;
        let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        state.building = false;
        match built {
            Ok(allocation) => {
                allocation.retain();
                state.allocation = Some(allocation.clone());
                drop(state);
                entry.notify.notify_waiters();
                return Ok(allocation);
            }
            Err(error) => {
                state.last_error = Some((error.kind(), error.to_string()));
                drop(state);
                entry.notify.notify_waiters();
                return Err(error);
            }
        }
    }
}

struct PeerState {
    perm_until: Option<Instant>,
    perm_pending: bool,
    perm_failure: Option<(io::ErrorKind, String)>,
    ch: Option<u16>,
    ch_until: Option<Instant>,
    binding: bool,
    bind_next: Option<Instant>,
    sent: u32,
    last_used: Instant,
}

struct Peer {
    addr: SocketAddr,
    conns: Mutex<Vec<Weak<TurnConn>>>,
    state: Mutex<PeerState>,
    notify: Notify,
}

impl Peer {
    fn new(addr: SocketAddr) -> Self {
        Self {
            addr,
            conns: Mutex::new(Vec::new()),
            state: Mutex::new(PeerState {
                perm_until: None,
                perm_pending: false,
                perm_failure: None,
                ch: None,
                ch_until: None,
                binding: false,
                bind_next: None,
                sent: 0,
                last_used: Instant::now(),
            }),
            notify: Notify::new(),
        }
    }

    fn register(&self, conn: &Arc<TurnConn>) {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        conns.retain(|weak| weak.strong_count() > 0);
        conns.push(Arc::downgrade(conn));
    }

    fn deliver(&self, payload: &[u8]) {
        let conns = {
            let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
            conns.retain(|weak| weak.strong_count() > 0);
            conns.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
        };
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_used = Instant::now();
        for conn in conns {
            conn.push(payload);
        }
    }
}

struct ConnState {
    queue: VecDeque<Vec<u8>>,
    receiver: Option<Waker>,
    closed: bool,
}

pub(crate) struct TurnConn {
    allocation: Arc<Allocation>,
    peer: Arc<Peer>,
    state: Mutex<ConnState>,
    released: AtomicBool,
}

impl TurnConn {
    fn new(allocation: Arc<Allocation>, peer_addr: SocketAddr) -> Arc<Self> {
        let peer = allocation.peer_for(peer_addr);
        let conn = Arc::new(Self {
            allocation: allocation.clone(),
            peer: peer.clone(),
            state: Mutex::new(ConnState {
                queue: VecDeque::new(),
                receiver: None,
                closed: false,
            }),
            released: AtomicBool::new(false),
        });
        peer.register(&conn);
        conn
    }

    fn push(&self, payload: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed || state.queue.len() >= MAX_CONN_QUEUE {
            return;
        }
        state.queue.push_back(payload.to_vec());
        if let Some(waker) = state.receiver.take() {
            waker.wake();
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(payload) = state.queue.pop_front() {
            if payload.len() > buf.len() {
                return Poll::Ready(Err(invalid("turn: short buffer")));
            }
            let length = payload.len();
            buf[..length].copy_from_slice(&payload);
            return Poll::Ready(Ok(length));
        }
        if state.closed || self.allocation.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(closed_error()));
        }
        state.receiver = Some(cx.waker().clone());
        Poll::Pending
    }

    pub(crate) async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        self.allocation.send(&self.peer, payload).await
    }

    pub(crate) fn local_addr(&self) -> SocketAddr {
        let relayed = *self
            .allocation
            .relayed
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        relayed.unwrap_or(self.peer.addr)
    }

    pub(crate) fn peer_addr(&self) -> SocketAddr {
        self.peer.addr
    }
}

impl fmt::Debug for TurnConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnConn")
            .field("peer", &self.peer.addr)
            .finish_non_exhaustive()
    }
}

impl Drop for TurnConn {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        if let Some(waker) = state.receiver.take() {
            waker.wake();
        }
        drop(state);
        if !self.released.swap(true, Ordering::AcqRel) {
            self.allocation.release();
        }
    }
}

struct Allocation {
    config: Arc<TurnConfig>,
    server_index: usize,
    server: SocketAddr,
    socket: Mutex<Arc<UdpSocket>>,
    socket_gen: watch::Sender<u64>,
    protector: Option<Arc<dyn SocketProtector>>,
    entry: Weak<Entry>,
    auth: Mutex<AuthState>,
    relayed: Mutex<Option<SocketAddr>>,
    txs: Mutex<HashMap<[u8; 12], oneshot::Sender<Message>>>,
    peers: Mutex<HashMap<SocketAddr, Arc<Peer>>>,
    by_channel: Mutex<HashMap<u16, Arc<Peer>>>,
    channels: Mutex<ChannelPool>,
    refs: AtomicI32,
    idle_at: Mutex<Option<Instant>>,
    lifetime_secs: AtomicU64,
    next_refresh: Mutex<Instant>,
    closed: AtomicBool,
    done: watch::Sender<bool>,
}

struct AuthState {
    realm: String,
    nonce: String,
    key: Option<[u8; 16]>,
}

struct ChannelPool {
    next: u16,
    free: Vec<u16>,
}

enum RequestAttr {
    Lifetime(u32),
    Peer(SocketAddr),
    Channel(u16),
    Data(Vec<u8>),
}

fn encode_attrs(attrs: &[RequestAttr], txid: &[u8; 12]) -> Vec<(u16, Vec<u8>)> {
    attrs
        .iter()
        .map(|attr| match attr {
            RequestAttr::Lifetime(seconds) => (ATTR_LIFETIME, seconds.to_be_bytes().to_vec()),
            RequestAttr::Peer(address) => (
                ATTR_XOR_PEER_ADDRESS,
                stun::xor_address_value(*address, txid),
            ),
            RequestAttr::Channel(channel) => (
                stun::ATTR_CHANNEL_NUMBER,
                ((*channel as u32) << 16).to_be_bytes().to_vec(),
            ),
            RequestAttr::Data(data) => (ATTR_DATA, data.clone()),
        })
        .collect()
}

impl Allocation {
    async fn start(
        config: Arc<TurnConfig>,
        protector: Option<Arc<dyn SocketProtector>>,
        entry: Weak<Entry>,
    ) -> io::Result<Arc<Self>> {
        let mut last_error = None;
        for (server_index, server_cfg) in config.servers.iter().enumerate() {
            let addresses = match resolve_server(&server_cfg.server).await {
                Ok(addresses) => addresses,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            for address in addresses {
                let socket = match open_udp_socket(
                    address,
                    protector.as_deref(),
                    config.socket_options.as_deref(),
                ) {
                    Ok(socket) => socket,
                    Err(error) => {
                        last_error = Some(error);
                        continue;
                    }
                };
                let (done, _) = watch::channel(false);
                let allocation = Arc::new(Self {
                    config: config.clone(),
                    server_index,
                    server: address,
                    socket: Mutex::new(socket),
                    socket_gen: {
                        let (sender, _) = watch::channel(0u64);
                        sender
                    },
                    protector: protector.clone(),
                    entry: entry.clone(),
                    auth: Mutex::new(AuthState {
                        realm: String::new(),
                        nonce: String::new(),
                        key: None,
                    }),
                    relayed: Mutex::new(None),
                    txs: Mutex::new(HashMap::new()),
                    peers: Mutex::new(HashMap::new()),
                    by_channel: Mutex::new(HashMap::new()),
                    channels: Mutex::new(ChannelPool {
                        next: CHANNEL_MIN,
                        free: Vec::new(),
                    }),
                    refs: AtomicI32::new(0),
                    idle_at: Mutex::new(None),
                    lifetime_secs: AtomicU64::new(DEFAULT_LIFETIME),
                    next_refresh: Mutex::new(Instant::now()),
                    closed: AtomicBool::new(false),
                    done,
                });
                let reader = allocation.clone();
                tokio::spawn(async move { reader.read_loop().await });
                match allocation.allocate().await {
                    Ok(()) => {
                        let refresher = allocation.clone();
                        tokio::spawn(async move { refresher.refresh_loop().await });
                        return Ok(allocation);
                    }
                    Err(error) => {
                        allocation.stop();
                        last_error = Some(error);
                    }
                }
            }
        }
        Err(last_error.unwrap_or_else(|| invalid("turn: no server configured")))
    }

    fn timeout(&self) -> Duration {
        self.config.timeout()
    }

    fn current_socket(&self) -> Arc<UdpSocket> {
        self.socket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn retain(&self) {
        self.refs.fetch_add(1, Ordering::AcqRel);
        *self.idle_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn release(&self) {
        let remaining = self.refs.fetch_sub(1, Ordering::AcqRel) - 1;
        if remaining > 0 {
            return;
        }
        *self.idle_at.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + self.config.idle());
    }

    fn stop(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.done.send_replace(true);
        if let Some(entry) = self.entry.upgrade() {
            let mut state = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if state
                .allocation
                .as_ref()
                .is_some_and(|allocation| std::ptr::eq(allocation.as_ref(), self))
            {
                state.allocation = None;
            }
        }
    }

    fn wait_done(&self) -> impl std::future::Future<Output = ()> + '_ {
        let mut receiver = self.done.subscribe();
        async move {
            let _ = receiver.wait_for(|done| *done).await;
        }
    }

    fn peer_for(&self, addr: SocketAddr) -> Arc<Peer> {
        let addr = canonical(addr);
        let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = peers.get(&addr) {
            return peer.clone();
        }
        let peer = Arc::new(Peer::new(addr));
        peers.insert(addr, peer.clone());
        peer
    }

    fn auth_snapshot(&self) -> (String, String, Option<[u8; 16]>) {
        let auth = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        (auth.realm.clone(), auth.nonce.clone(), auth.key)
    }

    fn build_request(&self, method: u16, attrs: &[RequestAttr], txid: &[u8; 12]) -> Vec<u8> {
        let encoded = encode_attrs(attrs, txid);
        let (realm, nonce, key) = self.auth_snapshot();
        let username = &self.config.servers[self.server_index].username;
        if let Some(key) = key {
            if !realm.is_empty() && !nonce.is_empty() {
                let auth = AuthAttrs {
                    username,
                    realm: &realm,
                    nonce: &nonce,
                    key: &key,
                };
                return stun::build(method, CLASS_REQUEST, *txid, &encoded, Some(&auth));
            }
        }
        stun::build(method, CLASS_REQUEST, *txid, &encoded, None)
    }

    fn next_txid() -> [u8; 12] {
        let mut txid = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut txid);
        txid
    }

    async fn call(
        &self,
        method: u16,
        attrs: &[RequestAttr],
        timeout: Duration,
    ) -> io::Result<Message> {
        let txid = Self::next_txid();
        let raw = self.build_request(method, attrs, &txid);
        self.round_trip(&raw, txid, timeout).await
    }

    async fn call_auth(&self, method: u16, attrs: &[RequestAttr]) -> io::Result<Message> {
        let response = self.call(method, attrs, self.timeout()).await?;
        if response.class != CLASS_ERROR {
            return Ok(response);
        }
        if response.error_code().map(|(code, _)| code) == Some(438) {
            self.authorize(&response)?;
            return self.call(method, attrs, self.timeout()).await;
        }
        Ok(response)
    }

    async fn round_trip(
        &self,
        raw: &[u8],
        txid: [u8; 12],
        timeout: Duration,
    ) -> io::Result<Message> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        let (sender, mut receiver) = oneshot::channel();
        self.txs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(txid, sender);
        let result = self.round_trip_inner(raw, &mut receiver, timeout).await;
        self.txs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&txid);
        result
    }

    async fn round_trip_inner(
        &self,
        raw: &[u8],
        receiver: &mut oneshot::Receiver<Message>,
        timeout: Duration,
    ) -> io::Result<Message> {
        let end = Instant::now() + timeout;
        let mut rto = Duration::from_millis(400);
        let mut done = self.done.subscribe();
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(closed_error());
            }
            self.current_socket().send_to(raw, self.server).await?;
            let timed_out = tokio::select! {
                biased;
                _ = done.wait_for(|done| *done) => return Err(closed_error()),
                response = &mut *receiver => {
                    return match response {
                        Ok(message) => Ok(message),
                        Err(_) => Err(closed_error()),
                    };
                }
                _ = tokio::time::sleep(rto) => true,
            };
            if timed_out {
                if Instant::now() >= end {
                    return Err(timeout_error());
                }
                rto = (rto * 2).min(Duration::from_secs(2));
            }
        }
    }

    fn authorize(&self, response: &Message) -> io::Result<()> {
        let mut nonce = response
            .get(ATTR_NONCE)
            .map(|value| String::from_utf8_lossy(value).into_owned())
            .ok_or_else(|| invalid("turn: nonce missing"))?;
        if nonce.is_empty() {
            return Err(invalid("turn: nonce missing"));
        }
        let realm = response
            .get(ATTR_REALM)
            .map(|value| String::from_utf8_lossy(value).into_owned());
        let mut auth = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(realm) = realm.filter(|realm| !realm.is_empty()) {
            auth.realm = realm;
        }
        if auth.realm.is_empty() {
            return Err(invalid("turn: realm missing"));
        }
        if nonce.is_empty() {
            nonce = auth.nonce.clone();
        }
        let server = &self.config.servers[self.server_index];
        auth.key = Some(stun::long_term_key(
            &server.username,
            &auth.realm,
            &server.password,
        ));
        auth.nonce = nonce;
        Ok(())
    }

    fn response_error(operation: &str, response: &Message) -> io::Error {
        let (code, reason) = response.error_code().unwrap_or((0, String::new()));
        io::Error::other(format!("turn: {operation} rejected: {code} {reason}"))
    }

    async fn allocate(&self) -> io::Result<()> {
        let deadline = Instant::now() + self.timeout();
        let lifetime = self.config.requested_lifetime().as_secs() as u32;
        for _ in 0..3 {
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(200));
            let txid = Self::next_txid();
            let encoded = vec![
                (stun::ATTR_REQUESTED_TRANSPORT, vec![17, 0, 0, 0]),
                (ATTR_LIFETIME, lifetime.to_be_bytes().to_vec()),
            ];
            let (realm, nonce, key) = self.auth_snapshot();
            let username = &self.config.servers[self.server_index].username;
            let raw = if let Some(key) = key {
                if !realm.is_empty() && !nonce.is_empty() {
                    let auth = AuthAttrs {
                        username,
                        realm: &realm,
                        nonce: &nonce,
                        key: &key,
                    };
                    stun::build(METHOD_ALLOCATE, CLASS_REQUEST, txid, &encoded, Some(&auth))
                } else {
                    stun::build(METHOD_ALLOCATE, CLASS_REQUEST, txid, &encoded, None)
                }
            } else {
                stun::build(METHOD_ALLOCATE, CLASS_REQUEST, txid, &encoded, None)
            };
            let response = self.round_trip(&raw, txid, remaining).await?;
            if response.class == CLASS_SUCCESS {
                let relayed = response
                    .xor_address(ATTR_XOR_RELAYED_ADDRESS)
                    .ok_or_else(|| invalid("turn: relayed address missing"))?;
                *self.relayed.lock().unwrap_or_else(|e| e.into_inner()) = Some(canonical(relayed));
                let life = response
                    .lifetime()
                    .filter(|seconds| *seconds > 0)
                    .map(u64::from)
                    .unwrap_or(DEFAULT_LIFETIME);
                let lifetime = clamp_duration(
                    Duration::from_secs(life),
                    Duration::from_secs(MIN_LIFETIME),
                    Duration::from_secs(MAX_LIFETIME),
                );
                self.lifetime_secs
                    .store(lifetime.as_secs(), Ordering::Release);
                *self.next_refresh.lock().unwrap_or_else(|e| e.into_inner()) =
                    Instant::now() + lifetime * 2 / 3;
                return Ok(());
            }
            let code = response.error_code().map(|(code, _)| code);
            if code != Some(401) && code != Some(438) {
                return Err(Self::response_error("allocate", &response));
            }
            self.authorize(&response)?;
        }
        Err(io::Error::other("turn: authentication failed"))
    }

    async fn refresh(&self) -> io::Result<()> {
        let lifetime = self.lifetime_secs.load(Ordering::Acquire);
        let response = self
            .call_auth(METHOD_REFRESH, &[RequestAttr::Lifetime(lifetime as u32)])
            .await?;
        if response.class != CLASS_SUCCESS {
            return Err(Self::response_error("refresh", &response));
        }
        if let Some(seconds) = response.lifetime().filter(|seconds| *seconds > 0) {
            let life = clamp_duration(
                Duration::from_secs(u64::from(seconds)),
                Duration::from_secs(MIN_LIFETIME),
                Duration::from_secs(MAX_LIFETIME),
            );
            self.lifetime_secs.store(life.as_secs(), Ordering::Release);
        }
        let life = Duration::from_secs(self.lifetime_secs.load(Ordering::Acquire));
        *self.next_refresh.lock().unwrap_or_else(|e| e.into_inner()) =
            Instant::now() + life * 2 / 3;
        Ok(())
    }

    async fn deallocate(&self) {
        let txid = Self::next_txid();
        let raw = self.build_request(METHOD_REFRESH, &[RequestAttr::Lifetime(0)], &txid);
        let _ = self.current_socket().send_to(&raw, self.server).await;
    }

    async fn permission(&self, addresses: &[SocketAddr]) -> io::Result<()> {
        if addresses.is_empty() {
            return Ok(());
        }
        let attrs: Vec<RequestAttr> = addresses
            .iter()
            .map(|address| RequestAttr::Peer(*address))
            .collect();
        let response = self.call_auth(METHOD_CREATE_PERMISSION, &attrs).await?;
        if response.class != CLASS_SUCCESS {
            return Err(Self::response_error("create permission", &response));
        }
        Ok(())
    }

    async fn ensure_permission(&self, peer: &Arc<Peer>) -> io::Result<()> {
        loop {
            let now = Instant::now();
            let create = {
                let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
                if state
                    .perm_until
                    .is_some_and(|until| now + PERM_RENEW < until)
                {
                    return Ok(());
                }
                if state.perm_pending {
                    false
                } else {
                    state.perm_pending = true;
                    state.perm_failure = None;
                    true
                }
            };
            if create {
                let result = self.permission(&[peer.addr]).await;
                let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
                state.perm_pending = false;
                if result.is_ok() {
                    state.perm_until = Some(Instant::now() + PERM_LIFETIME);
                } else if let Err(error) = &result {
                    state.perm_failure = Some((error.kind(), error.to_string()));
                }
                drop(state);
                peer.notify.notify_waiters();
                return result;
            }
            let notified = peer.notify.notified();
            tokio::pin!(notified);
            let mut done = self.done.subscribe();
            tokio::select! {
                biased;
                _ = &mut notified => {}
                _ = tokio::time::sleep(self.timeout()) => return Err(timeout_error()),
                _ = done.wait_for(|done| *done) => return Err(closed_error()),
            }
            let state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if state
                .perm_until
                .is_some_and(|until| now + PERM_RENEW < until)
            {
                return Ok(());
            }
            if !state.perm_pending {
                if let Some((kind, message)) = &state.perm_failure {
                    return Err(io::Error::new(*kind, message.clone()));
                }
                return Err(io::Error::other(format!(
                    "turn: permission denied for {}",
                    peer.addr
                )));
            }
        }
    }

    async fn channel_bind(&self, channel: u16, peer: SocketAddr) -> io::Result<()> {
        let response = self
            .call_auth(
                METHOD_CHANNEL_BIND,
                &[RequestAttr::Channel(channel), RequestAttr::Peer(peer)],
            )
            .await?;
        if response.class != CLASS_SUCCESS {
            return Err(Self::response_error("channel bind", &response));
        }
        Ok(())
    }

    fn take_channel(&self) -> Option<u16> {
        let mut pool = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(channel) = pool.free.pop() {
            return Some(channel);
        }
        if pool.next > CHANNEL_MAX {
            return None;
        }
        let channel = pool.next;
        pool.next += 1;
        Some(channel)
    }

    fn free_channel(&self, channel: u16) {
        let mut pool = self.channels.lock().unwrap_or_else(|e| e.into_inner());
        if !pool.free.contains(&channel) {
            pool.free.push(channel);
        }
    }

    fn bind_async(self: &Arc<Self>, peer: &Arc<Peer>) {
        if self.config.no_channel_bind {
            return;
        }
        {
            let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if state.binding || state.ch.is_some() || state.bind_next.is_some_and(|next| now < next)
            {
                return;
            }
            state.binding = true;
        }
        let allocation = self.clone();
        let peer = peer.clone();
        tokio::spawn(async move {
            let Some(channel) = allocation.take_channel() else {
                peer.state.lock().unwrap_or_else(|e| e.into_inner()).binding = false;
                return;
            };
            allocation
                .by_channel
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(channel, peer.clone());
            let result = allocation.channel_bind(channel, peer.addr).await;
            let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            state.binding = false;
            if result.is_ok() {
                state.ch = Some(channel);
                state.ch_until = Some(Instant::now() + CHAN_LIFETIME);
            } else {
                state.bind_next = Some(Instant::now() + BIND_RETRY);
            }
            drop(state);
            if result.is_err() {
                allocation
                    .by_channel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&channel);
                allocation.free_channel(channel);
            }
        });
    }

    async fn send(self: &Arc<Self>, peer: &Arc<Peer>, payload: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        if payload.is_empty() {
            return Ok(0);
        }
        if payload.len() > MAX_PACKET_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "turn: packet too large",
            ));
        }
        let now = Instant::now();
        let (sent, channel) = {
            let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            state.last_used = now;
            state.sent = state.sent.saturating_add(1);
            let channel = state
                .ch
                .filter(|_| state.ch_until.is_some_and(|until| now < until));
            (state.sent, channel)
        };
        if let Some(channel) = channel {
            let packet = stun::encode_channel(channel, payload);
            if self
                .current_socket()
                .send_to(&packet, self.server)
                .await
                .is_ok()
            {
                return Ok(payload.len());
            }
            let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.ch == Some(channel) {
                state.ch = None;
            }
        }
        self.ensure_permission(peer).await?;
        if sent >= BIND_AFTER {
            self.bind_async(peer);
        }
        let txid = Self::next_txid();
        let attrs = [
            RequestAttr::Data(payload.to_vec()),
            RequestAttr::Peer(peer.addr),
        ];
        let encoded = encode_attrs(&attrs, &txid);
        let raw = stun::build(METHOD_SEND, CLASS_INDICATION, txid, &encoded, None);
        self.current_socket().send_to(&raw, self.server).await?;
        Ok(payload.len())
    }

    async fn read_loop(self: Arc<Self>) {
        let mut buffer = vec![0u8; 65536];
        let mut done = self.done.subscribe();
        let mut socket_gen = self.socket_gen.subscribe();
        let mut socket = self.current_socket();
        loop {
            let received = tokio::select! {
                biased;
                _ = done.wait_for(|done| *done) => break,
                changed = socket_gen.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    socket = self.current_socket();
                    continue;
                }
                received = socket.recv_from(&mut buffer) => received,
            };
            let Ok((length, _)) = received else {
                self.stop();
                break;
            };
            if length == 0 {
                continue;
            }
            let packet = &buffer[..length];
            if packet.len() >= HEADER_LEN
                && packet.len() >= 8
                && u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]])
                    == stun::MAGIC_COOKIE
            {
                if let Some(message) = Message::parse(packet) {
                    self.handle_message(message);
                }
            } else if stun::is_channel_data(packet) {
                self.handle_channel(packet);
            }
        }
    }

    fn handle_message(&self, message: Message) {
        match message.class {
            CLASS_SUCCESS | CLASS_ERROR => {
                let sender = self
                    .txs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&message.txid);
                if let Some(sender) = sender {
                    let _ = sender.send(message);
                }
            }
            CLASS_INDICATION if message.method == METHOD_DATA => {
                let Some(peer) = message.xor_address(ATTR_XOR_PEER_ADDRESS) else {
                    return;
                };
                let Some(data) = message.get(ATTR_DATA) else {
                    return;
                };
                self.deliver(peer, data);
            }
            _ => {}
        }
    }

    fn handle_channel(&self, packet: &[u8]) {
        let Some((channel, payload)) = stun::parse_channel(packet) else {
            return;
        };
        let peer = self
            .by_channel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&channel)
            .cloned();
        let Some(peer) = peer else {
            return;
        };
        self.deliver(peer.addr, payload);
    }

    fn deliver(&self, address: SocketAddr, payload: &[u8]) {
        let address = canonical(address);
        let peer = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&address)
            .cloned();
        if let Some(peer) = peer {
            peer.deliver(payload);
        }
    }

    /// A network change moves the allocation to a fresh protected socket on
    /// the same TURN server: a new Allocate, then permissions and channel
    /// bindings for every live peer. Any failure closes the allocation, so no
    /// traffic continues on the old network.
    async fn rebind(self: &Arc<Self>) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        let socket = open_udp_socket(
            self.server,
            self.protector.as_deref(),
            self.config.socket_options.as_deref(),
        )?;
        *self.socket.lock().unwrap_or_else(|e| e.into_inner()) = socket;
        self.socket_gen.send_modify(|generation| {
            *generation = generation.wrapping_add(1);
        });
        {
            let mut auth = self.auth.lock().unwrap_or_else(|e| e.into_inner());
            auth.realm.clear();
            auth.nonce.clear();
            auth.key = None;
        }
        *self.relayed.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let peers: Vec<Arc<Peer>> = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for peer in &peers {
            let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            state.ch = None;
            state.ch_until = None;
            state.perm_until = None;
            state.perm_pending = false;
            state.perm_failure = None;
            state.binding = false;
            state.bind_next = None;
        }
        self.by_channel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        {
            let mut pool = self.channels.lock().unwrap_or_else(|e| e.into_inner());
            pool.next = CHANNEL_MIN;
            pool.free.clear();
        }
        self.allocate().await?;
        let active: Vec<Arc<Peer>> = peers
            .into_iter()
            .filter(|peer| {
                let mut conns = peer.conns.lock().unwrap_or_else(|e| e.into_inner());
                conns.retain(|weak| weak.strong_count() > 0);
                !conns.is_empty()
            })
            .collect();
        for peer in &active {
            self.ensure_permission(peer).await?;
        }
        if !self.config.no_channel_bind {
            for peer in &active {
                let channel = self
                    .take_channel()
                    .ok_or_else(|| invalid("turn: no channel available"))?;
                self.by_channel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(channel, peer.clone());
                let result = self.channel_bind(channel, peer.addr).await;
                let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
                match result {
                    Ok(()) => {
                        state.ch = Some(channel);
                        state.ch_until = Some(Instant::now() + CHAN_LIFETIME);
                    }
                    Err(error) => {
                        drop(state);
                        self.by_channel
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&channel);
                        self.free_channel(channel);
                        return Err(error);
                    }
                }
            }
        }
        Ok(())
    }

    async fn refresh_loop(self: Arc<Self>) {
        let mut done = self.done.subscribe();
        let mut network = self
            .config
            .network_changes
            .as_ref()
            .map(|changes| changes.follow());
        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        let mut failures = 0u32;
        loop {
            let rebind = tokio::select! {
                biased;
                _ = done.wait_for(|done| *done) => return,
                _ = wait_network(&mut network) => {
                    if let Some(receiver) = &mut network {
                        drop(receiver.borrow_and_update());
                        true
                    } else {
                        false
                    }
                }
                _ = ticker.tick() => false,
            };
            if rebind {
                if self.rebind().await.is_err() {
                    self.stop();
                    return;
                }
                failures = 0;
                continue;
            }
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let now = Instant::now();
            let refresh_due = *self.next_refresh.lock().unwrap_or_else(|e| e.into_inner()) <= now;
            if refresh_due {
                match self.refresh().await {
                    Ok(()) => failures = 0,
                    Err(_) => {
                        failures += 1;
                        if failures >= 3 {
                            self.stop();
                            return;
                        }
                        *self.next_refresh.lock().unwrap_or_else(|e| e.into_inner()) =
                            now + TICK_INTERVAL;
                    }
                }
                continue;
            }
            let idle_due = self.refs.load(Ordering::Acquire) == 0
                && self
                    .idle_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some_and(|idle| now >= idle);
            if idle_due {
                self.deallocate().await;
                self.stop();
                return;
            }
            self.maintain(now).await;
        }
    }

    async fn maintain(self: &Arc<Self>, now: Instant) {
        let peers: Vec<Arc<Peer>> = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let idle = self.config.idle();
        let mut permission_peers = Vec::new();
        let mut channel_peer = None;
        let mut evict = Vec::new();
        for peer in &peers {
            let state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
            let active = {
                let mut conns = peer.conns.lock().unwrap_or_else(|e| e.into_inner());
                conns.retain(|weak| weak.strong_count() > 0);
                !conns.is_empty()
            };
            let need_permission = active
                && (state.perm_until.is_none() || now + PERM_RENEW > state.perm_until.unwrap())
                && !state.perm_pending;
            let rebind = active
                && state.ch.is_some()
                && state.ch_until.is_some_and(|until| now + CHAN_RENEW > until)
                && channel_peer.is_none();
            let idle_out = !active && now.duration_since(state.last_used) > idle;
            if rebind {
                channel_peer = Some(peer.clone());
            }
            if need_permission {
                permission_peers.push(peer.clone());
            }
            if idle_out {
                evict.push(peer.clone());
            }
        }
        for peer in evict {
            let channel = {
                let mut state = peer.state.lock().unwrap_or_else(|e| e.into_inner());
                state.ch.take()
            };
            let mut peers = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            peers.remove(&peer.addr);
            drop(peers);
            if let Some(channel) = channel {
                self.by_channel
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&channel);
                self.free_channel(channel);
            }
        }
        if permission_peers.len() > MAX_PERM_BATCH {
            permission_peers.truncate(MAX_PERM_BATCH);
        }
        if !permission_peers.is_empty() {
            let addresses: Vec<SocketAddr> =
                permission_peers.iter().map(|peer| peer.addr).collect();
            if self.permission(&addresses).await.is_ok() {
                for peer in &permission_peers {
                    peer.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .perm_until = Some(Instant::now() + PERM_LIFETIME);
                }
            } else {
                for peer in &permission_peers {
                    let ok = self.permission(&[peer.addr]).await.is_ok();
                    peer.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .perm_until = Some(if ok {
                        Instant::now() + PERM_LIFETIME
                    } else {
                        Instant::now()
                    });
                }
            }
        }
        if let Some(peer) = channel_peer {
            let channel = peer.state.lock().unwrap_or_else(|e| e.into_inner()).ch;
            if let Some(channel) = channel {
                if self.channel_bind(channel, peer.addr).await.is_ok() {
                    peer.state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .ch_until = Some(Instant::now() + CHAN_LIFETIME);
                }
            }
        }
    }
}

fn open_udp_socket(
    peer: SocketAddr,
    protector: Option<&dyn SocketProtector>,
    options: Option<&crate::SocketOptions>,
) -> io::Result<Arc<UdpSocket>> {
    let bind = if peer.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };
    let socket = StdUdpSocket::bind(bind)?;
    crate::protect_std_udp_socket(&socket, protector)
        .map_err(|error| io::Error::other(error.to_string()))?;
    if let Some(options) = options {
        options
            .apply(crate::SocketHandle::from_std_udp_socket(&socket), None)
            .map_err(|error| io::Error::other(error.to_string()))?;
    }
    socket.set_nonblocking(true)?;
    Ok(Arc::new(UdpSocket::from_std(socket)?))
}

/// Opens a per-peer TURN connection, retaining the shared allocation.
pub(crate) async fn connect(
    config: &Arc<TurnConfig>,
    peer: SocketAddr,
    protector: Option<Arc<dyn SocketProtector>>,
) -> io::Result<Arc<TurnConn>> {
    let allocation = acquire_allocation(config.clone(), protector).await?;
    Ok(TurnConn::new(allocation, canonical(peer)))
}

async fn wait_network(receiver: &mut Option<watch::Receiver<u64>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

struct OutState {
    queue: VecDeque<Vec<u8>>,
    waiters: Vec<Waker>,
    closed: bool,
}

/// A TURN connection exposed as a QUIC datagram socket (and used by
/// `MaskedUdpSocket`).
pub(crate) struct TurnUdpSocket {
    conn: Arc<TurnConn>,
    out: Arc<Mutex<OutState>>,
    notify: Arc<Notify>,
}

impl fmt::Debug for TurnUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnUdpSocket")
            .field("peer", &self.conn.peer.addr)
            .finish_non_exhaustive()
    }
}

impl TurnUdpSocket {
    pub(crate) fn new(conn: Arc<TurnConn>) -> Arc<Self> {
        let out = Arc::new(Mutex::new(OutState {
            queue: VecDeque::new(),
            waiters: Vec::new(),
            closed: false,
        }));
        let notify = Arc::new(Notify::new());
        let socket = Arc::new(Self {
            conn,
            out: out.clone(),
            notify: notify.clone(),
        });
        let writer_conn = socket.conn.clone();
        tokio::spawn(async move {
            loop {
                let payload = {
                    let mut state = out.lock().unwrap_or_else(|e| e.into_inner());
                    if state.closed {
                        return;
                    }
                    let payload = state.queue.pop_front();
                    if payload.is_some() {
                        Self::wake_waiters(&mut state);
                    }
                    payload
                };
                if let Some(payload) = payload {
                    let _ = writer_conn.send(&payload).await;
                    continue;
                }
                tokio::select! {
                    _ = notify.notified() => {}
                    _ = writer_conn.allocation.wait_done() => return,
                }
            }
        });
        socket
    }

    fn wake_waiters(state: &mut OutState) {
        for waker in state.waiters.drain(..) {
            waker.wake();
        }
    }
}

impl Drop for TurnUdpSocket {
    fn drop(&mut self) {
        let mut state = self.out.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        for waker in state.waiters.drain(..) {
            waker.wake();
        }
        self.notify.notify_one();
    }
}

struct TurnPoller {
    out: Arc<Mutex<OutState>>,
}

impl fmt::Debug for TurnPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for TurnPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.out.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "turn socket closed",
            )));
        }
        if state.queue.len() < MAX_QUEUE_BACKLOG {
            return Poll::Ready(Ok(()));
        }
        if !state
            .waiters
            .iter()
            .any(|waker| waker.will_wake(cx.waker()))
        {
            state.waiters.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl AsyncUdpSocket for TurnUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(TurnPoller {
            out: self.out.clone(),
        })
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        let mut state = self.out.lock().unwrap_or_else(|e| e.into_inner());
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "turn socket closed",
            ));
        }
        if state.queue.len() >= MAX_QUEUE_BACKLOG {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        state.queue.push_back(transmit.contents.to_vec());
        drop(state);
        self.notify.notify_one();
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let slice: &mut [u8] = &mut bufs[0];
        let mut buf = ReadBuf::new(slice);
        match self.conn.poll_recv(cx, buf.initialize_unfilled()) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(length)) => {
                meta[0] = udp::RecvMeta {
                    addr: self.conn.peer.addr,
                    len: length,
                    stride: length.max(1),
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.conn.local_addr())
    }
}

#[cfg(test)]
pub(crate) mod test_server;
#[cfg(test)]
mod tests;
