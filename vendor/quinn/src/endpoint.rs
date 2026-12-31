use std::{
    cell::Cell,
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    io::IoSliceMut,
    mem,
    net::{SocketAddr, SocketAddrV6},
    pin::Pin,
    str,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};

#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))]
use crate::runtime::default_runtime;
use crate::{
    Duration, Instant,
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionError, ConnectionHandle, DatagramEvent,
    EndpointEvent, ServerConfig,
};
use rustc_hash::FxHashMap;
#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring"),))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified, mpsc};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    ConnectionEvent, EndpointConfig, IO_LOOP_BOUND, RECV_TIME_BOUND, VarInt,
    connection::Connecting, incoming::Incoming, work_limiter::WorkLimiter,
};

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().unwrap().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = std::net::UdpSocket::bind(addr)?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: std::net::UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let rc = EndpointRef::new(
            socket,
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
        );
        let driver = EndpointDriver(rc.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner: rc,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state.lock().unwrap();
        if endpoint.driver_lost || endpoint.recv_state.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if addr.is_ipv6() && !endpoint.ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(addr));
        }
        let addr = if endpoint.ipv6 {
            SocketAddr::V6(ensure_ipv6(addr))
        } else {
            addr
        };

        let (ch, conn) = endpoint
            .inner
            .connect(self.runtime.now(), config, addr, server_name)?;

        let socket = endpoint.socket.clone();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint
            .recv_state
            .connections
            .insert(ch, conn, socket, self.runtime.clone()))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state.lock().unwrap();
        inner.prev_socket = Some(mem::replace(&mut inner.socket, socket));
        inner.prev_socket_deadline = None;
        inner.ipv6 = addr.is_ipv6();

        // Update connection socket references
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Rebind(inner.socket.clone()));
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Get the local `SocketAddr` the underlying socket is bound to
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.state.lock().unwrap().socket.local_addr()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().unwrap().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock().unwrap();
        endpoint.recv_state.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            });
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock().unwrap();
                if endpoint.recv_state.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakees sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) EndpointRef);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut endpoint = self.0.state.lock().unwrap();
        if endpoint.driver.is_none() {
            endpoint.driver = Some(cx.waker().clone());
        }

        let now = endpoint.runtime.now();
        let mut keep_going = false;
        keep_going |= endpoint.drive_recv(cx, now)?;
        keep_going |= endpoint.handle_events(cx, &self.0.shared);

        if !endpoint.recv_state.incoming.is_empty() {
            self.0.shared.incoming.notify_waiters();
        }

        if self.0.shared.ref_count.load(Ordering::Relaxed) == 0
            && endpoint.recv_state.connections.is_empty()
        {
            Poll::Ready(Ok(()))
        } else {
            drop(endpoint);
            // If there is more work to do schedule the endpoint task again.
            // `wake_by_ref()` is called outside the lock to minimize
            // lock contention on a multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state.lock().unwrap();
        endpoint.driver_lost = true;
        self.0.shared.incoming.notify_waiters();
        // Drop all outgoing channels, signaling the termination of the endpoint to the associated
        // connections.
        endpoint.recv_state.connections.senders.clear();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, ConnectionError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let now = state.runtime.now();
        match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let socket = state.socket.clone();
                let runtime = state.runtime.clone();
                Ok(state
                    .recv_state
                    .connections
                    .insert(handle, conn, socket, runtime))
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &*state.socket);
                }
                Err(error.cause)
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.refused_handshakes += 1;
        let mut response_buffer = Vec::new();
        let transmit = state.inner.refuse(incoming, &mut response_buffer);
        respond(transmit, &response_buffer, &*state.socket);
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        respond(transmit, &response_buffer, &*state.socket);
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

/// How long an abandoned socket still receives after the first packet on
/// its successor. The peer's datagrams for the old path arrive for one
/// old-path delay after the peer has moved over, and a peer that validates
/// the new path first moves over a round trip later.
const PREV_SOCKET_GRACE: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub(crate) struct State {
    socket: Arc<dyn AsyncUdpSocket>,
    /// During an active migration, abandoned_socket receives traffic
    /// until [`PREV_SOCKET_GRACE`] after the first packet arrives on the new
    /// socket.
    prev_socket: Option<Arc<dyn AsyncUdpSocket>>,
    /// When `prev_socket` is let go; set by the first packet on the new socket.
    prev_socket_deadline: Option<Instant>,
    inner: proto::Endpoint,
    recv_state: RecvState,
    driver: Option<Waker>,
    ipv6: bool,
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    driver_lost: bool,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: AtomicUsize,
}

impl State {
    fn drive_recv(&mut self, cx: &mut Context, now: Instant) -> Result<bool, io::Error> {
        let get_time = || self.runtime.now();
        self.recv_state.recv_limiter.start_cycle(get_time);
        if self
            .prev_socket_deadline
            .is_some_and(|deadline| now >= deadline)
        {
            self.prev_socket = None;
            self.prev_socket_deadline = None;
        }
        let mut keep_going = false;
        if let Some(socket) = &self.prev_socket {
            match self
                .recv_state
                .poll_socket(cx, &mut self.inner, &**socket, &*self.runtime, now)
            {
                // The work limiter may end the poll with datagrams left in the
                // old socket and no waker registered on it: come back for
                // them, or they wait for an unrelated wake-up.
                Ok(poll_res) => keep_going |= poll_res.keep_going,
                Err(_) => {
                    self.prev_socket = None;
                    self.prev_socket_deadline = None;
                }
            }
        };
        let poll_res =
            self.recv_state
                .poll_socket(cx, &mut self.inner, &*self.socket, &*self.runtime, now);
        self.recv_state.recv_limiter.finish_cycle(get_time);
        let poll_res = poll_res?;
        if poll_res.received_connection_packet
            && self.prev_socket.is_some()
            && self.prev_socket_deadline.is_none()
        {
            // Traffic has arrived on self.socket: the peer knows the new path.
            // What it sent before that, and what it sends until it has moved
            // over, is still on its way to the abandoned socket, so that one
            // is kept for a while longer instead of being closed under those
            // datagrams. TODO: Account for multiple outgoing connections.
            self.prev_socket_deadline = Some(now + PREV_SOCKET_GRACE);
        }
        Ok(keep_going | poll_res.keep_going)
    }

    fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (ch, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    return false;
                }
            };

            if event.is_drained() {
                self.recv_state.connections.senders.remove(&ch);
                if self.recv_state.connections.is_empty() {
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(ch, event) else {
                continue;
            };
            // Ignoring errors from dropped connections that haven't yet been cleaned up
            let _ = self
                .recv_state
                .connections
                .senders
                .get_mut(&ch)
                .unwrap()
                .send(ConnectionEvent::Proto(ProtoEvents::One(event)));
        }

        true
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.recv_state.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(transmit: proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    _ = socket.try_send(&udp_transmit(&transmit, &response_buffer[..transmit.size]));
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// Senders for communicating with the endpoint's connections
    senders: FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>,
    /// Stored to give out clones to new ConnectionInners
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> Connecting {
        let (send, recv) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            send.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            })
            .unwrap();
        }
        self.senders.insert(handle, send);
        Connecting::new(handle, conn, self.sender.clone(), recv, socket, runtime)
    }

    fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock().unwrap();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.recv_state.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: Arc<dyn AsyncUdpSocket>,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let recv_state = RecvState::new(
            sender,
            socket.max_receive_segments(),
            socket.max_receive_batch(),
            &inner,
        );
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
                ref_count: AtomicUsize::new(0),
            },
            state: Mutex::new(State {
                socket,
                prev_socket: None,
                prev_socket_deadline: None,
                inner,
                ipv6,
                events,
                driver: None,
                driver_lost: false,
                recv_state,
                runtime,
                stats: EndpointStats::default(),
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.shared.ref_count.fetch_add(1, Ordering::Relaxed);
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        if self.shared.ref_count.fetch_sub(1, Ordering::Relaxed) > 1 {
            return;
        }

        let endpoint = &mut *self.0.state.lock().unwrap();
        // If the driver is about to be on its own, ensure it can shut down if the last
        // connection is gone.
        if let Some(task) = endpoint.driver.take() {
            task.wake();
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

// One full GRO aggregate fits in this slot. A large server batch retains
// its private storage instead of paying for it on every poll.
const MAX_RECV_SCRATCH: usize = 128 * 1024;
thread_local! {
    static RECV_SCRATCH: Cell<Box<[u8]>> = Cell::default();
}

struct RecvScratch(Box<[u8]>);

impl RecvScratch {
    fn take(size: usize) -> Self {
        debug_assert!(size <= MAX_RECV_SCRATCH);
        // Move the allocation out before invoking any callback. Reentrant
        // polls and polls during TLS teardown can use a separate allocation.
        let spare = RECV_SCRATCH.try_with(Cell::take).unwrap_or_default();
        Self(if spare.len() >= size {
            spare
        } else {
            vec![0; size].into_boxed_slice()
        })
    }
}

impl Drop for RecvScratch {
    fn drop(&mut self) {
        let _ = RECV_SCRATCH.try_with(|slot| {
            let spare = slot.take();
            slot.set(if spare.len() >= self.0.len() {
                spare
            } else {
                mem::take(&mut self.0)
            });
        });
    }
}

/// State directly involved in handling incoming packets
struct RecvState {
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
    private_recv: Option<Box<[u8]>>,
    recv_len: usize,
    /// Number of datagrams the receive buffer holds, at most `BATCH_SIZE`
    recv_batch: usize,
    recv_limiter: WorkLimiter,
    // Created lazily when two packets for one connection arrive together.
    spare_events: Option<Arc<Mutex<Vec<proto::ConnectionEvent>>>>,
}

impl RecvState {
    fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        max_receive_segments: usize,
        max_receive_batch: usize,
        endpoint: &proto::Endpoint,
    ) -> Self {
        let recv_batch = max_receive_batch.clamp(1, BATCH_SIZE);
        let recv_len = endpoint.config().get_max_udp_payload_size().min(64 * 1024) as usize
            * max_receive_segments
            * recv_batch;
        Self {
            connections: ConnectionSet {
                senders: FxHashMap::default(),
                sender,
                close: None,
            },
            incoming: VecDeque::new(),
            private_recv: None,
            recv_len,
            recv_batch,
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
            spare_events: None,
        }
    }

    fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
        now: Instant,
    ) -> Result<PollProgress, io::Error> {
        // A capped endpoint with one GRO slot otherwise initializes
        // metadata and iovecs for a full batch on every readiness event.
        if self.recv_batch == 1 {
            self.poll_batch::<1>(cx, endpoint, socket, runtime, now)
        } else {
            self.poll_batch::<BATCH_SIZE>(cx, endpoint, socket, runtime, now)
        }
    }

    fn poll_batch<const N: usize>(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
        now: Instant,
    ) -> Result<PollProgress, io::Error> {
        let mut received_connection_packet = false;
        // A capped mobile socket can still produce several consecutive
        // reads in one driver turn. Never hold events across a poll boundary.
        let senders = &self.connections.senders;
        let mut run = EventRun::new(&mut self.spare_events, |handle, events| {
            // A dropped connection can still be waiting for cleanup.
            let _ = senders[&handle].send(ConnectionEvent::Proto(events));
        });
        let batch = self.recv_batch;
        // Re-evaluate the actual socket on every poll, including the old
        // socket during a rebind. Only a built-in receiver can see reused
        // contents. All datagrams leave this poll in owned BytesMut storage.
        let size = self.recv_len;
        let shared = if size <= MAX_RECV_SCRATCH {
            socket.shared_receiver()
        } else {
            None
        };
        let mut scratch;
        let (receiver, buffer) = match shared {
            Some(receiver) => {
                scratch = RecvScratch::take(size);
                (receiver.0, &mut scratch.0[..size])
            }
            None => {
                let private = self
                    .private_recv
                    .get_or_insert_with(|| vec![0; size].into_boxed_slice());
                (socket, &mut private[..])
            }
        };
        let mut metas = [RecvMeta::default(); N];
        let mut iovs: [IoSliceMut; N] = {
            let mut bufs = buffer.chunks_mut(size / batch).map(IoSliceMut::new);

            // The buffer is chunked into `batch` items; the iovs past them
            // stay empty and are never passed to the socket.
            std::array::from_fn(|_| bufs.next().unwrap_or_else(|| IoSliceMut::new(&mut [])))
        };
        loop {
            match receiver.poll_recv(cx, &mut iovs[..batch], &mut metas[..batch]) {
                Poll::Ready(Ok(msgs)) => {
                    self.recv_limiter.record_work(msgs.max(1));
                    for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
                        let mut data: BytesMut = buf[0..meta.len].into();
                        while !data.is_empty() {
                            let buf = take_segment(&mut data, meta.stride);
                            let mut response_buffer = Vec::new();
                            match endpoint.handle(
                                now,
                                meta.addr,
                                meta.dst_ip,
                                meta.ecn.map(proto_ecn),
                                buf,
                                &mut response_buffer,
                            ) {
                                Some(DatagramEvent::NewConnection(incoming)) => {
                                    run.flush();
                                    if self.connections.close.is_none() {
                                        self.incoming.push_back(incoming);
                                    } else {
                                        let transmit =
                                            endpoint.refuse(incoming, &mut response_buffer);
                                        respond(transmit, &response_buffer, socket);
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                                    received_connection_packet = true;
                                    run.push(handle, event);
                                }
                                Some(DatagramEvent::Response(transmit)) => {
                                    run.flush();
                                    respond(transmit, &response_buffer, socket);
                                }
                                None => {}
                            }
                        }
                    }
                }
                Poll::Pending => {
                    return Ok(PollProgress {
                        received_connection_packet,
                        keep_going: false,
                    });
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    // Even a stream of ignored errors must yield to the
                    // work limiter and hand off any pending datagrams.
                    self.recv_limiter.record_work(1);
                }
                Poll::Ready(Err(e)) => {
                    return Err(e);
                }
            }
            if !self.recv_limiter.allow_work(|| runtime.now()) {
                return Ok(PollProgress {
                    received_connection_packet,
                    keep_going: true,
                });
            }
        }
    }
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("incoming", &self.incoming)
            .field("connections", &self.connections)
            .field("recv_len", &self.recv_len)
            .field("recv_limiter", &self.recv_limiter)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct PollProgress {
    /// Whether a datagram was routed to an existing connection
    received_connection_packet: bool,
    /// Whether datagram handling was interrupted early by the work limiter for fairness
    keep_going: bool,
}

// Keep the last (usually only) datagram intact. Splitting at its full length
// would promote BytesMut to shared storage just to drop the empty handle.
fn take_segment(data: &mut BytesMut, stride: usize) -> BytesMut {
    if stride == 0 || data.len() <= stride {
        mem::take(data)
    } else {
        data.split_to(stride)
    }
}

const EVENTS_PER_RUN: usize = 8;

/// One channel message. A lone packet needs no allocation for batching.
#[derive(Debug)]
pub(crate) enum ProtoEvents<T> {
    One(T),
    Many {
        events: Vec<T>,
        spare: Arc<Mutex<Vec<T>>>,
    },
}

impl<T> ProtoEvents<T> {
    pub(crate) fn deliver(self, mut consume: impl FnMut(T)) -> usize {
        match self {
            Self::One(event) => {
                consume(event);
                1
            }
            Self::Many { mut events, spare } => {
                let count = events.len();
                for event in events.drain(..) {
                    consume(event);
                }
                // Reuse at most one empty allocation per endpoint. Neither
                // driver waits for the other to return or take a spare.
                if let Ok(mut slot) = spare.try_lock() {
                    if events.capacity() > slot.capacity() {
                        *slot = events;
                    }
                }
                count
            }
        }
    }
}

/// One contiguous run within one socket poll. Flushing on Drop also covers
/// the error path, the receive work limit and migration to another socket.
struct EventRun<'a, T, F: FnMut(ConnectionHandle, ProtoEvents<T>)> {
    pending: Option<(ConnectionHandle, ProtoEvents<T>)>,
    spare: &'a mut Option<Arc<Mutex<Vec<T>>>>,
    send: F,
}

impl<'a, T, F: FnMut(ConnectionHandle, ProtoEvents<T>)> EventRun<'a, T, F> {
    fn new(spare: &'a mut Option<Arc<Mutex<Vec<T>>>>, send: F) -> Self {
        Self {
            pending: None,
            spare,
            send,
        }
    }

    fn push(&mut self, handle: ConnectionHandle, event: T) {
        if self.pending.as_ref().is_some_and(|(id, _)| *id != handle) {
            self.flush();
        }
        if let Some((_, ProtoEvents::Many { events, .. })) = &mut self.pending {
            events.push(event);
            if events.len() == EVENTS_PER_RUN {
                self.flush();
            }
            return;
        }
        if let Some((_, ProtoEvents::One(first))) = self.pending.take() {
            let spare = self.spare.get_or_insert_default().clone();
            let mut events = spare
                .try_lock()
                .map(|mut slot| mem::take(&mut *slot))
                .unwrap_or_default();
            events.push(first);
            events.push(event);
            self.pending = Some((handle, ProtoEvents::Many { events, spare }));
        } else {
            self.pending = Some((handle, ProtoEvents::One(event)));
        }
    }

    fn flush(&mut self) {
        if let Some((handle, events)) = self.pending.take() {
            (self.send)(handle, events);
        }
    }
}

impl<T, F: FnMut(ConnectionHandle, ProtoEvents<T>)> Drop for EventRun<'_, T, F> {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;

    #[test]
    fn nested_receives_use_distinct_storage_and_return_only_the_larger_slot() {
        RECV_SCRATCH.with(|slot| slot.set(Box::default()));
        let mut outer = RecvScratch::take(1472);
        outer.0[0] = 3;
        let retained;
        {
            let mut inner = RecvScratch::take(1472 * 64);
            inner.0[0] = 7;
            retained = inner.0.as_ptr();
            assert_ne!(retained, outer.0.as_ptr());
        }
        assert_eq!(outer.0[0], 3);
        drop(outer);
        let next = RecvScratch::take(1472);
        assert_eq!(next.0.as_ptr(), retained);
        assert_eq!(next.0.len(), 1472 * 64);
    }

    #[cfg(all(
        feature = "runtime-tokio",
        any(feature = "ring", feature = "aws-lc-rs")
    ))]
    #[test]
    fn only_a_builtin_receiver_sees_shared_storage_across_socket_changes() {
        #[derive(Debug)]
        struct TestSocket {
            shared: bool,
            size: usize,
        }
        impl AsyncUdpSocket for TestSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn crate::UdpPoller>> {
                unreachable!()
            }

            fn try_send(&self, _: &udp::Transmit<'_>) -> io::Result<()> {
                unreachable!()
            }

            fn local_addr(&self) -> io::Result<SocketAddr> {
                unreachable!()
            }

            fn shared_receiver(&self) -> Option<crate::SharedReceiver<'_>> {
                self.shared.then_some(crate::SharedReceiver(self))
            }

            fn poll_recv(
                &self,
                _: &mut Context,
                buffers: &mut [IoSliceMut<'_>],
                _: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                assert_eq!(buffers.len(), 1);
                assert_eq!(buffers[0].len(), self.size);
                if self.shared {
                    buffers[0].fill(42);
                    Poll::Pending
                } else {
                    assert!(buffers[0].iter().all(|v| *v == 0));
                    Poll::Ready(Err(io::ErrorKind::NetworkUnreachable.into()))
                }
            }
        }
        let mut endpoint =
            proto::Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);
        let (sender, _) = mpsc::unbounded_channel();
        let mut state = RecvState::new(sender, 64, 1, &endpoint);
        let mut cx = Context::from_waker(Waker::noop());
        RECV_SCRATCH.with(|slot| slot.set(vec![0; MAX_RECV_SCRATCH].into_boxed_slice()));
        let socket = TestSocket {
            shared: true,
            size: 1472 * 64,
        };
        state
            .poll_socket(
                &mut cx,
                &mut endpoint,
                &socket,
                &crate::TokioRuntime,
                Instant::now(),
            )
            .unwrap();
        assert!(state.private_recv.is_none());
        let private = TestSocket {
            shared: false,
            ..socket
        };
        let result = state.poll_socket(
            &mut cx,
            &mut endpoint,
            &private,
            &crate::TokioRuntime,
            Instant::now(),
        );
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::NetworkUnreachable));
        assert_eq!(state.private_recv.as_ref().unwrap().len(), socket.size);
        let cached = RECV_SCRATCH.with(Cell::take);
        assert_eq!(cached.len(), MAX_RECV_SCRATCH);
        assert_eq!(cached[0], 42);
        assert_eq!(cached[socket.size], 0);

        let (sender, _) = mpsc::unbounded_channel();
        let mut large = RecvState::new(sender, 128, 1, &endpoint);
        let socket = TestSocket {
            shared: true,
            size: 1472 * 128,
        };
        large
            .poll_socket(
                &mut cx,
                &mut endpoint,
                &socket,
                &crate::TokioRuntime,
                Instant::now(),
            )
            .unwrap();
        assert_eq!(large.private_recv.as_ref().unwrap().len(), socket.size);
        assert!(RECV_SCRATCH.with(Cell::take).is_empty());
    }

    #[test]
    fn a_single_event_is_forwarded_on_return_without_a_batch_allocation() {
        let mut spare = None;
        let (sender, mut receiver) = mpsc::unbounded_channel();
        let handle = ConnectionHandle(2);
        {
            let mut run = EventRun::new(&mut spare, |id, events| {
                sender.send((id, events)).unwrap();
            });
            run.push(handle, 42);
        }
        drop(sender);
        assert!(spare.is_none());
        let (id, events) = receiver.try_recv().unwrap();
        assert_eq!(id, handle);
        assert!(matches!(events, ProtoEvents::One(42)));
        assert!(receiver.is_closed());
        assert!(receiver.is_empty());
    }

    #[test]
    fn a_handle_change_control_boundary_or_poll_exit_preserves_wire_order() {
        let mut spare = None;
        let mut delivered = Vec::new();
        let mut sizes = Vec::new();
        let a = ConnectionHandle(1);
        let b = ConnectionHandle(2);
        {
            let mut run = EventRun::new(&mut spare, |id, events| {
                sizes.push(events.deliver(|value| delivered.push((id, value))));
            });
            for value in 0..3 {
                run.push(a, value);
            }
            run.push(b, 3);
            run.push(b, 4);
            run.flush();
            for value in 5..24 {
                run.push(b, value);
            }
            run.push(a, 24);
        }
        assert_eq!(sizes, [3, 2, 8, 8, 3, 1]);
        let expected: Vec<_> = (0..25)
            .map(|value| (if (3..24).contains(&value) { b } else { a }, value))
            .collect();
        assert_eq!(delivered, expected);
    }

    #[test]
    fn recycled_storage_never_keeps_packets_or_waits_for_another_driver() {
        let mut spare = None;
        let packet = Arc::new(0);
        let mut total = 0;
        let mut push = || {
            let mut run = EventRun::new(&mut spare, |_, events| {
                total += events.deliver(drop);
            });
            for _ in 0..EVENTS_PER_RUN {
                run.push(ConnectionHandle(1), Arc::clone(&packet));
            }
            drop(run);
            spare.as_ref().unwrap().clone()
        };
        let pool = push();
        assert_eq!(Arc::strong_count(&packet), 1);
        let original = pool.lock().unwrap().as_ptr();
        push();
        let locked = pool.lock().unwrap();
        assert_eq!(locked.as_ptr(), original);
        assert!(locked.is_empty());
        assert!(locked.capacity() >= EVENTS_PER_RUN);
        // Contention must fall back to a temporary buffer on both sides.
        push();
        assert_eq!(Arc::strong_count(&packet), 1);
        assert_eq!(total, EVENTS_PER_RUN * 3);
    }

    #[test]
    fn segment_extraction_handles_plain_gro_and_short_final_packets() {
        for stride in [0, 3, 8, 12] {
            let mut data = BytesMut::from(&b"abcdefgh"[..]);
            let mut packets = Vec::new();
            while !data.is_empty() {
                packets.push(take_segment(&mut data, stride));
            }
            if stride == 3 {
                assert_eq!(packets.len(), 3);
                assert_eq!(&packets[0][..], b"abc");
                assert_eq!(&packets[1][..], b"def");
                assert_eq!(&packets[2][..], b"gh");
            } else {
                assert_eq!(packets.len(), 1);
                assert_eq!(&packets[0][..], b"abcdefgh");
            }
        }
    }
}
