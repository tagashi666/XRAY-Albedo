//! HTTP/2 wire engine for outbound XHTTP.
//!
//! The XHTTP mode layer composes request URIs and headers. This module owns
//! one reusable HTTP/2 connection plus the flow-controlled request and
//! response bodies opened on it. A streaming exchange is deliberately split
//! into independently pollable halves. Dropping either half before its clean
//! end cancels that exchange, while a shared reset handle keeps the reset
//! scoped to that stream and returns reserved capacity to the connection.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{ready, Context, Poll, Waker};

use bytes::{Buf, Bytes, BytesMut};
use futures_util::FutureExt;
use h2::client::{self, ResponseFuture, SendRequest};
use h2::{FlowControl, Ping, PingPong, Reason, RecvStream, SendStream};
use http::{HeaderMap, Method, Request, StatusCode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};

use super::read_gate::{self, ConnectionStreams, FrameCounter, ReadGate, StreamUnread};
use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::h2_bdp::{BdpEstimator, BdpPings, BdpSampler};
use crate::{BoxedTransportStream, MemoryClass};

use super::config::{h2_stream_receive_window, XhttpConfig, XhttpConfigError};
use super::h2_params::{H2ClientParams, CHROMIUM_MAX_HEADER_LIST_SIZE, CHROMIUM_READ_FRAME_SIZE};

/// Matches x/net/http2's default stream receive credit. The HTTP/2 default
/// (65,535 bytes) limits a download to about 4.6 Mbit/s at RTT 113 ms even
/// when the connection window is larger (issue #28). Credit is replenished
/// only as the caller reads; this does not eagerly allocate a 4 MiB buffer.
const STREAM_WINDOW_SIZE: u32 = 4 << 20;

/// Aggregate unread DATA credit remains bounded at 16 MiB per connection.
/// At the 4 MiB default, three full unread responses leave a complete stream
/// window for other traffic. Four can exhaust it until a consumer reads or cancels;
/// this is not an RSS bound (TLS, framing and application buffers add to it).
/// A constrained host's gated connections keep it on top of what their
/// streams hold and withhold (see `read_gate`).
const CONNECTION_WINDOW_SIZE: u32 = 16 << 20;

/// Stream credit goes back once a sixteenth of the opening window has been
/// read, so the sender keeps at least 15/16 of it. h2 alone waits for half the
/// remaining window, about 1.4 MB of a 4 MiB one, and at 113 ms that left our
/// downloads 28% behind Go's (`docs/issue28-client-comparison.md`). Go's
/// client returns credit every 4 KiB, x/net/http2's `inflowMinRefresh` and the
/// floor here, but a WINDOW_UPDATE for every read cost a fast download 16% of
/// its throughput.
const STREAM_WINDOW_UPDATE_FRACTION: u32 = 16;
const MIN_STREAM_WINDOW_UPDATE: u32 = 4 * 1024;

/// The stream window an adaptive connection without a read gate opens
/// with: a quarter of Go's, so that eight stalled downloads pin 8 MiB rather
/// than 32. A reader that keeps up grows it back to [`STREAM_WINDOW_SIZE`]
/// within two round trips. A constrained host's connections, which have a
/// gate, open every stream at the protocol's window instead (see
/// `read_gate`).
const CONSTRAINED_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;

/// Go's client never pings to grow a window, and a CDN sees every PING, so
/// sampling also stops once three samples in a row leave the window alone.
const BDP_IDLE_SAMPLES: u32 = 3;

/// The stream receive window an XHTTP H2 connection opens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2ReceiveWindow {
    /// Fixed credit per stream: Go's 4 MiB, or the configured value.
    Fixed(u32),
    /// Stream windows that follow their readers, up to `max`.
    ///
    /// With a read gate (a constrained host's connections), each stream
    /// opens at the protocol's 65,535 bytes, which the connection's SETTINGS
    /// carry, plus a share of an opening budget; its window grows by grants
    /// while its reader keeps up and shrinks while its queue stands, and the
    /// connection window is `connection` on top of what the streams hold
    /// unread and withhold (see `read_gate`). The gate, which pauses the
    /// connection's socket reads, is a backstop behind them.
    ///
    /// Without a gate, streams open at `initial` and grow as grpc-go's BDP
    /// estimator grows a window, on a connection window of `connection`.
    Adaptive {
        initial: u32,
        max: u32,
        connection: u32,
    },
}

impl H2ReceiveWindow {
    /// A configured window stays as configured. Otherwise a constrained host
    /// gets stream windows that follow their readers, up to the default.
    pub(crate) fn for_config(config: &XhttpConfig, class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained if !config.h2_stream_receive_window_configured => {
                Self::constrained(config.h2_stream_receive_window)
            }
            _ => Self::Fixed(config.h2_stream_receive_window),
        }
    }

    /// Connections without XHTTP settings use the same host policy as XHTTP
    /// with the window omitted. On constrained hosts each stream starts at
    /// 65,535 bytes and receives additional credit after the response headers.
    pub(crate) fn for_host(class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained => Self::constrained(STREAM_WINDOW_SIZE),
            MemoryClass::Standard => Self::Fixed(STREAM_WINDOW_SIZE),
        }
    }

    fn constrained(stream_window: u32) -> Self {
        Self::Adaptive {
            initial: CONSTRAINED_STREAM_WINDOW_SIZE.min(stream_window),
            max: stream_window,
            connection: CONNECTION_WINDOW_SIZE,
        }
    }

    /// The connection window: what a connection without a gate opens with
    /// and keeps, and what a gated adaptive one gives on top of what its
    /// streams hold unread and withhold.
    fn connection(self) -> u32 {
        match self {
            Self::Fixed(_) => CONNECTION_WINDOW_SIZE,
            Self::Adaptive { connection, .. } => connection,
        }
    }

    /// The most window a stream may have.
    fn max(self) -> u32 {
        match self {
            Self::Fixed(window) | Self::Adaptive { max: window, .. } => window,
        }
    }

    fn initial(self) -> u32 {
        match self {
            Self::Fixed(window)
            | Self::Adaptive {
                initial: window, ..
            } => window,
        }
    }

    /// The read credit a stream gathers before it goes back to the peer.
    fn update_threshold(self) -> u32 {
        (self.initial() / STREAM_WINDOW_UPDATE_FRACTION).max(MIN_STREAM_WINDOW_UPDATE)
    }
}

/// x/net/http2's `initialMaxConcurrentStreams`: the streams Go's client assumes
/// it may open before the server's SETTINGS arrive. Assuming one made the
/// first upload of a packet-up flow dial a second connection, a whole TLS
/// round trip, while the download held the only stream of a fresh one.
const INITIAL_MAX_SEND_STREAMS: usize = 100;

/// x/net/http2's `defaultMaxReadFrameSize`, which Xray's `http2.Transport`
/// advertises as `SETTINGS_MAX_FRAME_SIZE` for HTTP/2 CONNECT tunnels.
const GO_MAX_FRAME_SIZE: u32 = 1 << 20;
const GO_MAX_HEADER_LIST_SIZE: u32 = 10 << 20;
const CHROMIUM_MAX_HEADER_LIST_SIZE_WIRE: u32 = CHROMIUM_MAX_HEADER_LIST_SIZE;

/// Bounds the copy made by one [`AsyncWrite::poll_write`] call.
const MAX_UPLOAD_DATA_BYTES: usize = 16 * 1024;
/// An owned POST already holds its entire allocation. Ask for up to two
/// frames together, leaving room even on the initial 65,535-byte connection
/// window. Partial grants still go straight to the wire.
const OWNED_UPLOAD_QUANTUM: usize = 2 * MAX_UPLOAD_DATA_BYTES;

/// HTTP/2 connection, request, and response failures.
#[derive(Debug, Error)]
pub enum H2Error {
    #[error(transparent)]
    Configuration(#[from] XhttpConfigError),
    #[error("HTTP/2 {context}: {source}")]
    Protocol {
        context: &'static str,
        #[source]
        source: h2::Error,
    },
    #[error("XHTTP HTTP/2 server returned status {status}")]
    UnexpectedStatus { status: StatusCode },
    #[error("HTTP/2 stream state lock is poisoned")]
    StatePoisoned,
    #[error("HTTP/2 response was already consumed")]
    ResponseConsumed,
    #[error("HTTP/2 request body is already closed")]
    RequestBodyClosed,
    #[error("HTTP/2 request stream is reset")]
    RequestBodyReset,
    #[error("HTTP/2 granted zero bytes of upload capacity")]
    ZeroCapacityGrant,
}

impl H2Error {
    pub(crate) fn is_remote_goaway_before_request_commit(&self) -> bool {
        matches!(
            self,
            Self::Protocol { context, source }
                if matches!(
                    *context,
                    "connection is not ready" | "request HEADERS could not be sent"
                ) && source.is_go_away()
                    && source.is_remote()
        )
    }
}

/// A reusable HTTP/2 client connection.
///
/// Clones share the underlying connection. Each request clones the h2
/// `SendRequest` handle again before waiting for readiness, which gives every
/// concurrent request its own pending slot.
#[derive(Clone, Debug)]
pub struct H2Client {
    send_request: SendRequest<Bytes>,
    driver: Arc<H2ConnectionDriver>,
    /// Where responses count the DATA they read, for an adaptive window.
    bdp: Option<Arc<BdpSampler>>,
    /// The streams whose DATA counts against a shared read gate.
    streams: Option<Arc<ConnectionStreams>>,
}

#[derive(Debug)]
struct H2ConnectionDriver {
    task: JoinHandle<Result<(), h2::Error>>,
}

impl H2Client {
    /// Whether the connection driver is still running.
    ///
    /// A graceful GOAWAY completes the driver successfully but still makes
    /// the connection unusable, so completion rather than failure is the
    /// retirement signal.
    pub fn is_live(&self) -> bool {
        !self.driver.task.is_finished()
    }

    /// The peer's currently advertised concurrent request-stream limit.
    ///
    /// Before the peer SETTINGS frame is processed this returns the
    /// conservative value installed by [`connect_h2_with_keepalive`]. Pool
    /// checkout uses it together with an atomic activity reservation so a
    /// request never waits behind a persistent stream on a saturated
    /// connection.
    pub fn current_max_send_streams(&self) -> usize {
        self.send_request.current_max_send_streams()
    }

    /// Sends one fixed request body and opens its status-200 response.
    ///
    /// An empty body sets END_STREAM on the request HEADERS. A non-empty body
    /// ends on its final DATA frame; no empty DATA frame is appended.
    pub async fn send_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2ResponseBody, H2Error> {
        if body.is_empty() {
            return self.start_fixed(request, body).await?.open().await;
        }

        let (mut upload, response) = self.open_request(request, false, Carries::Download).await?;

        // Poll the response while the fixed body is flowing. Servers may
        // reject a request before consuming it; observing that status here
        // prevents a large upload from waiting forever for a window the peer
        // deliberately stopped opening.
        let (_, response) = tokio::try_join!(upload.send_owned(body), response.open())?;
        Ok(response)
    }

    /// Sends one complete fixed request body without waiting for response
    /// HEADERS.
    ///
    /// Empty bodies set END_STREAM on the request HEADERS. Non-empty bodies
    /// return only after their final DATA frame carries END_STREAM. The caller
    /// can then wait for and validate the response through
    /// [`H2PendingResponse::open`]. Cancelling this future while a
    /// flow-controlled upload is pending resets only this request stream.
    pub async fn start_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2PendingResponse, H2Error> {
        self.start_fixed_as(request, body, Carries::Download).await
    }

    /// [`Self::start_fixed`] for an upload whose response is a status only.
    /// On a constrained host its stream takes no opening window: the
    /// response may come only once the upload ends, and carries nothing.
    pub async fn start_fixed_upload(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2PendingResponse, H2Error> {
        self.start_fixed_as(request, body, Carries::Status).await
    }

    async fn start_fixed_as(
        &self,
        request: Request<()>,
        body: Bytes,
        carries: Carries,
    ) -> Result<H2PendingResponse, H2Error> {
        let end_on_headers = body.is_empty();
        let (mut upload, response) = self.open_request(request, end_on_headers, carries).await?;
        if !end_on_headers {
            upload.send_owned(body).await?;
        }
        Ok(response)
    }

    /// Starts a streaming request and returns its independently pollable
    /// upload and response halves.
    ///
    /// Both halves must end cleanly. Dropping the upload before
    /// [`AsyncWrite::poll_shutdown`] or dropping the response before EOF
    /// sends `RST_STREAM(CANCEL)` and causes the sibling half to fail.
    pub async fn start_streaming(
        &self,
        request: Request<()>,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        self.open_request(request, false, Carries::Download).await
    }

    /// [`Self::start_streaming`] for an upload whose response is a status
    /// only, as [`Self::start_fixed_upload`].
    pub async fn start_streaming_upload(
        &self,
        request: Request<()>,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        self.open_request(request, false, Carries::Status).await
    }

    async fn open_request(
        &self,
        request: Request<()>,
        end_on_headers: bool,
        carries: Carries,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        let response_is_bodyless = request.method() == Method::HEAD;
        let mut send_request = self
            .send_request
            .clone()
            .ready()
            .await
            .map_err(|source| protocol_error("connection is not ready", source))?;
        let registration = self
            .streams
            .as_ref()
            .map(|streams| streams.registration_guard());
        let (response, send) = send_request
            .send_request(request, end_on_headers)
            .map_err(|source| protocol_error("request HEADERS could not be sent", source))?;

        // Counted from before the response can arrive.
        let id = response.stream_id().as_u32();
        let unread = self.streams.as_ref().map(|streams| match carries {
            Carries::Download => streams.register(id),
            Carries::Status => streams.register_status_only(id),
        });
        drop(registration);
        let shared = Arc::new(SharedSend::new(send, response, end_on_headers));
        if let Some(unread) = &unread {
            // Until open() installs the body handler, the unpolled response
            // can itself own a queue of DATA.
            let pending = Arc::clone(&shared);
            unread.on_reset(Box::new(move |_| pending.cancel_pending()));
        }
        Ok((
            H2Upload {
                shared: Arc::clone(&shared),
            },
            H2PendingResponse {
                shared,
                response_is_bodyless,
                cancel_on_drop: true,
                bdp: self.bdp.clone(),
                unread,
            },
        ))
    }
}

/// What a request's response carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carries {
    /// A download: on a constrained host its stream opens with a share of
    /// the opening budget once the response headers arrive.
    Download,
    /// A status only, an upload's: its stream keeps the protocol's window.
    Status,
}

/// Completes the HTTP/2 handshake on an already secured stream and starts its
/// connection driver.
pub async fn connect_h2(io: BoxedTransportStream) -> Result<H2Client, H2Error> {
    connect_h2_with_keepalive(io, None).await
}

/// Completes the HTTP/2 handshake and optionally probes a read-idle peer.
///
/// The interval is measured from the last bytes read from the secured stream,
/// not from the previous timer wake. A zero interval disables keepalive, just
/// like x/net/http2's zero `ReadIdleTimeout`. An unanswered PING retires the
/// entire connection after x/net/http2's 15-second `PingTimeout`.
pub async fn connect_h2_with_keepalive(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
) -> Result<H2Client, H2Error> {
    connect_h2_with_receive_window(io, read_idle, STREAM_WINDOW_SIZE).await
}

/// Opens H2 with an explicit effective `h2Params` configuration.
pub async fn connect_h2_with_options(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
    connection_window: u32,
    params: &H2ClientParams,
    budget: &Budget,
) -> Result<H2Client, H2Error> {
    if !budget.is_mobile() {
        return connect_h2_with_policy(
            io,
            read_idle,
            window,
            connection_window,
            params,
            None,
            None,
        )
        .await;
    }

    // All Xmux slots, including fresh dials after GOAWAY, share one gate
    // inside this Core. Explicit windows are ceilings on constrained hosts.
    let limit = budget.limit(Category::H2);
    // Keep headroom for frame completions on concurrently reading sockets.
    let gate = budget.shared(|| {
        let unread = limit - limit / 8;
        // Leave the same 1.75 MiB for ordinary 65,535-byte openings
        // in both profiles. Even with all growth tied up, 24 paused
        // downloads and the next control request can coexist.
        let extra = unread.saturating_sub(28 * (1 << 16));
        ReadGate::mobile(unread, read_gate::PROTOCOL_WINDOW, extra)
    });
    let connection_window = connection_window.min(limit as u32);
    // A single fast path can need more than 3 MiB in flight. The gate
    // requires sustained consumption and an empty queue before the last
    // step. Even then leave half of H2 to the other streams. LowMemory
    // stays at 2 MiB and explicit smaller windows still take precedence.
    let max_stream = window.max().min((limit / 2) as u32);
    let window = if max_stream <= read_gate::PROTOCOL_WINDOW as u32 {
        H2ReceiveWindow::Fixed(max_stream)
    } else {
        H2ReceiveWindow::constrained(max_stream)
    };
    let mut params = params.clone();
    // ConnectionStreams maintains the target as readers consume DATA.
    // Refunding on arrival as well would return that credit twice.
    params.refund_on_arrival = false;
    params.max_read_frame_size = params.max_read_frame_size.min(CHROMIUM_READ_FRAME_SIZE);
    connect_h2_with_policy(
        io,
        read_idle,
        window,
        connection_window,
        &params,
        Some(gate),
        Some(budget.clone()),
    )
    .await
}

/// Opens H2 with fixed per-stream receive credit and optional keepalive.
/// Invalid windows fail before any handshake; connection credit stays 16 MiB.
pub async fn connect_h2_with_receive_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    stream_receive_window: u32,
) -> Result<H2Client, H2Error> {
    let stream_receive_window = h2_stream_receive_window(Some(stream_receive_window))?;
    connect_h2_with_window(io, read_idle, H2ReceiveWindow::Fixed(stream_receive_window)).await
}

/// Opens H2 with `window` and optional keepalive. A fixed window keeps
/// 16 MiB of connection credit. An adaptive one's connections share the
/// constrained host's read gate, and their streams' windows follow their
/// readers (see `read_gate`).
pub async fn connect_h2_with_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
) -> Result<H2Client, H2Error> {
    let gate = matches!(window, H2ReceiveWindow::Adaptive { .. }).then(ReadGate::constrained);
    connect_h2_with_gate(io, read_idle, window, gate).await
}

/// Opens H2 with Xray's Go HTTP/2 client SETTINGS for HTTP/2 CONNECT
/// tunnels: no header table entry, 1 MiB max frame, 10 MiB max header list.
pub(crate) async fn connect_h2_with_go_defaults(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
) -> Result<H2Client, H2Error> {
    let gate = matches!(window, H2ReceiveWindow::Adaptive { .. }).then(ReadGate::constrained);
    let connection_window = window.connection();
    let params = H2ClientParams {
        max_decoder_header_table_size: 0,
        max_read_frame_size: GO_MAX_FRAME_SIZE,
        ..H2ClientParams::default()
    };
    connect_h2_with_policy(
        io,
        read_idle,
        window,
        connection_window,
        &params,
        gate,
        None,
    )
    .await
}

/// [`connect_h2_with_window`] whose reads pause while the connections
/// sharing `gate` hold its limit of response DATA unread. With an adaptive
/// window its streams' windows follow their readers.
pub async fn connect_h2_with_gate(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
    gate: Option<Arc<ReadGate>>,
) -> Result<H2Client, H2Error> {
    let connection_window = window.connection();
    connect_h2_with_policy(
        io,
        read_idle,
        window,
        connection_window,
        &H2ClientParams::default(),
        gate,
        None,
    )
    .await
}

async fn connect_h2_with_policy(
    mut io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
    connection_window: u32,
    params: &H2ClientParams,
    gate: Option<Arc<ReadGate>>,
    budget: Option<Budget>,
) -> Result<H2Client, H2Error> {
    // XHTTP cannot use Vision direct mode, so retaining TLS record boundaries
    // after the stream has moved into h2 is pure overhead.
    io.release_record_alignment();

    let read_idle = read_idle.filter(|duration| !duration.is_zero());
    // A gated adaptive window's streams regulate their own windows (see
    // `read_gate`).
    let streams = gate.map(|gate| match window {
        H2ReceiveWindow::Adaptive { .. } => {
            ConnectionStreams::with_stream_windows(gate, connection_window as usize, window.max())
        }
        H2ReceiveWindow::Fixed(_) => ConnectionStreams::new(gate),
    });
    // Regulated streams open with the protocol's window and are granted
    // more one by one (see `read_gate`); nothing is left for SETTINGS or the
    // BDP estimator to set.
    let regulated = streams.as_ref().is_some_and(|streams| streams.regulates());
    let stream_window = if regulated {
        read_gate::PROTOCOL_WINDOW as u32
    } else {
        window.initial()
    };
    // The adaptive initial value describes an ungated connection. A mobile
    // stream actually starts at 65,535 bytes, so waiting to refund 64 KiB
    // at a time loses a large fraction of its useful window on a long RTT.
    let update_threshold = if regulated && budget.is_some() {
        8 << 10
    } else {
        window.update_threshold()
    };
    let (io, last_read) = WatchedIo::new(
        io,
        read_idle.is_some(),
        streams.clone(),
        budget,
        params.write_byte_timeout,
    );
    let windows = streams
        .as_ref()
        .filter(|streams| streams.regulates())
        .cloned();
    // The opening SETTINGS frame carries what x/net/http2's
    // `Transport.newClientConn` writes, in the same order: ENABLE_PUSH=0,
    // INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE. h2 encodes
    // set values in identifier order, which is Go's order here.
    let go_defaults = params.max_decoder_header_table_size == 0;
    let mut builder = client::Builder::new();
    builder
        .enable_push(false)
        .max_header_list_size(if go_defaults {
            GO_MAX_HEADER_LIST_SIZE
        } else {
            CHROMIUM_MAX_HEADER_LIST_SIZE_WIRE
        })
        .initial_window_size(stream_window)
        .initial_connection_window_size(connection_window)
        .send_header_table_size_limit(params.max_encoder_header_table_size)
        .stream_window_update_threshold(update_threshold)
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS);
    if !go_defaults {
        builder.header_table_size(params.max_decoder_header_table_size);
    }
    if params.max_read_frame_size != CHROMIUM_READ_FRAME_SIZE {
        builder.max_frame_size(params.max_read_frame_size);
    }
    if params.refund_on_arrival {
        let hold = connection_window / 2 - connection_window / 64;
        builder.refund_on_arrival(hold);
    }
    let (send_request, mut connection) = builder
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|source| protocol_error("handshake failed", source))?;

    // `PingPong` is a single-take handle owned by `Connection`, so it must be
    // extracted before the connection moves into its driver task. The
    // keepalive and the BDP loop share it: h2 allows one user PING in flight.
    let ping_pong = connection
        .ping_pong()
        .map(|ping_pong| Arc::new(tokio::sync::Mutex::new(ping_pong)));
    let keepalive = read_idle.zip(last_read).zip(ping_pong.clone()).map(
        |((read_idle, last_read), ping_pong)| H2Keepalive {
            ping_pong,
            read_idle,
            last_read,
            ping_timeout: params.ping_timeout,
        },
    );
    let bdp = match window {
        _ if regulated => None,
        H2ReceiveWindow::Fixed(_) => None,
        H2ReceiveWindow::Adaptive { initial, max, .. } => ping_pong.map(|ping_pong| BdpPings {
            sampler: Arc::default(),
            ping_pong,
            estimator: BdpEstimator::new(initial, max),
            idle_limit: Some(BDP_IDLE_SAMPLES),
        }),
    };
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));

    let driver = Arc::new(H2ConnectionDriver {
        task: tokio::spawn(drive_connection(connection, keepalive, bdp, windows)),
    });
    Ok(H2Client {
        send_request,
        driver,
        bdp: sampler,
        streams,
    })
}

async fn drive_connection(
    mut connection: client::Connection<WatchedIo, Bytes>,
    keepalive: Option<H2Keepalive>,
    bdp: Option<BdpPings>,
    windows: Option<Arc<ConnectionStreams>>,
) -> Result<(), h2::Error> {
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));
    let mut registered = None;
    let connection = poll_fn(move |cx| {
        if let Some(target) = windows
            .as_ref()
            .and_then(|windows| windows.take_target(cx.waker(), &mut registered))
        {
            // The connection window plus what the streams hold and
            // withhold: a higher target goes to the peer at once, a lower one
            // takes effect as readers return what they took.
            connection.set_target_window_size(target);
        }
        if let Some(sampler) = &sampler {
            if let Some(window) = sampler.take_window(cx.waker()) {
                // h2 refuses a SETTINGS while our previous one is
                // unacknowledged. Reading its ACK polls this again.
                if connection.set_initial_window_size(window).is_err() {
                    sampler.defer_window(window);
                }
            }
        }
        Pin::new(&mut connection).poll(cx)
    });
    let keepalive = async move {
        match keepalive {
            Some(keepalive) => keepalive.run().await,
            None => std::future::pending().await,
        }
    };
    let bdp = async move {
        match bdp {
            Some(bdp) => bdp.run().await,
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        outcome = connection => outcome,
        () = keepalive => Ok(()),
        () = bdp => Ok(()),
    }
}

#[derive(Debug)]
struct LastRead {
    opened: Instant,
    nanos_since_opened: AtomicU64,
}

impl LastRead {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            nanos_since_opened: AtomicU64::new(0),
        }
    }

    fn mark(&self) {
        let elapsed = self.opened.elapsed().as_nanos();
        self.nanos_since_opened.store(
            u64::try_from(elapsed).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    fn at(&self) -> Instant {
        self.opened + Duration::from_nanos(self.nanos_since_opened.load(Ordering::Relaxed))
    }
}

type WaitForRead = Pin<Box<dyn Future<Output = Option<Reservation>> + Send>>;

/// A read may end mid-frame. Keep enough credit to finish that frame,
/// because h2 cannot expose any of its DATA to the reader until then.
pub(crate) struct MobileRead {
    category: Category,
    budget: Budget,
    streams: Arc<ConnectionStreams>,
    waiting: Option<WaitForRead>,
    prepaid: usize,
}

impl MobileRead {
    pub(crate) fn new(budget: Budget, streams: Arc<ConnectionStreams>, category: Category) -> Self {
        let empty = budget.try_reserve(category, 0).expect("zero byte grant");
        streams
            .charged
            .set((budget.clone(), Mutex::new(empty)))
            .expect("one reader per H2 connection");
        Self {
            category,
            budget,
            streams,
            waiting: None,
            prepaid: 0,
        }
    }

    pub(crate) fn has_prepaid(&self) -> bool {
        self.prepaid > 0
    }

    pub(crate) fn poll_room(
        &mut self,
        cx: &mut Context<'_>,
        counter: &FrameCounter,
        available: usize,
    ) -> Poll<usize> {
        const FRAME: usize = CHROMIUM_READ_FRAME_SIZE as usize;
        let batch = available.min(FRAME);
        if batch <= self.prepaid {
            return Poll::Ready(batch);
        }
        let (_, charge) = self.streams.charged.get().expect("metered connection");
        // On the common path reserve a batch plus the largest possible tail.
        // On exhaustion read just the next header or non-DATA frame. This
        // keeps PING, WINDOW_UPDATE and status-only uploads moving.
        let wanted = batch + FRAME;
        if self.waiting.is_none() {
            if charge
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .try_grow(wanted - self.prepaid)
            {
                self.prepaid = wanted;
                return Poll::Ready(batch);
            }
            // A TLS record often ends a few bytes before the end of
            // DATA. Normally the same read can finish it and start the
            // next frame. Under pressure the prepaid tail is sufficient.
            if self.prepaid > 0 {
                return Poll::Ready(self.prepaid);
            }
            if counter.control_span() != 0 {
                return Poll::Ready(batch.min(counter.control_span()));
            }
        }
        let wait = self.waiting.get_or_insert_with(|| {
            let room = self
                .budget
                .reserve(self.category, counter.frame_left().min(FRAME));
            let gate = self.streams.gate().clone();
            Box::pin(async move {
                tokio::pin!(room);
                // Other categories can exhaust the Core before this gate
                // closes. Its usual stall watch then sleeps indefinitely.
                // Only intervene if this DATA frame actually waited a full
                // stall interval and there are unread queues to release.
                loop {
                    tokio::select! {
                        biased;
                        grant = &mut room => return grant,
                        () = tokio::time::sleep(read_gate::STALL_AFTER) => {
                            if gate.unread() > 0 {
                                gate.check(Instant::now(), read_gate::Check::Frozen);
                            }
                        }
                    }
                }
            })
        });
        let grant = ready!(wait.as_mut().poll(cx)).expect("one H2 frame fits the category");
        self.waiting = None;
        self.prepaid = grant.bytes();
        charge
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .merge(grant);
        Poll::Ready(batch.min(self.prepaid))
    }

    pub(crate) fn finish(&mut self, counter: &FrameCounter, data: usize) {
        let unused = self.prepaid - data;
        self.prepaid = if counter.partial_data() {
            unused.min(counter.frame_left())
        } else {
            0
        };
        self.streams.refund_read(unused - self.prepaid);
    }
}

impl Drop for MobileRead {
    fn drop(&mut self) {
        self.streams.refund_read(self.prepaid);
    }
}

struct WatchedIo {
    mobile: Option<MobileRead>,
    /// Uploads can wake the driver many times between DATA frames. In
    /// that case probe headers and control frames without taking and
    /// immediately returning a full DATA reservation on each empty poll.
    idle_reads: u8,
    io: BoxedTransportStream,
    last_read: Option<Arc<LastRead>>,
    /// The streams whose DATA counts against the read gate, and the frame
    /// counter that follows the reads.
    gate: Option<(Arc<ConnectionStreams>, FrameCounter)>,
    write_timeout: Option<Duration>,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl WatchedIo {
    fn new(
        io: BoxedTransportStream,
        enabled: bool,
        streams: Option<Arc<ConnectionStreams>>,
        budget: Option<Budget>,
        write_timeout: Option<Duration>,
    ) -> (Self, Option<Arc<LastRead>>) {
        let last_read = enabled.then(|| Arc::new(LastRead::new()));
        (
            Self {
                io,
                last_read: last_read.clone(),
                mobile: budget
                    .zip(streams.clone())
                    .map(|(budget, streams)| MobileRead::new(budget, streams, Category::H2)),
                idle_reads: 0,
                gate: streams.map(|streams| (streams, FrameCounter::default())),
                write_timeout,
                write_deadline: None,
            },
            last_read,
        )
    }

    fn poll_write_deadline(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(timeout) = self.write_timeout else {
            return Poll::Pending;
        };
        let deadline = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
        match deadline.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/2 write byte timeout",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncRead for WatchedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Between frames, a closed gate stops the read; within one, the read
        // takes no more than the rest of the frame while the gate is closed.
        if let Some((_, counter)) = &mut this.gate {
            if counter.yield_for_compaction() {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let mut frame_left = None;
        if let Some((streams, counter)) = &this.gate {
            let left = counter.frame_left();
            let control_only = this.mobile.is_some()
                && (this.idle_reads >= 2 || streams.gate().is_closed())
                && counter.control_span() != 0;
            if control_only {
                frame_left = Some(counter.control_span());
            } else if left > 0 && this.mobile.as_ref().is_none_or(MobileRead::has_prepaid) {
                frame_left = streams.gate().is_closed().then_some(left);
            } else if !streams.gate().poll_open(cx) {
                // A closed gate is not a silent peer: the read-idle clock
                // starts again once the gate opens.
                if let Some(last_read) = &this.last_read {
                    last_read.mark();
                }
                return Poll::Pending;
            }
            if let Some(mobile) = this.mobile.as_mut().filter(|_| !control_only) {
                let available = frame_left
                    .unwrap_or(output.remaining())
                    .min(output.remaining());
                frame_left = Some(ready!(mobile.poll_room(cx, counter, available)));
            }
        }
        let before = output.filled().len();
        let polled = match frame_left {
            Some(left) if left < output.remaining() => {
                // A read buffer over the next `left` bytes of `output`,
                // initialized first so that no unsafe code is needed.
                let mut limited = ReadBuf::new(output.initialize_unfilled_to(left));
                let polled = Pin::new(&mut this.io).poll_read(cx, &mut limited);
                let read = limited.filled().len();
                output.advance(read);
                polled
            }
            _ => Pin::new(&mut this.io).poll_read(cx, output),
        };
        let received = matches!(polled, Poll::Ready(Ok(()))) && output.filled().len() > before;
        if received {
            if let Some(last_read) = &this.last_read {
                last_read.mark();
            }
        }
        if let Some((streams, counter)) = &mut this.gate {
            let data = if received {
                counter.observe(streams, &output.filled()[before..])
            } else {
                0
            };
            if let Some(mobile) = &mut this.mobile {
                if data != 0 {
                    this.idle_reads = 0;
                } else if polled.is_pending() {
                    this.idle_reads = this.idle_reads.saturating_add(1);
                }
                mobile.finish(counter, data);
            }
        }
        polled
    }
}

impl AsyncWrite for WatchedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.io).poll_write(cx, input) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.poll_write_deadline(cx),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_flush(cx) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match self.poll_write_deadline(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            },
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match self.poll_write_deadline(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            },
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

struct H2Keepalive {
    ping_pong: Arc<tokio::sync::Mutex<PingPong>>,
    read_idle: Duration,
    last_read: Arc<LastRead>,
    ping_timeout: Duration,
}

impl H2Keepalive {
    async fn run(self) {
        let mut previous_read = self.last_read.at();
        loop {
            tokio::time::sleep_until(previous_read + self.read_idle).await;

            let last_read = self.last_read.at();
            if last_read > previous_read {
                previous_read = last_read;
                continue;
            }

            let pong = tokio::time::timeout(self.ping_timeout, async {
                self.ping_pong.lock().await.ping(Ping::opaque()).await
            });
            if !matches!(pong.await, Ok(Ok(_))) {
                return;
            }
            previous_read = self.last_read.at();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendPhase {
    Open,
    Ended,
    Reset,
}

#[derive(Debug)]
struct SendState {
    stream: SendStream<Bytes>,
    pending: Option<ResponseFuture>,
    phase: SendPhase,
}

#[derive(Debug)]
struct SharedSend {
    state: Mutex<SendState>,
}

impl SharedSend {
    fn new(stream: SendStream<Bytes>, response: ResponseFuture, ended: bool) -> Self {
        Self {
            state: Mutex::new(SendState {
                stream,
                pending: Some(response),
                phase: if ended {
                    SendPhase::Ended
                } else {
                    SendPhase::Open
                },
            }),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, SendState>, H2Error> {
        self.state.lock().map_err(|_| H2Error::StatePoisoned)
    }

    fn cancel_pending(&self) {
        self.cancel();
        let pending = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .take();
        if let Some(response) = pending {
            // RST_STREAM doesn't free DATA already queued by h2 while the
            // upload handle lives. If HEADERS arrived, dropping RecvStream
            // clears that queue immediately. Never wait for new HEADERS.
            drop(response.now_or_never());
        }
    }

    fn cancel(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Reset {
            return;
        }

        state.stream.reserve_capacity(0);
        state.stream.send_reset(Reason::CANCEL);
        state.phase = SendPhase::Reset;
    }

    fn cancel_if_open(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Open {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
        }
    }
}

/// Flow-controlled request body for one streaming HTTP/2 request.
///
/// No borrowed caller buffer is retained across `Poll::Pending`. Capacity is
/// reserved first and bytes are copied only after h2 grants a non-zero slice,
/// so a cancelled write has not silently consumed input.
///
/// Dropping this handle before a successful shutdown resets the exchange.
#[derive(Debug)]
pub struct H2Upload {
    shared: Arc<SharedSend>,
}

impl H2Upload {
    pub(crate) async fn send_owned(&mut self, mut body: Bytes) -> Result<(), H2Error> {
        let mut reserved = 0;
        while !body.is_empty() {
            poll_fn(|cx| {
                let mut state = match self.shared.lock() {
                    Ok(state) => state,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                match state.phase {
                    SendPhase::Open => {}
                    SendPhase::Ended => {
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                    SendPhase::Reset => {
                        return Poll::Ready(Err(H2Error::RequestBodyReset));
                    }
                }

                let wanted = body.len().min(OWNED_UPLOAD_QUANTUM);
                // h2 retains the request across Pending and subtracts
                // submitted DATA from it. Restating it on every wake takes
                // the connection lock even when the target did not change.
                if reserved != wanted {
                    state.stream.reserve_capacity(wanted);
                    reserved = wanted;
                }
                let mut granted = match ready!(state.stream.poll_capacity(cx)) {
                    Some(Ok(granted)) => granted.min(wanted),
                    Some(Err(source)) => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(protocol_error(
                            "request body flow control failed",
                            source,
                        )));
                    }
                    None => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                };
                if granted == 0 {
                    state.stream.reserve_capacity(0);
                    state.stream.send_reset(Reason::CANCEL);
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(H2Error::ZeroCapacityGrant));
                }

                reserved -= granted;
                while granted != 0 {
                    let take = granted.min(MAX_UPLOAD_DATA_BYTES);
                    let chunk = body.split_to(take);
                    granted -= take;
                    let end_of_stream = body.is_empty();
                    if let Err(source) = state.stream.send_data(chunk, end_of_stream) {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(protocol_error(
                            "request DATA could not be sent",
                            source,
                        )));
                    }
                    if end_of_stream {
                        // h2 reclaims remaining capacity on END_STREAM.
                        state.phase = SendPhase::Ended;
                    }
                }
                Poll::Ready(Ok(()))
            })
            .await?;
        }
        Ok(())
    }
}

impl Drop for H2Upload {
    fn drop(&mut self) {
        self.shared.cancel_if_open();
    }
}

impl AsyncWrite for H2Upload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Open => {}
            SendPhase::Ended => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body is already closed",
                )));
            }
            SendPhase::Reset => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP/2 request stream is reset",
                )));
            }
        }

        let wanted = input.len().min(MAX_UPLOAD_DATA_BYTES);
        state.stream.reserve_capacity(wanted);
        let granted = match ready!(state.stream.poll_capacity(cx)) {
            Some(Ok(granted)) => granted.min(wanted),
            Some(Err(source)) => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                return Poll::Ready(Err(h2_io_error("request body flow control failed", source)));
            }
            None => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body closed before the write",
                )));
            }
        };
        if granted == 0 {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                H2Error::ZeroCapacityGrant,
            )));
        }

        if let Err(source) = state
            .stream
            .send_data(Bytes::copy_from_slice(&input[..granted]), false)
        {
            state.stream.reserve_capacity(0);
            state.phase = SendPhase::Reset;
            return Poll::Ready(Err(h2_io_error("request DATA could not be sent", source)));
        }
        Poll::Ready(Ok(granted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        if state.phase == SendPhase::Reset {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 request stream is reset",
            )))
        } else {
            // DATA is owned by h2 once `poll_write` returns. The connection
            // driver, rather than this adapter, owns socket flushing. Keep a
            // bounded outstanding capacity request intact: the read half of a
            // split XHTTP stream may flush while its write half is waiting for
            // flow control, and cancelling that reservation would strand the
            // pending writer without a wakeup.
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Ended => Poll::Ready(Ok(())),
            SendPhase::Reset => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "HTTP/2 request stream is reset",
            ))),
            SendPhase::Open => {
                state.stream.reserve_capacity(0);
                if let Err(source) = state.stream.send_data(Bytes::new(), true) {
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(h2_io_error(
                        "request END_STREAM could not be sent",
                        source,
                    )));
                }
                state.phase = SendPhase::Ended;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Response HEADERS that have not arrived yet.
///
/// Dropping this value cancels the request, including a live upload half.
#[derive(Debug)]
pub struct H2PendingResponse {
    shared: Arc<SharedSend>,
    response_is_bodyless: bool,
    cancel_on_drop: bool,
    bdp: Option<Arc<BdpSampler>>,
    unread: Option<StreamUnread>,
}

impl H2PendingResponse {
    /// Waits for and validates the final response HEADERS.
    pub async fn open(mut self) -> Result<H2ResponseBody, H2Error> {
        let response = self.shared.lock()?.pending.take();
        let Some(response) = response else {
            self.cancel_on_drop = false;
            return Err(H2Error::RequestBodyReset);
        };
        let response = match response.await {
            Ok(response) => response,
            Err(source) => {
                self.shared.cancel();
                self.cancel_on_drop = false;
                return Err(protocol_error("response HEADERS failed", source));
            }
        };

        let (parts, recv) = response.into_parts();
        if parts.status != StatusCode::OK {
            self.shared.cancel();
            self.cancel_on_drop = false;
            return Err(H2Error::UnexpectedStatus {
                status: parts.status,
            });
        }

        self.cancel_on_drop = false;
        if self.response_is_bodyless || recv.is_end_stream() {
            // Dropping RecvStream clears any illegal DATA already queued for a
            // HEAD response and returns its receive capacity to h2. For an
            // ordinary END_STREAM-on-HEADERS response it also records clean
            // EOF before a caller can drop the body without polling it.
            drop(recv);
            return Ok(H2ResponseBody::new(
                parts.headers,
                None,
                self.shared.clone(),
                None,
            ));
        }

        let mut body = H2ResponseBody::new(
            parts.headers,
            Some(recv),
            self.shared.clone(),
            self.bdp.take(),
        );
        body.unread = self.unread.take();
        if let (Some(drain), Some(received)) = (&body.drain, &body.received) {
            let drain = Arc::clone(drain);
            let received = Arc::clone(received);
            if let Some(unread) = &body.unread {
                unread.compact_when_behind(Box::new(move || drain.start(received)));
            } else {
                drain.start(received);
            }
        }
        if let (Some(unread), Some(flow)) = (&body.unread, body.flow.as_mut()) {
            // A regulated stream opens with its share of the opening budget.
            let grant = unread.opening_grant();
            if grant > 0 {
                let _ = flow.grant_capacity(grant);
            }
        }

        if let (Some(unread), Some(received)) = (&body.unread, &body.received) {
            // A gate that resets this stream, because its reader took nothing
            // while others waited, drops what it holds unread and fails the
            // reader.
            let received = Arc::clone(received);
            let shared = Arc::clone(&body.shared);
            let mut flow = body.flow.clone();
            unread.on_reset(Box::new(move |withheld| {
                {
                    let mut guard = lock_received(&received);
                    // The connection gets back the credit of what is dropped
                    // here, and of what the stream withheld: the reader that
                    // would have returned it may never read again.
                    let dropped = guard.discard();
                    // Dropping a direct receiver gives back DATA still in
                    // h2. Only the dequeued tail and withheld bytes need
                    // an explicit release here.
                    guard.inline = None;
                    if let Some(flow) = flow.as_mut() {
                        let _ = flow.release_capacity(dropped + withheld);
                    }
                    guard.end = Some(ReceivedEnd::Failed(
                        "HTTP/2 response reset: its reader took nothing while the read gate was closed"
                            .to_owned(),
                    ));
                    if let Some(reader) = guard.reader.take() {
                        reader.wake();
                    }
                }
                shared.cancel();
            }));
        }
        Ok(body)
    }
}

impl Drop for H2PendingResponse {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.shared.cancel_pending();
        }
    }
}

/// Flow-controlled response body for one HTTP/2 request.
///
/// Dropping the body before EOF cancels the request, including a live upload
/// half. Successful completion consumes optional response trailers before it
/// reports EOF.
#[derive(Debug)]
pub struct H2ResponseBody {
    headers: HeaderMap,
    /// Absent for a response that ended with its HEADERS.
    received: Option<Arc<Mutex<ReceivedBody>>>,
    flow: Option<FlowControl>,
    drain: Option<Arc<ReceiveDrain>>,
    trailers: Option<HeaderMap>,
    eof: bool,
    failure: Option<String>,
    shared: Arc<SharedSend>,
    bdp: Option<Arc<BdpSampler>>,
    /// This response's DATA as a read gate counts it.
    unread: Option<StreamUnread>,
}

/// How large the blocks are that DATA waiting for a reader is copied into.
///
/// A copy of its own for every waiting frame (several KiB each, freed in the
/// order readers take them) left the allocator about half again as much
/// dirty but unused memory as the frames held, interleaved with the TUN's
/// short-lived packets: each MiB of receive window cost about 2.3 MiB of
/// process footprint on a phone profile, as measured on macOS. Frames copied end to end into
/// blocks of one size need fewer allocations, which the allocator reuses.
const RECEIVED_BLOCK_SIZE: usize = 16 * 1024;
/// A batch of tiny DATA frames triggers compaction by frame count long
/// before it needs a full block. Keep only the first such block small.
const SHORT_BLOCK_SIZE: usize = 1024;

/// A pending read and the compactor never poll one receive stream
/// concurrently. The handoff happens only inside the spawned task, under
/// the same short lock the reader and reset handler use.
#[derive(Debug)]
struct ReceiveDrain {
    runtime: tokio::runtime::Handle,
    task: OnceLock<JoinHandle<()>>,
}

impl ReceiveDrain {
    fn new() -> Self {
        Self {
            runtime: tokio::runtime::Handle::current(),
            task: OnceLock::new(),
        }
    }

    fn start(&self, received: Arc<Mutex<ReceivedBody>>) {
        self.task.get_or_init(|| {
            // A shared gate can trigger this callback on a different
            // driver or on a reader polled outside a Tokio runtime.
            self.runtime.spawn(async move {
                let recv = lock_received(&received).inline.take();
                if let Some(recv) = recv {
                    drain_response(recv, received).await;
                }
            })
        });
    }
}

impl Drop for ReceiveDrain {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// DATA received for one response. Active mobile readers copy directly
/// into the caller's buffer. Stalled readers use [`drain_response`].
#[derive(Debug, Default)]
struct ReceivedBody {
    inline: Option<RecvStream>,
    data: ReceivedData,
    end: Option<ReceivedEnd>,
    reader: Option<Waker>,
}

/// An inline reader can leave at most one partial frame. Keep that
/// slice directly, without allocating a queue that would stay with the
/// stream after the caller reads the rest of the frame.
#[derive(Debug)]
enum ReceivedData {
    Single(Bytes),
    Buffered {
        chunks: VecDeque<Bytes>,
        block: BytesMut,
    },
}

impl Default for ReceivedData {
    fn default() -> Self {
        Self::Single(Bytes::new())
    }
}

impl ReceivedBody {
    /// Drain ready frames in the caller, including a partial final read.
    /// Keep a strict quantum even for a peer sending many tiny frames.
    /// The next poll delivers a terminal result after any valid prefix.
    fn read_inline(
        &mut self,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
        extracted: &mut usize,
    ) {
        let Some(mut recv) = self.inline.take() else {
            return;
        };
        const FRAME_QUANTUM: usize = 32;
        let before = output.remaining();
        for _ in 0..FRAME_QUANTUM {
            if output.remaining() == 0 {
                self.inline = Some(recv);
                return;
            }
            match recv.poll_data(cx) {
                Poll::Pending => {
                    self.inline = Some(recv);
                    return;
                }
                Poll::Ready(Some(Ok(mut chunk))) => {
                    if chunk.len() < read_gate::SMALL_DATA {
                        *extracted += 1;
                    }
                    let take = output.remaining().min(chunk.len());
                    output.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        chunk.advance(take);
                        self.push(chunk);
                    }
                }
                Poll::Ready(Some(Err(source))) => {
                    self.end = Some(ReceivedEnd::Failed(format!(
                        "HTTP/2 response DATA failed: {source}"
                    )));
                    return;
                }
                Poll::Ready(None) => {
                    self.end = Some(match recv.poll_trailers(cx) {
                        Poll::Pending => {
                            self.inline = Some(recv);
                            return;
                        }
                        Poll::Ready(Ok(trailers)) => ReceivedEnd::Trailers(trailers),
                        Poll::Ready(Err(source)) => ReceivedEnd::Failed(format!(
                            "HTTP/2 response trailers failed: {source}"
                        )),
                    });
                    return;
                }
            }
        }
        self.inline = Some(recv);
        if output.remaining() == before {
            // Only empty DATA frames. No h2 waker was registered.
            cx.waker().wake_by_ref();
        }
    }

    /// Queues a frame for the reader. One that has to wait behind others is
    /// copied out of h2's read buffer, end to end into shared blocks.
    fn push(&mut self, chunk: Bytes) {
        if let ReceivedData::Single(first) = &mut self.data {
            if first.is_empty() {
                *first = chunk;
                return;
            }
            let mut chunks = VecDeque::new();
            let mut block = BytesMut::new();
            if first.len() + chunk.len() <= SHORT_BLOCK_SIZE {
                // Release the first frame's parser page too. In particular
                // a burst of 64 single-byte frames needs no deque at all.
                block = BytesMut::with_capacity(SHORT_BLOCK_SIZE);
                block.extend_from_slice(first);
            } else {
                chunks.push_back(std::mem::take(first));
            }
            self.data = ReceivedData::Buffered { chunks, block };
        }
        let ReceivedData::Buffered { chunks, block } = &mut self.data else {
            unreachable!()
        };
        let mut data = &chunk[..];
        while !data.is_empty() {
            if block.capacity() == 0 {
                *block = BytesMut::with_capacity(RECEIVED_BLOCK_SIZE);
            }
            let take = (block.capacity() - block.len()).min(data.len());
            block.extend_from_slice(&data[..take]);
            data = &data[take..];
            if block.len() == block.capacity() {
                chunks.push_back(std::mem::take(block).freeze());
            }
        }
    }

    /// Drain one batch under a single lock. A partial read leaves the
    /// remaining bytes visible to the reset handler, including the tail.
    fn read_into(&mut self, output: &mut ReadBuf<'_>) -> usize {
        let (chunks, block) = match &mut self.data {
            ReceivedData::Single(head) => {
                if head.is_empty() {
                    return 0;
                }
                let take = head.len().min(output.remaining());
                output.put_slice(&head[..take]);
                if take == head.len() {
                    *head = Bytes::new();
                } else {
                    head.advance(take);
                }
                return take;
            }
            ReceivedData::Buffered { chunks, block } => (chunks, block),
        };
        let before = output.remaining();
        while output.remaining() > 0 {
            if let Some(chunk) = chunks.front_mut() {
                let take = chunk.len().min(output.remaining());
                output.put_slice(&chunk[..take]);
                if take == chunk.len() {
                    chunks.pop_front();
                } else {
                    chunk.advance(take);
                }
            } else {
                let take = block.len().min(output.remaining());
                output.put_slice(&block[..take]);
                block.advance(take);
                break;
            }
        }
        if chunks.is_empty() && block.is_empty() {
            self.data = ReceivedData::default();
        }
        before - output.remaining()
    }

    fn discard(&mut self) -> usize {
        match std::mem::take(&mut self.data) {
            ReceivedData::Single(head) => head.len(),
            ReceivedData::Buffered { chunks, block } => {
                block.len() + chunks.iter().map(Bytes::len).sum::<usize>()
            }
        }
    }
}

#[derive(Debug)]
enum ReceivedEnd {
    Trailers(Option<HeaderMap>),
    Failed(String),
}

fn lock_received(received: &Mutex<ReceivedBody>) -> MutexGuard<'_, ReceivedBody> {
    received
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Moves response DATA out of h2 as it arrives.
///
/// h2 keeps every received frame as a slice of its shared read buffer, so
/// frames queued behind a slow or paused reader pin roughly twice their size:
/// eight stalled streams held about 60 MiB for 32 MiB of window. A frame that
/// has to wait is therefore copied (see [`ReceivedBody::push`]); a frame the
/// reader takes at once is passed through. Flow control is unchanged: credit returns
/// to the peer only as the reader consumes bytes.
async fn drain_response(mut recv: RecvStream, received: Arc<Mutex<ReceivedBody>>) {
    // Keep the real task waker installed throughout a burst. Probing with
    // a no-op waker and then awaiting DATA repeats the h2 queue lookup
    // and waker registration at the end of every available batch.
    let data = poll_fn(|cx| {
        let mut next = ready!(recv.poll_data(cx));
        let mut guard = lock_received(&received);
        let result = loop {
            let Some(data) = next else {
                break Poll::Ready(Ok(()));
            };
            match data {
                Ok(chunk) if chunk.is_empty() => {}
                // A response its gate reset keeps nothing more, and gives
                // the connection back the credit of what it drops.
                Ok(chunk) if guard.end.is_some() => {
                    let _ = recv.flow_control().release_capacity(chunk.len());
                }
                Ok(chunk) => guard.push(chunk),
                Err(source) => break Poll::Ready(Err(source)),
            }
            next = match recv.poll_data(cx) {
                Poll::Ready(data) => data,
                Poll::Pending => break Poll::Pending,
            };
        };
        let reader = guard.reader.take();
        drop(guard);
        if let Some(reader) = reader {
            reader.wake();
        }
        result
    })
    .await;
    let end = match data {
        Ok(()) => match recv.trailers().await {
            Ok(trailers) => ReceivedEnd::Trailers(trailers),
            Err(source) => {
                ReceivedEnd::Failed(format!("HTTP/2 response trailers failed: {source}"))
            }
        },
        Err(source) => ReceivedEnd::Failed(format!("HTTP/2 response DATA failed: {source}")),
    };
    let mut guard = lock_received(&received);
    // A gate reset can race the peer's FIN. Never turn discarded DATA into
    // a successful, truncated response.
    guard.end.get_or_insert(end);
    if let Some(reader) = guard.reader.take() {
        reader.wake();
    }
}

impl H2ResponseBody {
    fn new(
        headers: HeaderMap,
        recv: Option<RecvStream>,
        shared: Arc<SharedSend>,
        bdp: Option<Arc<BdpSampler>>,
    ) -> Self {
        let Some(mut recv) = recv else {
            return Self {
                headers,
                received: None,
                flow: None,
                drain: None,
                trailers: None,
                eof: true,
                failure: None,
                shared,
                bdp,
                unread: None,
            };
        };
        let flow = recv.flow_control().clone();
        let received = Arc::new(Mutex::new(ReceivedBody {
            inline: Some(recv),
            ..ReceivedBody::default()
        }));
        Self {
            headers,
            received: Some(received),
            flow: Some(flow),
            drain: Some(Arc::new(ReceiveDrain::new())),
            trailers: None,
            eof: false,
            failure: None,
            shared,
            bdp,
            unread: None,
        }
    }

    /// Response headers excluding the HTTP/2 pseudo-headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Trailers received after the response body reached EOF.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    /// Releases to h2 the credit this stream withheld.
    fn release_withheld(&mut self) {
        if let (Some(unread), Some(flow)) = (&self.unread, self.flow.as_mut()) {
            let withheld = unread.take_withheld();
            if withheld > 0 {
                let _ = flow.release_capacity(withheld);
            }
        }
    }

    fn cancel_receive(&mut self) {
        self.shared.cancel();
        self.release_withheld();
        if let Some(received) = &self.received {
            let mut guard = lock_received(received);
            guard.inline = None;
            let dropped = guard.discard();
            // A live upload can keep h2's stream reference after the
            // response is gone. Return extracted but unread bytes now.
            guard.end.get_or_insert(ReceivedEnd::Trailers(None));
            drop(guard);
            if dropped != 0 {
                if let Some(flow) = &mut self.flow {
                    let _ = flow.release_capacity(dropped);
                }
            }
        }
        self.drain = None;
    }

    fn fail(&mut self, message: String) -> io::Error {
        self.failure = Some(message.clone());
        self.cancel_receive();
        self.received = None;
        self.flow = None;
        self.unread = None;
        io::Error::new(io::ErrorKind::ConnectionReset, message)
    }
}

impl Drop for H2ResponseBody {
    fn drop(&mut self) {
        if !self.eof && self.failure.is_none() {
            self.cancel_receive();
        }
    }
}

impl AsyncRead for H2ResponseBody {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.eof {
            return Poll::Ready(Ok(()));
        }
        if let Some(failure) = &this.failure {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                failure.clone(),
            )));
        }

        let Some(received) = this.received.as_ref() else {
            this.eof = true;
            return Poll::Ready(Ok(()));
        };
        let mut guard = lock_received(received);
        let before = output.remaining();
        guard.read_into(output);
        let mut extracted = 0;
        if output.remaining() > 0 && guard.inline.is_some() {
            guard.read_inline(cx, output, &mut extracted);
        }
        let copied = before - output.remaining();
        if copied == 0 {
            match guard.end.take() {
                Some(ReceivedEnd::Trailers(trailers)) => {
                    drop(guard);
                    this.release_withheld();
                    this.trailers = trailers;
                    this.received = None;
                    this.flow = None;
                    this.unread = None;
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Some(ReceivedEnd::Failed(message)) => {
                    drop(guard);
                    return Poll::Ready(Err(this.fail(message)));
                }
                None => {
                    if guard
                        .reader
                        .as_ref()
                        .is_none_or(|old| !old.will_wake(cx.waker()))
                    {
                        guard.reader = Some(cx.waker().clone());
                    }
                    drop(guard);
                    if let Some(unread) = &this.unread {
                        unread.waiting_after(extracted);
                    }
                    return Poll::Pending;
                }
            }
        }

        guard.reader = None;
        drop(guard);
        // The stream may withhold part of what was read, or get back
        // what it withheld (see `read_gate::regulate`).
        let (returned, grant) = match &this.unread {
            Some(unread) => unread.consumed_batch(copied, extracted),
            None => (copied, 0),
        };
        let release = match this.flow.as_mut() {
            Some(flow) => {
                let released = if returned > 0 {
                    flow.release_capacity(returned)
                } else {
                    Ok(())
                };
                if grant > 0 {
                    let _ = flow.grant_capacity(grant);
                }
                released
            }
            None => Ok(()),
        };
        if let Err(source) = release {
            // AsyncRead must report the bytes already placed in output
            // before surfacing a terminal error.
            this.fail(format!("HTTP/2 response flow control failed: {source}"));
            return Poll::Ready(Ok(()));
        }
        if let Some(bdp) = &this.bdp {
            bdp.record_data(copied);
        }
        Poll::Ready(Ok(()))
    }
}

fn protocol_error(context: &'static str, source: h2::Error) -> H2Error {
    H2Error::Protocol { context, source }
}

fn h2_io_error(context: &'static str, source: h2::Error) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        protocol_error(context, source),
    )
}

fn state_io_error() -> io::Error {
    io::Error::other(H2Error::StatePoisoned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::XhttpConfigInput;

    #[tokio::test]
    async fn owned_post_respects_partial_grants_and_keeps_data_frames_bounded() {
        for window in [8191, 65535] {
            let (io, peer) = tokio::io::duplex(16 << 10);
            let mut builder = h2::server::Builder::new();
            builder.initial_window_size(window).max_frame_size(65536);
            let (client, server) = tokio::join!(
                connect_h2(Box::new(io)),
                builder.handshake::<_, Bytes>(peer),
            );
            let client = client.unwrap();
            let mut server = server.unwrap();
            let request = Request::post("https://example.test/packet")
                .body(())
                .unwrap();
            let (mut upload, pending) = client.start_streaming_upload(request).await.unwrap();
            let (request, mut respond) = server.accept().await.unwrap().unwrap();
            let drive =
                tokio::spawn(async move { while let Some(Ok(_)) = server.accept().await {} });
            let input: Bytes = (0..(3 * OWNED_UPLOAD_QUANTUM + 7))
                .map(|n| (n % 251) as u8)
                .collect::<Vec<_>>()
                .into();
            let mut recv = request.into_body();
            let receive = async {
                let mut out = Vec::new();
                while let Some(frame) = recv.data().await {
                    let frame = frame.unwrap();
                    assert!(!frame.is_empty() && frame.len() <= MAX_UPLOAD_DATA_BYTES);
                    out.extend_from_slice(&frame);
                    recv.flow_control().release_capacity(frame.len()).unwrap();
                }
                out
            };
            let (sent, received) = tokio::time::timeout(Duration::from_secs(3), async {
                tokio::join!(upload.send_owned(input.clone()), receive)
            })
            .await
            .unwrap();
            sent.unwrap();
            assert_eq!(received, input);
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();
            let _body = pending.open().await.unwrap();
            drive.abort();
        }
    }

    #[tokio::test]
    async fn idle_upload_probes_control_without_touching_data_credit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let budget = Budget::low_memory();
        let streams = ConnectionStreams::new(ReadGate::new(budget.limit(Category::H2)));
        let unread = streams.register(1);
        let (socket, mut peer) = tokio::io::duplex(128);
        let (mut client, _) = WatchedIo::new(
            Box::new(socket),
            false,
            Some(streams),
            Some(budget.clone()),
            None,
        );
        for _ in 0..2 {
            assert!(client.read_u8().now_or_never().is_none());
            assert_eq!(budget.snapshot().used, 0);
        }
        let full = budget
            .try_reserve(Category::H2, budget.limit(Category::H2))
            .unwrap();
        let before = budget.snapshot().denied;
        let update = [0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 5];
        peer.write_all(&update).await.unwrap();
        peer.write_all(&[0, 0, 4, 0, 0, 0, 0, 0, 1, 9, 8, 7, 6])
            .await
            .unwrap();
        let mut control = [0; 13];
        client.read_exact(&mut control).await.unwrap();
        assert_eq!(control, update);
        client.read_exact(&mut [0; 9]).await.unwrap();
        assert_eq!(budget.snapshot().denied, before);
        assert!(client.read_u8().now_or_never().is_none());
        drop(full);
        let mut data = [0; 4];
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(data, [9, 8, 7, 6]);
        assert_eq!(client.idle_reads, 0);
        assert_eq!(budget.snapshot().used, 4);
        drop(unread);
        assert_eq!(budget.snapshot().used, 0);
    }

    async fn mobile_response(
        budget: &Budget,
    ) -> (H2Client, H2ResponseBody, SendStream<Bytes>, JoinHandle<()>) {
        let (io, peer) = tokio::io::duplex(128 << 10);
        let params = H2ClientParams::default();
        let (client, server) = tokio::join!(
            connect_h2_with_options(
                Box::new(io),
                None,
                H2ReceiveWindow::constrained(STREAM_WINDOW_SIZE),
                CONNECTION_WINDOW_SIZE,
                &params,
                budget,
            ),
            h2::server::handshake(peer),
        );
        let client = client.unwrap();
        let mut server = server.unwrap();
        let request = Request::get("https://example.test/stream")
            .body(())
            .unwrap();
        let pending = client.start_fixed(request, Bytes::new()).await.unwrap();
        let (_, mut respond) = server.accept().await.unwrap().unwrap();
        let send = respond
            .send_response(http::Response::new(()), false)
            .unwrap();
        let task = tokio::spawn(async move { while let Some(Ok(_)) = server.accept().await {} });
        let body = pending.open().await.unwrap();
        (client, body, send, task)
    }

    #[tokio::test]
    async fn compacting_from_a_non_tokio_thread_uses_the_body_runtime() {
        let drain = Arc::new(ReceiveDrain::new());
        let outside = drain.clone();
        std::thread::spawn(move || {
            assert!(tokio::runtime::Handle::try_current().is_err());
            outside.start(Arc::new(Mutex::new(ReceivedBody::default())));
        })
        .join()
        .unwrap();
        let task = drain.task.get().expect("drain scheduled");
        tokio::time::timeout(Duration::from_secs(3), async {
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mobile_compacts_unread_short_data_not_a_lifetime_total() {
        use tokio::io::AsyncReadExt;
        let budget = Budget::mobile();
        let (client, mut body, mut send, task) = mobile_response(&budget).await;
        let gate = client.streams.as_ref().unwrap().gate();
        tokio::time::timeout(Duration::from_secs(3), async {
            for _ in 0..40 {
                send.send_data(Bytes::from_static(b"a"), false).unwrap();
            }
            let mut first = [0; 40];
            body.read_exact(&mut first).await.unwrap();
            assert_eq!(first, [b'a'; 40]);
            for _ in 0..40 {
                send.send_data(Bytes::from_static(b"b"), false).unwrap();
            }
            while gate.unread() != 40 {
                tokio::task::yield_now().await;
            }
            assert!(body.drain.as_ref().unwrap().task.get().is_none());
            for _ in 0..24 {
                send.send_data(Bytes::from_static(b"c"), false).unwrap();
            }
            while body.drain.as_ref().unwrap().task.get().is_none() {
                tokio::task::yield_now().await;
            }
            assert_eq!(gate.unread(), 64);
            send.send_data(Bytes::new(), true).unwrap();
            let mut rest = Vec::new();
            body.read_to_end(&mut rest).await.unwrap();
            assert_eq!(&rest[..40], &[b'b'; 40]);
            assert_eq!(&rest[40..], &[b'c'; 24]);
        })
        .await
        .unwrap();
        assert_eq!(gate.unread(), 0);
        assert_eq!(budget.snapshot().used, 0);
        task.abort();
    }

    #[tokio::test]
    async fn mobile_active_reader_preserves_partial_frames_and_trailers_without_a_worker() {
        use tokio::io::AsyncReadExt;
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let (client, mut body, mut send, task) = mobile_response(&budget).await;
            let gate = client.streams.as_ref().unwrap().gate();
            send.send_data(Bytes::from_static(b"abcdef"), false)
                .unwrap();
            let mut first = [0; 2];
            body.read_exact(&mut first).await.unwrap();
            assert_eq!(first, *b"ab");
            assert_eq!(gate.unread(), 4);
            assert!(matches!(
                &lock_received(body.received.as_ref().unwrap()).data,
                ReceivedData::Single(head) if head.as_ref() == b"cdef"
            ));
            for i in 0..40 {
                send.send_data(Bytes::from(vec![i]), false).unwrap();
            }
            let mut trailers = HeaderMap::new();
            trailers.insert("x-result", "ok".parse().unwrap());
            send.send_trailers(trailers).unwrap();
            let mut tail = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), body.read_to_end(&mut tail))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&tail[..4], b"cdef");
            assert!(tail[4..].iter().copied().eq(0..40));
            assert_eq!(body.trailers().unwrap()["x-result"], "ok");
            assert!(body.drain.as_ref().unwrap().task.get().is_none());
            assert_eq!(gate.unread(), 0);
            assert_eq!(budget.snapshot().used, 0);
            task.abort();
        }
    }

    #[tokio::test]
    async fn mobile_handoff_keeps_the_partial_head_before_compacted_data() {
        use tokio::io::AsyncReadExt;
        let budget = Budget::mobile();
        let (client, mut body, mut send, task) = mobile_response(&budget).await;
        let gate = client.streams.as_ref().unwrap().gate();
        send.send_data(Bytes::from_static(b"first"), false).unwrap();
        assert_eq!(body.read_u8().await.unwrap(), b'f');
        let payload: Vec<u8> = (0..(260 << 10)).map(|i| (i % 251) as u8).collect();
        send.send_data(Bytes::copy_from_slice(&payload), true)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while body.drain.as_ref().unwrap().task.get().is_none()
                || lock_received(body.received.as_ref().unwrap())
                    .inline
                    .is_some()
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a standing queue must switch to compact blocks");
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), body.read_to_end(&mut tail))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&tail[..4], b"irst");
        assert_eq!(&tail[4..], payload);
        assert_eq!(gate.unread(), 0);
        assert_eq!(budget.snapshot().used, 0);
        task.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_gate_reset_discards_inline_tail_and_fails_the_reader() {
        use tokio::io::AsyncReadExt;
        let budget = Budget::low_memory();
        let (client, mut body, mut send, task) = mobile_response(&budget).await;
        let gate = client.streams.as_ref().unwrap().gate();
        send.send_data(Bytes::from_static(b"abcd"), false).unwrap();
        assert_eq!(body.read_u8().await.unwrap(), b'a');
        assert_eq!(gate.unread(), 3);
        tokio::time::advance(read_gate::STALL_AFTER).await;
        assert_eq!(gate.check(Instant::now(), read_gate::Check::Frozen), 3);
        assert_eq!(
            body.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::ConnectionReset
        );
        assert_eq!(gate.unread(), 0);
        assert_eq!(budget.snapshot().used, 0);
        task.abort();
    }

    #[tokio::test]
    async fn mobile_partial_data_can_share_a_read_but_keeps_its_tail_under_pressure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for pressure in [false, true] {
            let budget = Budget::low_memory();
            let limit = budget.limit(Category::H2);
            let streams = ConnectionStreams::new(ReadGate::new(limit));
            let unread = streams.register(1);
            let (socket, mut peer) = tokio::io::duplex(128);
            let (mut client, _) = WatchedIo::new(
                Box::new(socket),
                false,
                Some(streams),
                Some(budget.clone()),
                None,
            );
            let frame = [0, 0, 4, 0, 0, 0, 0, 0, 1, 9, 8, 7, 6];
            peer.write_all(&frame).await.unwrap();
            peer.write_all(&frame).await.unwrap();
            client.read_exact(&mut [0; 10]).await.unwrap();
            assert_eq!(budget.snapshot().used, 4);
            let held = pressure.then(|| budget.try_reserve(Category::H2, limit - 4).unwrap());
            let mut bytes = [0; 64];
            let n = client.read(&mut bytes).await.unwrap();
            assert_eq!(n, if pressure { 3 } else { 16 });
            assert_eq!(&bytes[..3], &frame[10..]);
            if !pressure {
                assert_eq!(&bytes[3..n], &frame);
            }
            drop(held);
            assert_eq!(budget.snapshot().used, if pressure { 4 } else { 8 });
            drop(unread);
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[tokio::test]
    async fn mobile_h2_control_frames_progress_at_the_cap_and_data_waits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let budget = Budget::low_memory();
        let limit = budget.limit(Category::H2);
        let mut occupied = budget.try_reserve(Category::H2, limit).unwrap();
        let streams = ConnectionStreams::new(ReadGate::new(limit));
        let unread = streams.register(1);
        let (socket, mut peer) = tokio::io::duplex(128);
        let (mut client, _) = WatchedIo::new(
            Box::new(socket),
            false,
            Some(streams),
            Some(budget.clone()),
            None,
        );
        let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        peer.write_all(&ping).await.unwrap();
        peer.write_all(&[0, 0, 4, 0, 0, 0, 0, 0, 1, 9, 8, 7, 6])
            .await
            .unwrap();
        let mut control = [0; 17];
        client.read_exact(&mut control).await.unwrap();
        assert_eq!(control, ping);
        client.read_exact(&mut [0; 9]).await.unwrap();
        assert!(client.read_u8().now_or_never().is_none());
        occupied.shrink_to(limit - 4);
        assert_eq!(client.read_u8().await.unwrap(), 9);
        // Even a partial DATA frame has room to complete under pressure.
        assert_eq!(budget.snapshot().used, limit);
        let mut tail = [0; 3];
        client.read_exact(&mut tail).await.unwrap();
        assert_eq!(tail, [8, 7, 6]);
        drop(occupied);
        assert_eq!(budget.snapshot().used, 4);
        unread.consumed(1);
        assert_eq!(budget.snapshot().used, 3);
        drop(unread);
        assert_eq!(budget.snapshot().used, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_h2_frees_stalled_data_when_the_core_fills_before_the_gate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let budget = Budget::low_memory();
        let gate = ReadGate::new(budget.limit(Category::H2));
        let streams = ConnectionStreams::new(gate.clone());
        let stalled = streams.register(1);
        let live = streams.register(3);
        let (socket, mut peer) = tokio::io::duplex(128);
        let (mut client, _) = WatchedIo::new(
            Box::new(socket),
            false,
            Some(streams),
            Some(budget.clone()),
            None,
        );
        peer.write_all(&[0, 0, 4, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4])
            .await
            .unwrap();
        client.read_exact(&mut [0; 9]).await.unwrap();
        assert_eq!(budget.snapshot().used, 0, "a header alone pins no payload");
        client.read_exact(&mut [0; 4]).await.unwrap();
        assert_eq!(gate.unread(), 4);
        assert!(!gate.is_closed());
        let held = [
            budget.try_reserve(Category::TunTcp, 8 << 20).unwrap(),
            budget.try_reserve(Category::Grpc, 6 << 20).unwrap(),
            budget.try_reserve(Category::TunPacket, 1 << 20).unwrap(),
            budget.try_reserve(Category::TunUdp, (1 << 20) - 4).unwrap(),
        ];
        assert_eq!(budget.snapshot().used, budget.snapshot().limit);
        peer.write_all(&[0, 0, 4, 0, 0, 0, 0, 0, 3, 5, 6, 7, 8])
            .await
            .unwrap();
        client.read_exact(&mut [0; 9]).await.unwrap();
        let mut payload = [0; 4];
        tokio::time::timeout(read_gate::STALL_AFTER * 2, client.read_exact(&mut payload))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(payload, [5, 6, 7, 8]);
        assert_eq!(gate.resets(), 1);
        assert_eq!(gate.unread(), 4);
        drop((held, stalled, live));
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn short_compacted_burst_releases_the_parser_and_stays_small() {
        let mut body = ReceivedBody::default();
        let page = Bytes::from(vec![b'x'; RECEIVED_BLOCK_SIZE]);
        body.push(page.slice(..1));
        let mut expected = vec![b'x'];
        for i in 1..64 {
            body.push(Bytes::from(vec![i]));
            expected.push(i);
        }
        assert!(page.is_unique());
        let ReceivedData::Buffered { chunks, block } = &body.data else {
            panic!("tiny frames should share one allocation")
        };
        assert_eq!(chunks.capacity(), 0);
        assert_eq!(block.capacity(), SHORT_BLOCK_SIZE);
        assert_eq!(&block[..], expected);

        let mut bytes = vec![0; 31];
        assert_eq!(body.read_into(&mut ReadBuf::new(&mut bytes)), 31);
        assert_eq!(bytes, expected[..31]);
        let next = vec![0x99; RECEIVED_BLOCK_SIZE + 10];
        expected.extend_from_slice(&next);
        body.push(Bytes::from(next));
        let mut rest = vec![0; expected.len() - 31];
        assert_eq!(body.read_into(&mut ReadBuf::new(&mut rest)), rest.len());
        assert_eq!(rest, expected[31..]);
        assert!(matches!(&body.data, ReceivedData::Single(b) if b.is_empty()));
    }

    #[test]
    fn waiting_frames_share_blocks_and_an_idle_body_keeps_none() {
        let mut body = ReceivedBody::default();
        let frames: Vec<Vec<u8>> = (0..6u8).map(|i| vec![i; 7 * 1024]).collect();
        for frame in &frames {
            body.push(Bytes::copy_from_slice(frame));
        }
        // The first frame passes through; the next five (35 KiB) are copied
        // end to end into two full 16 KiB blocks and an unsealed tail.
        let ReceivedData::Buffered { chunks, block } = &body.data else {
            panic!("expected buffered frames")
        };
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[1].len(), RECEIVED_BLOCK_SIZE);
        assert_eq!(chunks[2].len(), RECEIVED_BLOCK_SIZE);
        assert_eq!(block.len(), 3 * 1024);
        let mut bytes = vec![0; 48 * 1024];
        let mut output = ReadBuf::new(&mut bytes);
        assert_eq!(body.read_into(&mut output), 42 * 1024);
        assert_eq!(output.filled(), frames.concat());
        assert!(matches!(&body.data, ReceivedData::Single(b) if b.is_empty()));
        // A frame larger than a block is split over blocks.
        body.push(Bytes::from_static(b"first"));
        body.push(Bytes::from(vec![9u8; 40 * 1024]));
        let ReceivedData::Buffered { chunks, block } = &body.data else {
            panic!("expected buffered frames")
        };
        assert_eq!(chunks.len(), 1 + 2);
        assert_eq!(block.len(), 8 * 1024);
        assert!(chunks.iter().all(|c| c.len() <= RECEIVED_BLOCK_SIZE));
    }

    #[test]
    fn tiny_data_frames_use_one_entry_per_block_and_refund_the_partial_tail() {
        let mut body = ReceivedBody::default();
        let count = 2 * RECEIVED_BLOCK_SIZE + 100;
        for _ in 0..count {
            body.push(Bytes::from_static(b"x"));
        }
        let ReceivedData::Buffered { chunks, block } = &body.data else {
            panic!("expected buffered frames")
        };
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].len(), SHORT_BLOCK_SIZE);
        assert_eq!(chunks[1].len(), RECEIVED_BLOCK_SIZE);
        assert_eq!(block.len(), count - SHORT_BLOCK_SIZE - RECEIVED_BLOCK_SIZE);
        let mut bytes = vec![0; count - 30];
        let mut output = ReadBuf::new(&mut bytes);
        assert_eq!(body.read_into(&mut output), count - 30);
        assert!(output.filled().iter().all(|&b| b == b'x'));
        // A new frame must stay behind the partially consumed tail.
        body.push(Bytes::from_static(b"yyy"));
        let mut buf = [0; 31];
        assert_eq!(body.read_into(&mut ReadBuf::new(&mut buf)), 31);
        assert_eq!(&buf[..30], &[b'x'; 30]);
        assert_eq!(buf[30], b'y');
        body.push(Bytes::from(vec![0; RECEIVED_BLOCK_SIZE]));
        assert_eq!(body.discard(), 2 + RECEIVED_BLOCK_SIZE);
        assert_eq!(body.discard(), 0);
        assert!(matches!(&body.data, ReceivedData::Single(b) if b.is_empty()));
    }

    fn config(window: Option<u32>) -> XhttpConfig {
        XhttpConfig::normalize(XhttpConfigInput {
            h2_stream_receive_window: window,
            ..XhttpConfigInput::default()
        })
        .unwrap()
    }

    #[test]
    fn a_standard_host_keeps_chromiums_fixed_window() {
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Standard),
            H2ReceiveWindow::Fixed(6 << 20)
        );
    }

    #[test]
    fn a_constrained_host_opens_smaller_and_grows_to_the_default() {
        let default = H2ReceiveWindow::Adaptive {
            initial: 1 << 20,
            max: 6 << 20,
            connection: 16 << 20,
        };
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Constrained),
            default
        );
        assert_eq!(
            H2ReceiveWindow::for_host(MemoryClass::Constrained),
            H2ReceiveWindow::Adaptive {
                initial: 1 << 20,
                max: 4 << 20,
                connection: 16 << 20,
            }
        );
        assert_eq!(H2ReceiveWindow::Fixed(6 << 20).connection(), 16 << 20);
    }

    #[test]
    fn a_configured_window_stays_fixed_on_every_host() {
        for class in [MemoryClass::Standard, MemoryClass::Constrained] {
            // Explicitly setting the adaptive ceiling also opts out of adaptation.
            for bytes in [4 << 20, 8 << 20] {
                assert_eq!(
                    H2ReceiveWindow::for_config(&config(Some(bytes)), class),
                    H2ReceiveWindow::Fixed(bytes)
                );
            }
        }
    }

    #[tokio::test]
    async fn write_byte_timeout_closes_a_stalled_handshake() {
        let params = H2ClientParams {
            write_byte_timeout: Some(Duration::from_millis(30)),
            ..H2ClientParams::default()
        };
        // The peer never reads, so the duplex pipe fills and the preface
        // write stays pending until the configured byte timeout fires.
        let (client, _server) = tokio::io::duplex(1);
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            connect_h2_with_options(
                Box::new(client),
                None,
                H2ReceiveWindow::Fixed(4 << 20),
                15 << 20,
                &params,
                &Budget::standard(),
            ),
        )
        .await
        .expect("write timeout should settle the handshake");
        assert!(result.is_err(), "the stalled handshake must fail");
        assert!(started.elapsed() >= Duration::from_millis(20));
    }
}
