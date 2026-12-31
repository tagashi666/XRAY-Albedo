//! XHTTP mode orchestration over the HTTP/1.1, HTTP/2, and HTTP/3 wire engines.
//!
//! Every network stream comes from [`XhttpDial`]. The closure is supplied by
//! the outer transport dialer so Android socket protection, Happy Eyeballs,
//! TLS, and REALITY stay on their existing path instead of being bypassed by
//! an eager `TcpStream::connect` hidden in this module.
//!
//! Xmux is a client-slot manager, not one transport-wide connection pool.
//! Every slot owns its HTTP/2 connection and safe HTTP/1.1 packet pool; the
//! logical stream owns an open-usage lease. That distinction is load-bearing
//! because Xray's default `maxConnections = 3` bounds the shared HTTP-client
//! pool while still allowing simultaneous logical flows to reuse connections.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use async_compression::tokio::bufread::GzipDecoder;
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http::{header, HeaderName, HeaderValue, Method, Request, Version};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use xray_routing::Target;

use super::super::http_headers::HeaderMap as XhttpHeaderMap;
use super::config::{XhttpConfig, XhttpEndpoint, XhttpMode, XhttpRange, XhttpUplinkDataPlacement};
use super::h1::{start_chunked_request, start_fixed_request, H1Error, H1Request, H1ResponseBody};
use super::h2::{connect_h2_with_options, H2Client, H2Error, H2ReceiveWindow, H2ResponseBody};
use super::h2_params::{decode_h2_params, H2ClientParams};
use super::h3::{
    connect_h3_candidates, mobile_connection_limit, H3Client, H3ConnectConfig, H3Error,
    H3QuicConfig, H3ResponseBody,
};
use super::padding::draw_range;
use super::post_pacing::{Pacer, Receipt};
use super::request::{
    compose_packet_request, compose_stream_request, XhttpRequest, XhttpRequestBody,
    XhttpRequestError, XhttpStreamBody,
};
use super::session::{generate_session_id, XhttpSessionIdError};
use super::uplink_pipe::{
    mobile_packet_pipe, packet_pipe, Packet, PacketPipeReader, PostReservation,
};
use crate::mobile_budget::Budget;
use crate::{
    utls_tls::TlsAlpnPolicy, BoxedTransportStream, ConnectorConfig, HappyEyeballsConfig,
    TransportDialer, TransportError, TransportStream,
};

const PACKET_RESPONSE_CAP_FALLBACK: usize = 1;
const MAX_PACKET_RESPONSE_TASKS: usize = 256;
const MAX_H1_IDLE_UPLOAD_STREAMS: usize = 256;
const HTTP_MULTIPLEXED_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
// Ordinary checkouts stay isolated. Under heavy mobile fanout a second
// GET can use the real opener as a nonblocking capacity probe. Packet
// uploads probe only other upload connections, never the download leg.
const H3_REQUESTS_PER_CONNECTION: usize = 1;

pub type XhttpDialFuture =
    Pin<Box<dyn Future<Output = Result<BoxedTransportStream, TransportError>> + Send + 'static>>;
pub type XhttpDial = Arc<dyn Fn() -> XhttpDialFuture + Send + Sync + 'static>;
pub type XhttpH3DialFuture =
    Pin<Box<dyn Future<Output = Result<H3Client, H3Error>> + Send + 'static>>;
pub type XhttpH3Dial = Arc<dyn Fn() -> XhttpH3DialFuture + Send + Sync + 'static>;
#[doc(hidden)]
pub type XhttpClock = Arc<dyn Fn() -> Instant + Send + Sync + 'static>;

type BoxedRead = Box<dyn AsyncRead + Send + Unpin + 'static>;
type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin + 'static>;
type OpenReadFuture =
    Pin<Box<dyn Future<Output = Result<BoxedRead, XhttpTransportError>> + Send + 'static>>;

#[derive(Debug)]
struct PreparedRequest {
    request: XhttpRequest,
    reservation: Option<PostReservation>,
    /// True only when this transport inserted `Accept-Encoding: gzip`.
    /// Keeping this separate from the headers is security- and parity-
    /// relevant: an explicit non-empty caller header must never trigger
    /// transparent response decoding.
    auto_gzip: bool,
}

impl PreparedRequest {
    fn take_packet(&mut self) -> Result<Bytes, XhttpTransportError> {
        // For header and cookie placement the POST is bodyless but the
        // encoded data still lives in HEADERS until submission succeeds.
        if matches!(self.request.body, XhttpRequestBody::None) {
            return Ok(Bytes::new());
        }
        take_fixed_packet_body(&mut self.request, self.reservation.take())
    }
}

struct PacketWorkerContext<'a> {
    input: &'a mut PacketPipeReader,
    session: String,
    response_cap: usize,
    upload_client: Arc<XmuxClient>,
    dial: XhttpModeDial,
    failure: Arc<SharedFailure>,
}

#[derive(Clone)]
pub enum XhttpModeDial {
    Stream(XhttpDial),
    Http3(XhttpH3Dial),
}

impl XhttpModeDial {
    fn stream(&self) -> Result<XhttpDial, XhttpTransportError> {
        match self {
            Self::Stream(dial) => Ok(Arc::clone(dial)),
            Self::Http3(_) => Err(XhttpTransportError::MissingProtocolDial("TCP")),
        }
    }

    fn http3(&self) -> Result<XhttpH3Dial, XhttpTransportError> {
        match self {
            Self::Http3(dial) => Ok(Arc::clone(dial)),
            Self::Stream(_) => Err(XhttpTransportError::MissingProtocolDial("UDP")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpHttpVersion {
    Http1,
    Http2,
    Http3,
}

/// Xray's signed, config-build-normalized xmux policy.
///
/// The ranges deliberately remain signed: a value selected as zero or less
/// disables that bound upstream. An entirely omitted/all-zero JSON object is
/// converted by the config parser to [`Self::default`], matching Xray's
/// `SplitHTTPConfig.Build`; explicit non-default negative values must not be
/// silently reinterpreted as defaults here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhttpXmuxPolicy {
    pub max_concurrency: XhttpRange,
    pub max_connections: XhttpRange,
    pub c_max_reuse_times: XhttpRange,
    pub h_max_request_times: XhttpRange,
    pub h_max_reusable_secs: XhttpRange,
    pub h_keep_alive_period_secs: i64,
}

impl Default for XhttpXmuxPolicy {
    fn default() -> Self {
        Self {
            max_concurrency: XhttpRange::default(),
            max_connections: XhttpRange::exact(3),
            c_max_reuse_times: XhttpRange::default(),
            h_max_request_times: XhttpRange { from: 600, to: 900 },
            h_max_reusable_secs: XhttpRange {
                from: 1_800,
                to: 3_000,
            },
            h_keep_alive_period_secs: 0,
        }
    }
}

#[derive(Debug, Error)]
pub enum XhttpTransportError {
    #[error("XHTTP stream-one cannot use an independent download transport")]
    SplitStreamOne,
    #[error("XHTTP dial failed: {0}")]
    Dial(#[source] TransportError),
    #[error(transparent)]
    Compose(#[from] XhttpRequestError),
    #[error(transparent)]
    Http1(#[from] H1Error),
    #[error(transparent)]
    Http2(#[from] H2Error),
    #[error(transparent)]
    Http3(#[from] H3Error),
    #[error("XHTTP request could not be represented as HTTP/2: {0}")]
    InvalidHttp2Request(String),
    #[error("XHTTP request could not be represented as HTTP/3: {0}")]
    InvalidHttp3Request(String),
    #[error("XHTTP random source failed: {0}")]
    Random(#[source] rand::Error),
    #[error("XHTTP random source lock is poisoned")]
    RandomStatePoisoned,
    #[error(transparent)]
    SessionId(#[from] XhttpSessionIdError),
    #[error("XHTTP xmux range has descending bounds")]
    DescendingXmuxRange,
    #[error("XHTTP xmux maxConnections cannot be enabled with maxConcurrency")]
    ConflictingXmuxConnectionLimits,
    #[error("XHTTP xmux candidate count does not fit the random selector")]
    XmuxCandidateCountTooLarge,
    #[error("XHTTP xmux reusable deadline is outside the platform clock range")]
    XmuxReusableDeadlineOverflow,
    #[error("XHTTP packet size does not fit this platform")]
    PacketSizeTooLarge,
    #[error("XHTTP packet worker limit does not fit this platform")]
    WorkerLimitTooLarge,
    #[error("XHTTP shared HTTP/2 dial failed: {0}")]
    SharedHttp2Dial(Arc<str>),
    #[error("{0}")]
    InvalidH2Params(String),
    #[error("XHTTP shared HTTP/3 dial failed: {0}")]
    SharedHttp3Dial(Arc<str>),
    #[error("XHTTP {0} connection source is unavailable for the selected HTTP version")]
    MissingProtocolDial(&'static str),
    #[error("XHTTP packet worker stopped before reporting upload completion")]
    UploadCompletionLost,
    #[error("XHTTP background task failed: {0}")]
    BackgroundTask(String),
    #[error("XHTTP I/O failed: {0}")]
    Io(#[source] io::Error),
}

impl XhttpTransportError {
    fn retires_client(&self) -> bool {
        !matches!(self, Self::Io(error) if is_gzip_decode_error(error))
    }
}

/// Independently resolved endpoint used when opening a split XHTTP flow.
pub struct XhttpConnectTarget<'a> {
    pub connector: &'a ConnectorConfig,
    pub target: &'a Target,
    pub candidates: &'a [SocketAddr],
    pub happy_eyeballs: Option<&'a HappyEyeballsConfig>,
}

struct DownloadContext<'a> {
    transport: &'a XhttpTransport,
    client: Arc<XmuxClient>,
    dial: XhttpModeDial,
}

/// A dial-ready XHTTP transport shared by every logical stream of one
/// outbound.
#[derive(Clone)]
pub struct XhttpTransport {
    config: Arc<XhttpConfig>,
    endpoint: Arc<XhttpEndpoint>,
    http_version: XhttpHttpVersion,
    /// Shared: every H3 dial takes its own copy.
    h3_quic: Arc<H3QuicConfig>,
    rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
    xmux: Arc<XmuxManager>,
    pacing: Option<Arc<Pacer>>,
}

impl fmt::Debug for XhttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpTransport")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .field("http_version", &self.http_version)
            .field("h3_quic", &self.h3_quic)
            .finish_non_exhaustive()
    }
}

impl XhttpTransport {
    pub fn new(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
    ) -> Result<Self, XhttpTransportError> {
        Self::new_with_h3_quic(
            config,
            endpoint,
            http_version,
            xmux_policy,
            H3QuicConfig::default(),
        )
    }

    pub fn new_with_h3_quic(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
        mut h3_quic: H3QuicConfig,
    ) -> Result<Self, XhttpTransportError> {
        if http_version == XhttpHttpVersion::Http3 {
            if h3_quic.keep_alive_interval.is_none() {
                h3_quic.keep_alive_interval = match xmux_policy.h_keep_alive_period_secs {
                    0 => Some(Duration::from_secs(10)),
                    period if period > 0 => Some(Duration::from_secs(period as u64)),
                    _ => None,
                };
            }
            h3_quic.diagnostics()?;
            // Xray's XHTTP dialer has no case for it and panics on dial.
            if matches!(h3_quic.congestion, super::H3Congestion::Brutal { .. }) {
                return Err(super::H3Error::BrutalNeedsHysteria.into());
            }
        }
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> = Arc::new(StdMutex::new(Box::new(OsRng)));
        let clock: XhttpClock = Arc::new(Instant::now);
        let idle_limit = usize::try_from(config.max_buffered_posts)
            .unwrap_or(PACKET_RESPONSE_CAP_FALLBACK)
            .clamp(PACKET_RESPONSE_CAP_FALLBACK, MAX_H1_IDLE_UPLOAD_STREAMS);
        let xmux = Arc::new(XmuxManager::new(
            xmux_policy,
            H2PoolSettings {
                budget: Budget::current(),
                window: H2ReceiveWindow::for_config(&config, crate::memory_class()),
                params_raw: config.h2_params.clone(),
                stream_window_configured: config.h2_stream_receive_window_configured,
            },
            idle_limit,
            Arc::clone(&rng),
            clock,
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        )?);
        let pacing = if config.mode == XhttpMode::PacketUp
            && matches!(
                config.uplink_data.placement,
                XhttpUplinkDataPlacement::Auto | XhttpUplinkDataPlacement::Body
            ) {
            Pacer::for_core(&xmux.h2_settings.budget, http_version)
        } else {
            None
        };
        Ok(Self {
            pacing,
            config: Arc::new(config),
            endpoint: Arc::new(endpoint),
            http_version,
            h3_quic: Arc::new(h3_quic),
            rng,
            xmux,
        })
    }

    #[doc(hidden)]
    pub fn with_rng(mut self, rng: Box<dyn RngCore + Send>) -> Result<Self, XhttpTransportError> {
        let rng = Arc::new(StdMutex::new(rng));
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_settings.clone(),
            self.xmux.h1_idle_limit,
            Arc::clone(&rng),
            Arc::clone(&self.xmux.clock),
            self.xmux.h2_idle_timeout,
        )?);
        self.rng = rng;
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_clock(mut self, clock: XhttpClock) -> Result<Self, XhttpTransportError> {
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_settings.clone(),
            self.xmux.h1_idle_limit,
            Arc::clone(&self.rng),
            clock,
            self.xmux.h2_idle_timeout,
        )?);
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_h2_idle_timeout(mut self, timeout: Duration) -> Result<Self, XhttpTransportError> {
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_settings.clone(),
            self.xmux.h1_idle_limit,
            Arc::clone(&self.rng),
            Arc::clone(&self.xmux.clock),
            timeout,
        )?);
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_h3_idle_timeout(self, timeout: Duration) -> Result<Self, XhttpTransportError> {
        self.with_h2_idle_timeout(timeout)
    }

    #[doc(hidden)]
    pub fn config(&self) -> &XhttpConfig {
        &self.config
    }

    /// Read-only seam for parser-to-runtime compatibility tests. The HTTP
    /// engine is selected while the outbound is compiled, before any socket
    /// exists, so exposing that decision avoids inferring it from network I/O.
    #[doc(hidden)]
    pub fn http_version(&self) -> XhttpHttpVersion {
        self.http_version
    }

    /// Read-only seam for verifying the effective scheme and authority after
    /// XHTTP host, TLS/REALITY SNI, and destination fallbacks are resolved.
    #[doc(hidden)]
    pub fn endpoint(&self) -> &XhttpEndpoint {
        &self.endpoint
    }

    #[doc(hidden)]
    pub fn shares_xmux_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.xmux, &other.xmux)
    }

    /// Follows `changes` as the first dial through a
    /// [`TransportDialer`](crate::TransportDialer) does: a seam for the
    /// integration tests, which dial through closures of their own.
    #[doc(hidden)]
    pub fn follow_network_changes(&self, changes: &crate::NetworkChanges) {
        self.xmux.follow(changes);
    }

    #[doc(hidden)]
    pub async fn xmux_client_count(&self) -> usize {
        self.xmux.clients.lock().await.len()
    }

    #[doc(hidden)]
    pub async fn xmux_open_usages(&self) -> Vec<i32> {
        self.xmux
            .clients
            .lock()
            .await
            .iter()
            .map(|client| client.open_usage.load(Ordering::Acquire))
            .collect()
    }

    /// Active request reservations on every pooled HTTP/2 connection.
    ///
    /// This is a deterministic lifecycle seam for integration tests: aborting
    /// a Tokio response monitor is asynchronous, so tests which assert later
    /// connection reuse must first observe its reservation being released.
    #[doc(hidden)]
    pub async fn h2_connection_activity_counts(&self) -> Vec<usize> {
        let clients = self.xmux.clients.lock().await.clone();
        let mut counts = Vec::new();
        for client in clients {
            counts.extend(client.h2_pool.connection_activity_counts().await);
        }
        counts
    }

    /// Effective HTTP/2 read-idle/PING cadence retained for the H2 lifecycle
    /// layer. `None` is the explicit negative-value disable sentinel; zero in
    /// config becomes Xray's Chrome-like 45-second default.
    #[doc(hidden)]
    pub fn h2_keep_alive_period(&self) -> Option<Duration> {
        self.xmux.h2_keep_alive_period
    }

    #[doc(hidden)]
    pub fn h3_quic_config(&self) -> &H3QuicConfig {
        &self.h3_quic
    }

    /// Opens a logical flow through the existing protected/resolved dial path.
    ///
    /// Arguments are cloned only when a client slot actually needs a new
    /// socket. Keeping them out of [`Self::new`] lets the outbound retain this
    /// transport (and its xmux state) before DNS candidates and a per-attempt
    /// connector are available.
    pub(crate) async fn open_stream(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_stream_with_mode_dial(self.mode_dial(
            dialer,
            connector,
            original_target,
            candidates,
            happy_eyeballs,
        )?)
        .await
    }

    /// Opens a logical flow whose GET uses an independently configured pool
    /// and carrier. Both resolved targets retain the same host dialer.
    /// Opens the upload leg through `dialer` and the download leg, with its
    /// own transport, through `down_dialer`.
    pub async fn open_split_stream(
        &self,
        dialer: &TransportDialer,
        upload: XhttpConnectTarget<'_>,
        download: &Self,
        down_dialer: &TransportDialer,
        down: XhttpConnectTarget<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let up_dial = self.mode_dial(
            dialer,
            upload.connector,
            upload.target,
            upload.candidates,
            upload.happy_eyeballs,
        )?;
        let down_dial = download.mode_dial(
            down_dialer,
            down.connector,
            down.target,
            down.candidates,
            down.happy_eyeballs,
        )?;
        self.open_with_download(up_dial, Some((download, down_dial)))
            .await
    }

    #[doc(hidden)]
    pub async fn open_split_stream_with_dials(
        &self,
        upload: XhttpModeDial,
        download: &Self,
        down: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_with_download(upload, Some((download, down)))
            .await
    }

    fn mode_dial(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<XhttpModeDial, XhttpTransportError> {
        if self.http_version == XhttpHttpVersion::Http3 {
            let material = dialer
                .h3_dial_material(connector, self.h3_quic.chrome_parrot)
                .map_err(XhttpTransportError::Dial)?;
            let candidates = candidates.to_vec();
            let happy_eyeballs = happy_eyeballs.copied();
            let quic = self.h3_quic.clone();
            let realm =
                (quic.udp_realm.is_some() || quic.udp_xdns.is_some()).then(|| dialer.realm_env());
            let dial: XhttpH3Dial = Arc::new(move || {
                let candidates = candidates.clone();
                let material = material.clone();
                let quic = H3QuicConfig::clone(&quic);
                let realm = realm.clone();
                Box::pin(async move {
                    let remote_addr = candidates
                        .first()
                        .copied()
                        .ok_or(H3Error::NoResolvedCandidate)?;
                    connect_h3_candidates(
                        H3ConnectConfig {
                            remote_addr,
                            server_name: material.server_name,
                            tls_config: material.tls_config,
                            socket_protector: material.socket_protector,
                            quic,
                            realm,
                            network_changes: Some(material.network_changes),
                        },
                        &candidates,
                        happy_eyeballs.as_ref(),
                    )
                    .await
                })
            });
            return Ok(XhttpModeDial::Http3(dial));
        }

        // Over HTTP/1.1 and HTTP/2 a connection stays on the network it was
        // dialed on; over HTTP/3 its socket moves with the QUIC rebind.
        self.xmux.follow(dialer.network_changes());
        let dialer = dialer.clone();
        let connector = connector.clone();
        let original_target = original_target.clone();
        let candidates = candidates.to_vec();
        let happy_eyeballs = happy_eyeballs.copied();
        let alpn_policy = match self.http_version {
            XhttpHttpVersion::Http1 => TlsAlpnPolicy::Http1Upgrade,
            XhttpHttpVersion::Http2 => TlsAlpnPolicy::HttpClient,
            XhttpHttpVersion::Http3 => return Err(XhttpTransportError::MissingProtocolDial("UDP")),
        };
        let dial: XhttpDial = Arc::new(move || {
            let dialer = dialer.clone();
            let connector = connector.clone();
            let original_target = original_target.clone();
            let candidates = candidates.clone();
            Box::pin(async move {
                dialer
                    .connect_resolved_with_alpn_policy(
                        &connector,
                        &original_target,
                        &candidates,
                        happy_eyeballs.as_ref(),
                        alpn_policy,
                    )
                    .await
            })
        });
        Ok(XhttpModeDial::Stream(dial))
    }

    #[doc(hidden)]
    pub async fn open_stream_with_dial(
        &self,
        dial: XhttpDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_stream_with_mode_dial(XhttpModeDial::Stream(dial))
            .await
    }

    #[doc(hidden)]
    pub async fn open_stream_with_h3_dial(
        &self,
        dial: XhttpH3Dial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_stream_with_mode_dial(XhttpModeDial::Http3(dial))
            .await
    }

    async fn open_stream_with_mode_dial(
        &self,
        dial: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_with_download(dial, None).await
    }

    async fn open_with_download(
        &self,
        dial: XhttpModeDial,
        download: Option<(&Self, XhttpModeDial)>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        if download.is_some() && self.config.mode == XhttpMode::StreamOne {
            return Err(XhttpTransportError::SplitStreamOne);
        }
        let (client, usage) = self.xmux.select_client().await?;
        let selected = Arc::clone(&client);
        let mut usages = FlowUsage {
            upload: usage,
            download: None,
        };
        let down = match download {
            Some((transport, dial)) => {
                let (client, usage) = transport.xmux.select_client().await?;
                usages.download = Some(usage);
                DownloadContext {
                    transport,
                    client,
                    dial,
                }
            }
            None => DownloadContext {
                transport: self,
                client: Arc::clone(&client),
                dial: dial.clone(),
            },
        };
        let result = match self.config.mode {
            XhttpMode::StreamOne => self.open_stream_one(client, usages, dial).await,
            XhttpMode::StreamUp => self.open_stream_up(client, usages, dial, &down).await,
            XhttpMode::PacketUp => self.open_packet_up(client, usages, dial, &down).await,
        };
        if result.is_err() {
            selected.mark_closed();
            down.client.mark_closed();
        }
        result
    }

    async fn open_stream_one(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        client.consume_request();
        let prepared = self.compose_stream("", XhttpStreamBody::Streaming)?;
        let auto_gzip = prepared.auto_gzip;
        let failure = Arc::new(SharedFailure::new());
        let (uplink, opening, connection_activity) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let (upload, pending) = start_chunked_request(stream, &head).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h1_response_reader(response, auto_gzip))
                });
                (Box::new(upload) as BoxedWrite, opening, Vec::new())
            }
            XhttpHttpVersion::Http2 => {
                let checkout = client.h2_client(dial.stream()?).await?;
                let request = h2_request(&prepared.request, &self.endpoint, None)?;
                let (upload, pending) = checkout.client.start_streaming(request).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h2_response_reader(response, auto_gzip))
                });
                (
                    Box::new(upload) as BoxedWrite,
                    opening,
                    vec![checkout.activity],
                )
            }
            XhttpHttpVersion::Http3 => {
                let checkout = client.h3_client(dial.http3()?, H3Leg::Download).await?;
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let (upload, pending) = checkout.client.start_streaming(request).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h3_response_reader(response, auto_gzip))
                });
                (
                    Box::new(upload) as BoxedWrite,
                    opening,
                    vec![checkout.activity],
                )
            }
        };
        let (downlink, opener) =
            spawn_deferred_reader(opening, Arc::clone(&failure), Arc::clone(&client));

        Ok(Box::new(XhttpLogicalStream::new(
            downlink,
            uplink,
            failure,
            vec![opener],
            connection_activity,
            usage,
        )))
    }

    async fn open_stream_up(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
        down: &DownloadContext<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let session = self.new_session_id()?;
        let failure = Arc::new(SharedFailure::new());
        let (downlink, connection_activity, downlink_opener) = down
            .transport
            .open_download(
                &down.client,
                &session,
                down.dial.clone(),
                Arc::clone(&failure),
            )
            .await?;
        client.consume_request();
        let prepared = self.compose_stream(&session, XhttpStreamBody::Streaming)?;
        let auto_gzip = prepared.auto_gzip;

        let mut uplink_activity = None;
        let (uplink, monitor): (BoxedWrite, JoinHandle<()>) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let (upload, pending) = start_chunked_request(stream, &head).await?;
                let monitor_failure = Arc::clone(&failure);
                let monitor_client = Arc::clone(&client);
                let monitor = tokio::spawn(async move {
                    let result = async {
                        let response = pending.open().await?;
                        drain_h1_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        if error.retires_client() {
                            monitor_client.mark_closed();
                        }
                        monitor_failure.record_error(&error);
                    }
                });
                (Box::new(upload), monitor)
            }
            XhttpHttpVersion::Http2 => {
                let monitor_client = Arc::clone(&client);
                let checkout = client.h2_client(dial.stream()?).await?;
                let request = h2_request(&prepared.request, &self.endpoint, None)?;
                // The response is a status only, and Xray-core's server may
                // send it only once the upload ends.
                let (upload, pending) = checkout.client.start_streaming_upload(request).await?;
                let monitor_failure = Arc::clone(&failure);
                let activity = Arc::new(checkout.activity);
                uplink_activity = Some(activity.clone());
                let monitor = tokio::spawn(async move {
                    let _activity = activity;
                    let result = async {
                        let response = pending.open().await?;
                        drain_h2_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        if error.retires_client() {
                            monitor_client.mark_closed();
                        }
                        monitor_failure.record_error(&error);
                    }
                });
                (Box::new(upload), monitor)
            }
            XhttpHttpVersion::Http3 => {
                let monitor_client = Arc::clone(&client);
                let checkout = client.h3_client(dial.http3()?, H3Leg::Upload).await?;
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let (upload, pending) = checkout.client.start_streaming(request).await?;
                let monitor_failure = Arc::clone(&failure);
                let activity = Arc::new(checkout.activity);
                uplink_activity = Some(activity.clone());
                let monitor = tokio::spawn(async move {
                    let _activity = activity;
                    let result = async {
                        let response = pending.open().await?;
                        drain_h3_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        if error.retires_client() {
                            monitor_client.mark_closed();
                        }
                        monitor_failure.record_error(&error);
                    }
                });
                (Box::new(upload), monitor)
            }
        };

        let mut stream = XhttpLogicalStream::new(
            downlink,
            uplink,
            failure,
            vec![downlink_opener.into_handle(), monitor],
            connection_activity,
            usage,
        );
        stream.uplink_activity = uplink_activity;
        Ok(Box::new(stream))
    }

    async fn open_packet_up(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
        down: &DownloadContext<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let session = self.new_session_id()?;
        let failure = Arc::new(SharedFailure::new());
        let (downlink, connection_activity, downlink_opener) = down
            .transport
            .open_download(
                &down.client,
                &session,
                down.dial.clone(),
                Arc::clone(&failure),
            )
            .await?;
        // The pipe's capacity is the largest POST: the worker sends whatever
        // has gathered in it as one body.
        let max_packet = usize::try_from(self.draw(self.config.max_each_post_bytes)?)
            .map_err(|_| XhttpTransportError::PacketSizeTooLarge)?;
        let response_cap = usize::try_from(self.config.max_buffered_posts)
            .map_err(|_| XhttpTransportError::WorkerLimitTooLarge)?
            .clamp(PACKET_RESPONSE_CAP_FALLBACK, MAX_PACKET_RESPONSE_TASKS);
        let budget = &self.xmux.h2_settings.budget;
        let mobile = budget.is_mobile();
        let (mut uplink, mut worker_input) = if mobile
            && matches!(
                self.config.uplink_data.placement,
                XhttpUplinkDataPlacement::Header | XhttpUplinkDataPlacement::Cookie
            ) {
            super::uplink_pipe::encoded_packet_pipe(max_packet, budget.clone())
        } else if mobile {
            mobile_packet_pipe(max_packet, budget.clone())
        } else {
            packet_pipe(max_packet)
        };
        uplink.pacing = self.pacing.clone();
        // Delayed filling trades a wake-up for a larger turn in a
        // crowded POST pool. LowMemory and a dedicated QUIC peer are
        // limited by smaller flights. Keep feeding them continuously.
        if self.pacing.is_some()
            && !budget.is_low_memory()
            && (self.http_version != XhttpHttpVersion::Http3
                || !super::h3::uses_single_outbound_pool(budget))
        {
            worker_input.pace_bulk(self.config.min_posts_interval_ms.from);
        }
        // Status-only responses have no POST body but still own a request
        // task and a transport stream until they are drained.
        let response_cap = if mobile {
            response_cap.min(if budget.is_low_memory() { 2 } else { 4 })
        } else {
            response_cap
        };
        let worker_failure = Arc::clone(&failure);
        let response_failure = Arc::clone(&failure);
        let transport = self.clone();
        let worker = tokio::spawn(async move {
            if let Err(error) = transport
                .run_packet_worker(PacketWorkerContext {
                    // Publish the original failure before dropping the
                    // reader, which also wakes blocked writers.
                    input: &mut worker_input,
                    session,
                    response_cap,
                    upload_client: client,
                    dial,
                    failure: response_failure,
                })
                .await
            {
                worker_failure.record_error(&error);
            }
        });

        Ok(Box::new(XhttpLogicalStream::new(
            downlink,
            Box::new(uplink),
            failure,
            vec![downlink_opener.into_handle(), worker],
            connection_activity,
            usage,
        )))
    }

    async fn open_download(
        &self,
        client: &Arc<XmuxClient>,
        session: &str,
        dial: XhttpModeDial,
        failure: Arc<SharedFailure>,
    ) -> Result<(BoxedRead, Vec<ConnectionActivityLease>, AbortTaskGuard), XhttpTransportError>
    {
        client.consume_request();
        let prepared = self.compose_stream(session, XhttpStreamBody::None)?;
        let auto_gzip = prepared.auto_gzip;
        let (opening, activity) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let pending = start_fixed_request(stream, &head, &[]).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h1_response_reader(response, auto_gzip))
                });
                (opening, Vec::new())
            }
            XhttpHttpVersion::Http2 => {
                let checkout = client.h2_client(dial.stream()?).await?;
                let request = h2_request(&prepared.request, &self.endpoint, None)?;
                let pending = checkout.client.start_fixed(request, Bytes::new()).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h2_response_reader(response, auto_gzip))
                });
                (opening, vec![checkout.activity])
            }
            XhttpHttpVersion::Http3 => {
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let (pending, activity) = client.h3_pool.open_get(dial.http3()?, request).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h3_response_reader(response, auto_gzip))
                });
                (opening, vec![activity])
            }
        };
        let (reader, opener) = spawn_deferred_reader(opening, failure, Arc::clone(client));
        Ok((reader, activity, AbortTaskGuard::new(opener)))
    }

    async fn run_packet_worker(
        &self,
        context: PacketWorkerContext<'_>,
    ) -> Result<(), XhttpTransportError> {
        let PacketWorkerContext {
            input,
            session,
            response_cap,
            mut upload_client,
            dial,
            failure,
        } = context;

        let mut sequence = 0_i64;
        let mut last_request = None;
        // The logical stream's main lease continues to cover its original
        // downlink client. Packet rotation can move the uplink to another
        // client, which needs an independent reservation until that uploader
        // rotates again or all of its response tasks have completed.
        let mut rotated_upload_usage = None;
        match self.http_version {
            XhttpHttpVersion::Http1 => loop {
                let Some((body, reservation)) = input.take_reserved().await else {
                    return Ok(());
                };
                self.wait_packet_interval(&mut last_request).await?;
                self.rotate_packet_client_if_needed(&mut upload_client, &mut rotated_upload_usage)
                    .await?;
                let mut request = self.compose_packet(&session, &sequence.to_string(), body)?;
                request.reservation = reservation;
                sequence = sequence.wrapping_add(1);
                // The upstream H1 raw pool writes one request, then consumes
                // its response before that same connection can be checked out
                // again. Waiting here preserves that ordering and is what
                // makes returning a socket to our safe pool possible.
                // Keep H1's handshake and parser out of the idle worker
                // frame, including workers that can only ever use H2/H3.
                let sent =
                    Box::pin(self.send_h1_packet(&upload_client, dial.stream()?, request)).await?;
                // The answered POST's buffer carries the body after the one
                // gathering now, for as long as the flow keeps uploading.
                if let Some(spent) = sent {
                    input.recycle(spent);
                }
            },
            XhttpHttpVersion::Http2 | XhttpHttpVersion::Http3 => {
                // `scMaxBufferedPosts` is an inbound reassembly bound in Xray,
                // not an explicit client concurrency setting. Using it here
                // is a defensive cap on response monitors until normalized
                // xmux policy supplies the real client-side limit. Crucially,
                // the next request is released after its upload completes,
                // not after its response body drains.
                let mut responses = JoinSet::new();
                loop {
                    while responses.len() >= response_cap {
                        join_packet_response(&mut responses).await?;
                    }
                    while let Some(completed) = responses.try_join_next() {
                        packet_response_result(completed)?;
                    }

                    let Some((body, reservation)) = take_packet_input(
                        input,
                        &mut responses,
                        self.wait_packet_interval(&mut last_request),
                    )
                    .await?
                    else {
                        while !responses.is_empty() {
                            join_packet_response(&mut responses).await?;
                        }
                        return Ok(());
                    };

                    let receipt = if let Some(pacer) = &self.pacing {
                        // Only the FIFO wait may add a new delay. Reap
                        // responses during it and keep one queue position.
                        let ticket = watch_responses(&mut responses, async {
                            Ok(pacer.admit(body.len()).await)
                        })
                        .await?;
                        if let Some((error, _)) = failure.error() {
                            return Err(XhttpTransportError::Io(error));
                        }
                        // Measure the next configured interval from this
                        // actual admission, not from before the FIFO wait.
                        last_request = Some(Instant::now());
                        ticket
                    } else {
                        None
                    };
                    self.rotate_packet_client_if_needed(
                        &mut upload_client,
                        &mut rotated_upload_usage,
                    )
                    .await?;
                    let mut request = self.compose_packet(&session, &sequence.to_string(), body)?;
                    request.reservation = reservation;
                    sequence = sequence.wrapping_add(1);
                    // The ordered sender runs here. It can start the next
                    // POST once DATA is submitted, even when the previous
                    // response still needs to drain. Keep the much larger
                    // dial/send future out of every idle worker.
                    let sent = Box::pin(self.send_multiplexed_packet(
                        &upload_client,
                        &dial,
                        request,
                        receipt,
                        &mut responses,
                        &failure,
                    ))
                    .await;
                    if let Err(error) = sent {
                        if error.retires_client() {
                            upload_client.mark_closed();
                        }
                        return Err(error);
                    }
                }
            }
        }
    }

    async fn rotate_packet_client_if_needed(
        &self,
        client: &mut Arc<XmuxClient>,
        rotated_usage: &mut Option<XmuxUsageLease>,
    ) -> Result<(), XhttpTransportError> {
        let remaining = client.consume_request();
        if remaining <= 0 || client.is_expired((self.xmux.clock)()) {
            // Xray decrements the retiring client's budget before selecting a
            // replacement, and the request which triggers rotation does not
            // decrement the replacement. Preserve that slightly surprising
            // accounting so hMaxRequestTimes has the same observable cadence.
            let (replacement, usage) = self.xmux.select_client().await?;
            *client = replacement;
            *rotated_usage = Some(usage);
        }
        Ok(())
    }

    async fn wait_packet_interval(
        &self,
        last_request: &mut Option<Instant>,
    ) -> Result<(), XhttpTransportError> {
        // Upstream gates on the lower bound before drawing. A mixed `0-N`
        // range therefore disables pacing entirely; drawing and sleeping for
        // its positive outcomes would be a wire-timing divergence.
        if self.config.min_posts_interval_ms.from > 0 {
            let delay_ms = self.draw(self.config.min_posts_interval_ms)?;
            if let Some(last) = *last_request {
                let deadline = last + Duration::from_millis(u64::from(delay_ms));
                if Instant::now() < deadline {
                    tokio::time::sleep_until(deadline).await;
                }
            }
        }
        *last_request = Some(Instant::now());
        Ok(())
    }

    async fn send_h1_packet(
        &self,
        client: &Arc<XmuxClient>,
        dial: XhttpDial,
        prepared: PreparedRequest,
    ) -> Result<Option<Vec<u8>>, XhttpTransportError> {
        debug_assert!(!prepared.auto_gzip);
        let body = fixed_packet_body(&prepared.request)?;
        let mut retry_stale_pool_entry = true;
        loop {
            let pooled = client.h1_pool.take().await;
            let was_pooled = pooled.is_some();
            let stream = match pooled {
                Some(stream) => stream,
                None => dial_one(&dial).await?,
            };
            let head = h1_request(&prepared.request, &self.endpoint);
            let pending = match start_fixed_request(stream, &head, body).await {
                Ok(pending) => pending,
                Err(error)
                    if was_pooled
                        && retry_stale_pool_entry
                        && matches!(
                            &error,
                            H1Error::RequestWrite {
                                bytes_written: 0,
                                ..
                            }
                        ) =>
                {
                    retry_stale_pool_entry = false;
                    continue;
                }
                Err(error) => {
                    client.mark_closed();
                    return Err(error.into());
                }
            };
            // Once the complete request is on the wire, a response/status
            // failure is authoritative. Retrying here would duplicate a POST
            // which the server may already have accepted; only a stale pooled
            // socket rejected during request delivery gets the one retry
            // above.
            // The H1 writer has flushed the complete body and no retry
            // remains. A mobile request must release its allocation and
            // charge now, even when the status never arrives. Desktop
            // keeps recycling its buffer through the next exchange.
            let recycle = if prepared.reservation.is_some() {
                drop(prepared);
                None
            } else if let XhttpRequestBody::Bytes(sent) = prepared.request.body {
                Some(sent)
            } else {
                None
            };
            let response = pending.open().await.map_err(|error| {
                client.mark_closed();
                XhttpTransportError::Http1(error)
            })?;
            let reusable = reusable_h1_stream(response)
                .await
                .inspect_err(|_| client.mark_closed())?;
            if let Some(stream) = reusable {
                client.h1_pool.put(stream).await;
            }
            return Ok(recycle);
        }
    }

    async fn send_multiplexed_packet(
        &self,
        client: &Arc<XmuxClient>,
        dial: &XhttpModeDial,
        request: PreparedRequest,
        receipt: Option<Receipt>,
        responses: &mut JoinSet<Result<(), StoredFailure>>,
        failure: &Arc<SharedFailure>,
    ) -> Result<(), XhttpTransportError> {
        let monitor = PacketMonitor {
            receipt,
            client,
            responses,
            failure,
        };
        match self.http_version {
            XhttpHttpVersion::Http2 => self.send_h2_packet(dial.stream()?, request, monitor).await,
            XhttpHttpVersion::Http3 => self.send_h3_packet(dial.http3()?, request, monitor).await,
            XhttpHttpVersion::Http1 => {
                Err(XhttpTransportError::MissingProtocolDial("multiplexed HTTP"))
            }
        }
    }

    async fn send_h2_packet(
        &self,
        dial: XhttpDial,
        mut prepared: PreparedRequest,
        monitor: PacketMonitor<'_>,
    ) -> Result<(), XhttpTransportError> {
        let client = monitor.client;
        let body = prepared.take_packet()?;
        let auto_gzip = prepared.auto_gzip;
        let exchange = async {
            let mut force_fresh = false;
            loop {
                let checkout = if force_fresh {
                    client.fresh_h2_client(Arc::clone(&dial)).await?
                } else {
                    client.h2_client(Arc::clone(&dial)).await?
                };
                let request = h2_request(&prepared.request, &self.endpoint, Some(body.len()))?;
                // Go's HTTP/2 client ends a bodyless request on its HEADERS
                // frame; header/cookie data placement has no body at all.
                // An uploaded packet's response is a status only.
                let started = if body.is_empty() {
                    checkout
                        .client
                        .start_fixed_upload(request, Bytes::new())
                        .await
                        .map(|pending| (None, pending))
                } else {
                    checkout
                        .client
                        .start_streaming_upload(request)
                        .await
                        .map(|(upload, pending)| (Some(upload), pending))
                };
                match started {
                    Ok((upload, pending)) => return Ok((checkout, upload, pending)),
                    Err(error)
                        if !force_fresh
                            && checkout.was_pooled
                            && error.is_remote_goaway_before_request_commit() =>
                    {
                        checkout.retire();
                        force_fresh = true;
                    }
                    Err(error) => return Err(XhttpTransportError::Http2(error)),
                }
            }
        }
        .await;
        let (checkout, upload, pending) = exchange?;
        drop(prepared);
        let send = async move {
            if let Some(mut upload) = upload {
                upload.send_owned(body).await?;
            }
            Ok(())
        };
        let receive = async move { drain_h2_response(pending.open().await?, auto_gzip).await };
        monitor.exchange(checkout.activity, send, receive).await
    }

    async fn send_h3_packet(
        &self,
        dial: XhttpH3Dial,
        mut prepared: PreparedRequest,
        monitor: PacketMonitor<'_>,
    ) -> Result<(), XhttpTransportError> {
        let body = prepared.take_packet()?;
        let auto_gzip = prepared.auto_gzip;
        let request = h3_request(&prepared.request, &self.endpoint, Some(body.len()))?;
        let header_guard = prepared.reservation.take();
        drop(prepared);
        let (mut upload, pending, activity) = monitor
            .client
            .h3_pool
            .open_packet(dial, request, body)
            .await?;
        drop(header_guard);
        let send = async move { upload.shutdown().await.map_err(XhttpTransportError::Io) };
        let receive = async move { drain_h3_response(pending.open().await?, auto_gzip).await };
        monitor.exchange(activity, send, receive).await
    }

    fn compose_stream(
        &self,
        session: &str,
        body: XhttpStreamBody,
    ) -> Result<PreparedRequest, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        let mut request =
            compose_stream_request(&self.config, &self.endpoint, session, body, &mut **rng)?;
        if self.http_version == XhttpHttpVersion::Http1 {
            request.headers.set("Connection", "close");
        }
        let auto_gzip = prepare_auto_gzip(&mut request, true);
        Ok(PreparedRequest {
            request,
            auto_gzip,
            reservation: None,
        })
    }

    fn compose_packet(
        &self,
        session: &str,
        sequence: &str,
        payload: Vec<u8>,
    ) -> Result<PreparedRequest, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        let mut request = compose_packet_request(
            &self.config,
            &self.endpoint,
            session,
            sequence,
            payload,
            &mut **rng,
        )?;
        // Xray's H1 packet uploader calls Request.Write directly, bypassing
        // net/http.Transport's compression policy. H2/H3 packet requests do
        // pass through their transports and therefore receive auto-gzip.
        let auto_gzip =
            prepare_auto_gzip(&mut request, self.http_version != XhttpHttpVersion::Http1);
        Ok(PreparedRequest {
            request,
            auto_gzip,
            reservation: None,
        })
    }

    fn draw(&self, range: super::config::NormalizedRange) -> Result<u32, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        draw_range(range, &mut **rng)
            .map_err(XhttpRequestError::from)
            .map_err(XhttpTransportError::from)
    }

    fn new_session_id(&self) -> Result<String, XhttpTransportError> {
        generate_session_id(&self.config.session_id, &mut **self.rng_guard()?)
            .map_err(XhttpTransportError::from)
    }

    fn rng_guard(&self) -> Result<StdMutexGuard<'_, Box<dyn RngCore + Send>>, XhttpTransportError> {
        self.rng
            .lock()
            .map_err(|_| XhttpTransportError::RandomStatePoisoned)
    }
}

struct PacketMonitor<'a> {
    receipt: Option<Receipt>,
    client: &'a Arc<XmuxClient>,
    responses: &'a mut JoinSet<Result<(), StoredFailure>>,
    failure: &'a Arc<SharedFailure>,
}

impl PacketMonitor<'_> {
    // Poll both directions even when the peer answers before consuming
    // the request. A synchronous status needs no task. Otherwise hand off
    // only the remaining response, without retaining the POST's sender,
    // dial, request, or an extra completion channel. The activity lease
    // spans both halves, including an early successful response.
    async fn exchange(
        self,
        activity: impl Send + 'static,
        send: impl Future<Output = Result<(), XhttpTransportError>>,
        receive: impl Future<Output = Result<(), XhttpTransportError>> + Send + 'static,
    ) -> Result<(), XhttpTransportError> {
        // Setup is complete. A response which preceded the upload is
        // not an acknowledgement and must not train the pacer.
        let measurement = self.receipt.map(|receipt| (receipt, Instant::now()));
        tokio::pin!(send);
        let mut receive = Box::pin(receive);
        tokio::select! {
            biased;
            result = &mut receive => {
                result?;
                return send.await;
            }
            result = &mut send => result?,
        }
        let client = Arc::clone(self.client);
        let failure = Arc::clone(self.failure);
        self.responses.spawn(async move {
            let _activity = activity;
            let result = receive.await;
            if result.is_ok() {
                if let Some((receipt, start)) = measurement {
                    receipt.complete(start.elapsed());
                }
            }
            result.map_err(|error| {
                if error.retires_client() {
                    client.mark_closed();
                }
                // Wake a reader or writer even when the packet worker
                // itself is blocked waiting for an unrelated upload.
                let stored = StoredFailure::from_error(&error);
                failure.record(stored.clone());
                stored
            })
        });
        Ok(())
    }
}

async fn dial_one(dial: &XhttpDial) -> Result<BoxedTransportStream, XhttpTransportError> {
    dial().await.map_err(XhttpTransportError::Dial)
}

fn prepare_auto_gzip(request: &mut XhttpRequest, enabled: bool) -> bool {
    if !enabled
        || request.method == "HEAD"
        || header_value_ci(&request.headers, "Accept-Encoding")
            .is_some_and(|value| !value.is_empty())
        || header_value_ci(&request.headers, "Range").is_some_and(|value| !value.is_empty())
    {
        return false;
    }

    // An explicit empty Accept-Encoding has the same `Header.Get == ""`
    // result as an absent field in Go, so Transport replaces it with gzip.
    set_header_ci(&mut request.headers, "Accept-Encoding", "gzip");
    true
}

fn header_value_ci<'a>(headers: &'a XhttpHeaderMap, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn set_header_ci(headers: &mut XhttpHeaderMap, name: &str, value: &str) {
    // The usual case is a missing field. Keep the existing strings,
    // including the potentially large padding and encoded header values.
    if header_value_ci(headers, name).is_none() {
        headers.add(name, value);
        return;
    }
    let mut rebuilt = XhttpHeaderMap::new();
    let mut replaced = false;
    for (candidate, candidate_value) in headers.iter() {
        if candidate.eq_ignore_ascii_case(name) {
            if !replaced {
                rebuilt.set(name, value);
                replaced = true;
            }
        } else {
            rebuilt.add(candidate, candidate_value);
        }
    }
    if !replaced {
        rebuilt.set(name, value);
    }
    *headers = rebuilt;
}

fn spawn_deferred_reader(
    opening: OpenReadFuture,
    failure: Arc<SharedFailure>,
    client: Arc<XmuxClient>,
) -> (BoxedRead, JoinHandle<()>) {
    let (opened, receiver) = oneshot::channel::<Result<BoxedRead, StoredFailure>>();
    let opener = tokio::spawn(async move {
        let result = match opening.await {
            Ok(reader) => Ok(reader),
            Err(error) => {
                let stored = StoredFailure::from_error(&error);
                client.mark_closed();
                failure.record(stored.clone());
                Err(stored)
            }
        };
        let _ = opened.send(result);
    });
    let receiving: OpenReadFuture = Box::pin(async move {
        match receiver.await {
            Ok(Ok(reader)) => Ok(reader),
            Ok(Err(failure)) => Err(failure.into_transport_error()),
            Err(_) => Err(XhttpTransportError::BackgroundTask(
                "deferred XHTTP response opener stopped".to_owned(),
            )),
        }
    });
    (Box::new(DeferredReader::new(receiving)), opener)
}

fn fixed_packet_body(request: &XhttpRequest) -> Result<&[u8], XhttpTransportError> {
    match &request.body {
        XhttpRequestBody::None => Ok(&[]),
        XhttpRequestBody::Bytes(body) => Ok(body),
        XhttpRequestBody::Streaming => Err(XhttpTransportError::BackgroundTask(
            "packet composer returned a streaming body".to_owned(),
        )),
    }
}

// Bytes::split_to retains the same owner even when the H2 worker has
// finished. Return its reservation only after the last queued slice leaves.
struct ReservedBody {
    body: Vec<u8>,
    _reservation: PostReservation,
}

impl AsRef<[u8]> for ReservedBody {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

fn take_fixed_packet_body(
    request: &mut XhttpRequest,
    reservation: Option<PostReservation>,
) -> Result<Bytes, XhttpTransportError> {
    match std::mem::replace(&mut request.body, XhttpRequestBody::None) {
        XhttpRequestBody::None => Ok(Bytes::new()),
        XhttpRequestBody::Bytes(body) => Ok(match reservation {
            Some(held) => Bytes::from_owner(ReservedBody {
                body,
                _reservation: held,
            }),
            None => Bytes::from(body),
        }),
        XhttpRequestBody::Streaming => Err(XhttpTransportError::BackgroundTask(
            "packet composer returned a streaming body".to_owned(),
        )),
    }
}

fn gzip_response_reader<R>(reader: R) -> BoxedRead
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let mut decoder = GzipDecoder::new(BufReader::new(ResponseBodyReader(reader)));
    // Go's compress/gzip reader transparently concatenates gzip members.
    decoder.multiple_members(true);
    Box::new(GzipResponseReader { decoder })
}

/// Marks transport-body errors before they enter the gzip decoder, allowing
/// the outer adapter to distinguish a connection/stream failure from a gzip
/// format failure. Only the latter is request-local and must not retire the
/// multiplexed xmux client.
struct ResponseBodyReader<R>(R);

impl<R> AsyncRead for ResponseBodyReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.0).poll_read(cx, output) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::new(
                error.kind(),
                ResponseBodyIoError(error),
            ))),
            result => result,
        }
    }
}

struct GzipResponseReader<R> {
    decoder: GzipDecoder<BufReader<ResponseBodyReader<R>>>,
}

impl<R> AsyncRead for GzipResponseReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.decoder).poll_read(cx, output) {
            Poll::Ready(Err(error))
                if error
                    .get_ref()
                    .is_some_and(|source| source.is::<ResponseBodyIoError>()) =>
            {
                Poll::Ready(Err(error))
            }
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(io::Error::new(error.kind(), GzipDecodeError(error))))
            }
            result => result,
        }
    }
}

#[derive(Debug)]
struct ResponseBodyIoError(io::Error);

impl fmt::Display for ResponseBodyIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for ResponseBodyIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.0)
    }
}

#[derive(Debug)]
struct GzipDecodeError(io::Error);

impl fmt::Display for GzipDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "gzip response decode failed: {}", self.0)
    }
}

impl std::error::Error for GzipDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn is_gzip_decode_error(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|source| {
        source.is::<GzipDecodeError>() || source.is::<StoredGzipDecodeError>()
    })
}

#[derive(Debug)]
struct StoredGzipDecodeError(Arc<str>);

impl fmt::Display for StoredGzipDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for StoredGzipDecodeError {}

fn h1_response_reader<R>(response: H1ResponseBody<R>, auto_gzip: bool) -> BoxedRead
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let decode = auto_gzip
        && response
            .content_encoding()
            .is_some_and(|value| value.eq_ignore_ascii_case(b"gzip"));
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h2_response_reader(response: H2ResponseBody, auto_gzip: bool) -> BoxedRead {
    let decode = auto_gzip
        && response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h3_response_reader(response: H3ResponseBody, auto_gzip: bool) -> BoxedRead {
    let decode = auto_gzip
        && response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes() == b"gzip");
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h1_request<'a>(request: &'a XhttpRequest, endpoint: &'a XhttpEndpoint) -> H1Request<'a> {
    H1Request {
        method: &request.method,
        target: &request.target,
        host: &endpoint.authority,
        headers: &request.headers,
    }
}

fn h2_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
) -> Result<Request<()>, XhttpTransportError> {
    multiplexed_request(
        request,
        endpoint,
        content_length,
        Version::HTTP_2,
        "Go-http-client/2.0",
    )
    .map_err(XhttpTransportError::InvalidHttp2Request)
}

fn h3_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
) -> Result<Request<()>, XhttpTransportError> {
    multiplexed_request(
        request,
        endpoint,
        content_length,
        Version::HTTP_3,
        "quic-go HTTP/3",
    )
    .map_err(XhttpTransportError::InvalidHttp3Request)
}

fn multiplexed_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
    version: Version,
    default_user_agent: &'static str,
) -> Result<Request<()>, String> {
    let method =
        Method::from_bytes(request.method.as_bytes()).map_err(|error| error.to_string())?;
    let uri = format!(
        "{}://{}{}",
        endpoint.scheme.as_str(),
        endpoint.authority,
        request.target
    );
    let mut output = Request::builder()
        .version(version)
        .method(method.clone())
        .uri(uri)
        .body(())
        .map_err(|error| error.to_string())?;

    let mut saw_user_agent = false;
    for (name, value) in request.headers.iter() {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("keep-alive")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            if saw_user_agent {
                continue;
            }
            saw_user_agent = true;
            if value.is_empty() {
                continue;
            }
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| error.to_string())?;
        if name == header::COOKIE {
            for cookie in split_cookie_header(value) {
                let value = HeaderValue::from_bytes(cookie.as_bytes())
                    .map_err(|error| error.to_string())?;
                output.headers_mut().append(header::COOKIE, value);
            }
        } else {
            let value =
                HeaderValue::from_bytes(value.as_bytes()).map_err(|error| error.to_string())?;
            output.headers_mut().append(name, value);
        }
    }
    if !saw_user_agent {
        output.headers_mut().insert(
            header::USER_AGENT,
            HeaderValue::from_static(default_user_agent),
        );
    }
    if let Some(content_length) =
        content_length.filter(|length| should_send_content_length(&method, *length))
    {
        output
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from(content_length));
    }
    Ok(output)
}

fn should_send_content_length(method: &Method, content_length: usize) -> bool {
    content_length > 0 || matches!(method.as_str(), "POST" | "PUT" | "PATCH")
}

fn split_cookie_header(mut value: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if let Some((cookie, rest)) = value.split_once(';') {
            value = rest.trim_start_matches(' ');
            Some(cookie)
        } else if !value.is_empty() {
            Some(std::mem::take(&mut value))
        } else {
            None
        }
    })
}

// A successful packet POST normally has no response payload. Poll for
// EOF without allocating a copy buffer per status or keeping one live
// during a stall. Drain real bodies and trailers as before. Bound each
// turn so an always-ready body cannot starve the upload half.
async fn drain_status(mut body: impl AsyncRead + Unpin) -> Result<(), XhttpTransportError> {
    std::future::poll_fn(|cx| {
        let mut scratch = [std::mem::MaybeUninit::uninit(); 4096];
        let mut buf = ReadBuf::uninit(&mut scratch);
        for _ in 0..8 {
            buf.clear();
            std::task::ready!(Pin::new(&mut body).poll_read(cx, &mut buf))
                .map_err(XhttpTransportError::Io)?;
            if buf.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await
}

async fn drain_h1_response<R>(
    response: H1ResponseBody<R>,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError>
where
    R: AsyncRead + Send + Unpin + 'static,
{
    drain_status(h1_response_reader(response, auto_gzip)).await
}

async fn reusable_h1_stream(
    mut response: H1ResponseBody<BoxedTransportStream>,
) -> Result<Option<BoxedTransportStream>, XhttpTransportError> {
    drain_status(&mut response).await?;
    match response.into_reusable() {
        Ok((stream, overread)) if overread.is_empty() => Ok(Some(stream)),
        Ok(_) | Err(_) => Ok(None),
    }
}

async fn drain_h2_response(
    response: H2ResponseBody,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError> {
    drain_status(h2_response_reader(response, auto_gzip)).await
}

async fn drain_h3_response(
    response: H3ResponseBody,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError> {
    drain_status(h3_response_reader(response, auto_gzip)).await
}

async fn join_packet_response(
    responses: &mut JoinSet<Result<(), StoredFailure>>,
) -> Result<(), XhttpTransportError> {
    let result = responses.join_next().await.ok_or_else(|| {
        XhttpTransportError::BackgroundTask("packet response set is empty".into())
    })?;
    packet_response_result(result)
}

/// The next POST body, while the POSTs still awaiting their responses are
/// watched for a failure. `None` once the flow has closed its uplink.
async fn take_packet_input(
    input: &mut PacketPipeReader,
    responses: &mut JoinSet<Result<(), StoredFailure>>,
    interval: impl Future<Output = Result<(), XhttpTransportError>>,
) -> Result<Option<Packet>, XhttpTransportError> {
    // Keep the body in the pipe during pacing. A cancelled wait consumes
    // nothing, and reaping a response must not redraw or restart the timer.
    let next = async {
        if !input.wait_for_body().await {
            return Ok(None);
        }
        input.allow_bulk_fill().await;
        interval.await?;
        Ok(input.take_reserved().await)
    };
    watch_responses(responses, next).await
}

async fn watch_responses<T>(
    responses: &mut JoinSet<Result<(), StoredFailure>>,
    next: impl Future<Output = Result<T, XhttpTransportError>>,
) -> Result<T, XhttpTransportError> {
    tokio::pin!(next);
    loop {
        if responses.is_empty() {
            return next.await;
        }
        tokio::select! {
            biased;
            response = responses.join_next() => {
                let response = response.ok_or_else(|| {
                    XhttpTransportError::BackgroundTask(
                        "packet response set became empty while awaiting completion".to_owned(),
                    )
                })?;
                packet_response_result(response)?;
            }
            body = &mut next => {
                return body;
            }
        }
    }
}

fn packet_response_result(
    result: Result<Result<(), StoredFailure>, tokio::task::JoinError>,
) -> Result<(), XhttpTransportError> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(failure)) => Err(failure.into_transport_error()),
        Err(error) => Err(XhttpTransportError::BackgroundTask(error.to_string())),
    }
}

#[derive(Clone, Debug)]
struct StoredFailure {
    kind: io::ErrorKind,
    message: Arc<str>,
    retires_client: bool,
}

impl StoredFailure {
    fn from_error(error: &(dyn std::error::Error + 'static)) -> Self {
        let retires_client = if let Some(error) = error.downcast_ref::<XhttpTransportError>() {
            error.retires_client()
        } else if let Some(error) = error.downcast_ref::<io::Error>() {
            !is_gzip_decode_error(error)
        } else {
            true
        };
        Self {
            kind: io::ErrorKind::ConnectionReset,
            message: Arc::from(error.to_string()),
            retires_client,
        }
    }

    fn from_io(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: Arc::from(error.to_string()),
            retires_client: !is_gzip_decode_error(error),
        }
    }

    fn to_io_error(&self) -> io::Error {
        if self.retires_client {
            io::Error::new(self.kind, self.message.to_string())
        } else {
            io::Error::new(self.kind, StoredGzipDecodeError(Arc::clone(&self.message)))
        }
    }

    fn into_transport_error(self) -> XhttpTransportError {
        XhttpTransportError::Io(self.to_io_error())
    }
}

struct SharedFailure {
    failure: OnceLock<StoredFailure>,
    read_waker: AtomicWaker,
    write_waker: AtomicWaker,
}

impl SharedFailure {
    fn new() -> Self {
        Self {
            failure: OnceLock::new(),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        }
    }

    fn record_error(&self, error: &(dyn std::error::Error + 'static)) {
        self.record(StoredFailure::from_error(error));
    }

    fn record_io(&self, error: &io::Error) {
        self.record(StoredFailure::from_io(error));
    }

    fn record(&self, failure: StoredFailure) {
        // A flow has exactly one terminal error. Readers on the hot
        // path can inspect it without acquiring a mutex for each DATA.
        if self.failure.set(failure).is_ok() {
            self.read_waker.wake();
            self.write_waker.wake();
        }
    }

    fn error(&self) -> Option<(io::Error, bool)> {
        self.failure
            .get()
            .map(|error| (error.to_io_error(), error.retires_client))
    }

    fn arm(&self, cx: &Context<'_>, waker: &AtomicWaker) {
        // Only a pending operation needs a wake-up. A failure racing
        // registration may have already taken the previous waker.
        waker.register(cx.waker());
        if self.failure.get().is_some() {
            waker.wake();
        }
    }
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> StdMutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// A split flow adds one optional lease without allocating a Vec for every
// existing non-split stream. Both slots are released by ordinary RAII.
struct FlowUsage {
    upload: XmuxUsageLease,
    download: Option<XmuxUsageLease>,
}

struct XhttpLogicalStream {
    downlink: BoxedRead,
    uplink: BoxedWrite,
    failure: Arc<SharedFailure>,
    background: Vec<JoinHandle<()>>,
    _connection_activity: Vec<ConnectionActivityLease>,
    // A stream-up response can finish first. One checkout remains active
    // until both the status monitor and the request writer are done.
    uplink_activity: Option<Arc<ConnectionActivityLease>>,
    _usage: FlowUsage,
}

struct AbortTaskGuard {
    task: Option<JoinHandle<()>>,
}

impl AbortTaskGuard {
    fn new(task: JoinHandle<()>) -> Self {
        Self { task: Some(task) }
    }

    fn into_handle(mut self) -> JoinHandle<()> {
        self.task
            .take()
            .expect("an XHTTP task guard is consumed only once")
    }
}

impl Drop for AbortTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl XhttpLogicalStream {
    fn retire_clients(&self) {
        self._usage.upload.client.mark_closed();
        if let Some(usage) = &self._usage.download {
            usage.client.mark_closed();
        }
    }
    fn new(
        downlink: BoxedRead,
        uplink: BoxedWrite,
        failure: Arc<SharedFailure>,
        background: Vec<JoinHandle<()>>,
        connection_activity: Vec<ConnectionActivityLease>,
        usage: FlowUsage,
    ) -> Self {
        Self {
            downlink,
            uplink,
            failure,
            background,
            _connection_activity: connection_activity,
            uplink_activity: None,
            _usage: usage,
        }
    }
}

impl Drop for XhttpLogicalStream {
    fn drop(&mut self) {
        for task in &self.background {
            task.abort();
        }
    }
}

impl AsyncRead for XhttpLogicalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.error() {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        // A chunk encoder can fail after `poll_write` accepted bytes. Polling
        // flush with the downlink's waker links that asynchronous uploader
        // failure to a reader which may otherwise sleep forever waiting for
        // the server. Pending does not gate the response read; it only
        // registers this same task to be woken when delivery or failure moves.
        if let Poll::Ready(Err(error)) = Pin::new(&mut this.uplink).poll_flush(cx) {
            this.retire_clients();
            this.failure.record_io(&error);
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.downlink).poll_read(cx, output) {
            Poll::Ready(Err(error)) => {
                if !is_gzip_decode_error(&error) {
                    this.retire_clients();
                }
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                this.failure.arm(cx, &this.failure.read_waker);
                Poll::Pending
            }
            ready => ready,
        }
    }
}

impl AsyncWrite for XhttpLogicalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.error() {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_write(cx, input) {
            Poll::Ready(Err(error)) => {
                // A concurrent POST rejection can wake the pipe with
                // BrokenPipe after the first error check. Preserve the
                // request's cause and its connection retirement policy.
                if let Some((stored, retire)) = this.failure.error() {
                    if retire {
                        this.retire_clients();
                    }
                    return Poll::Ready(Err(stored));
                }
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                this.failure.arm(cx, &this.failure.write_waker);
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.error() {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_flush(cx) {
            Poll::Ready(Err(error)) => {
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => {
                this.failure.arm(cx, &this.failure.write_waker);
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.error() {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_shutdown(cx) {
            Poll::Ready(Err(error)) => {
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Ready(Ok(())) => {
                this.uplink_activity = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                this.failure.arm(cx, &this.failure.write_waker);
                Poll::Pending
            }
        }
    }
}

impl TransportStream for XhttpLogicalStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

enum DeferredReaderState {
    Opening(OpenReadFuture),
    Reading(BoxedRead),
    Failed(StoredFailure),
}

struct DeferredReader {
    state: DeferredReaderState,
}

impl DeferredReader {
    fn new(opening: OpenReadFuture) -> Self {
        Self {
            state: DeferredReaderState::Opening(opening),
        }
    }
}

impl AsyncRead for DeferredReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                DeferredReaderState::Opening(opening) => match opening.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(reader)) => {
                        this.state = DeferredReaderState::Reading(reader);
                    }
                    Poll::Ready(Err(error)) => {
                        let failure = StoredFailure::from_error(&error);
                        let io_error = failure.to_io_error();
                        this.state = DeferredReaderState::Failed(failure);
                        return Poll::Ready(Err(io_error));
                    }
                },
                DeferredReaderState::Reading(reader) => {
                    return Pin::new(reader).poll_read(cx, output);
                }
                DeferredReaderState::Failed(failure) => {
                    return Poll::Ready(Err(failure.to_io_error()));
                }
            }
        }
    }
}

/// One selection domain matching Xray's `XmuxManager`.
///
/// Manager-level max concurrency/connections are sampled exactly once. The
/// other three ranges are sampled for every new client slot. A slot owns its
/// HTTP/2 connection pool and HTTP/1.1 raw upload pool; moving either pool to
/// the transport would collapse distinct XMUX client slots into one shared
/// pool, bypassing limits such as the v26.7.28 default `maxConnections == 3`.
///
/// A slot also belongs to the network it was made on: once the host reports
/// that the network changed, no new flow takes a slot made before. The flows
/// a slot already carries keep it, and its connections, until they end; one
/// that carries none closes its connections as it leaves the manager.
struct XmuxManager {
    policy: XhttpXmuxPolicy,
    concurrency: i32,
    connections: i32,
    h2_settings: H2PoolSettings,
    h1_idle_limit: usize,
    h2_keep_alive_period: Option<Duration>,
    h2_idle_timeout: Duration,
    rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
    clock: XhttpClock,
    clients: AsyncMutex<Vec<Arc<XmuxClient>>>,
    /// The network changes of the core whose dialer opened the first flow.
    /// Unset for a transport over HTTP/3 and for one dialed by a test's own
    /// closure, whose slots then belong to generation 0 for good.
    network_changes: std::sync::OnceLock<crate::NetworkChanges>,
}

impl XmuxManager {
    fn new(
        policy: XhttpXmuxPolicy,
        h2_settings: H2PoolSettings,
        h1_idle_limit: usize,
        rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
        clock: XhttpClock,
        h2_idle_timeout: Duration,
    ) -> Result<Self, XhttpTransportError> {
        for range in [
            policy.max_concurrency,
            policy.max_connections,
            policy.c_max_reuse_times,
            policy.h_max_request_times,
            policy.h_max_reusable_secs,
        ] {
            if range.from > range.to {
                return Err(XhttpTransportError::DescendingXmuxRange);
            }
        }
        if policy.max_connections.to > 0 && policy.max_concurrency.to > 0 {
            return Err(XhttpTransportError::ConflictingXmuxConnectionLimits);
        }
        let (concurrency, connections) = {
            let mut rng = rng
                .lock()
                .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
            (
                draw_xmux_range(policy.max_concurrency, &mut **rng)?,
                draw_xmux_range(policy.max_connections, &mut **rng)?,
            )
        };
        let h2_keep_alive_period = match policy.h_keep_alive_period_secs {
            value if value < 0 => None,
            0 => Some(Duration::from_secs(45)),
            value => Some(Duration::from_secs(value as u64)),
        };
        Ok(Self {
            policy,
            h2_settings,
            concurrency,
            connections,
            h1_idle_limit,
            h2_keep_alive_period,
            h2_idle_timeout,
            rng,
            clock,
            clients: AsyncMutex::new(Vec::new()),
            network_changes: std::sync::OnceLock::new(),
        })
    }

    /// Follows `changes` from the first call on: a slot made before the
    /// network changed is taken by no later flow, and leaves the manager at
    /// once instead of at the next flow.
    fn follow(self: &Arc<Self>, changes: &crate::NetworkChanges) {
        if self.network_changes.set(changes.clone()).is_err() {
            return;
        }
        let manager = Arc::downgrade(self);
        let mut pooled = changes.follow_pooled();
        tokio::spawn(async move {
            // Ends with the core, whose signal closes, or at the first
            // change after the transport is gone.
            while pooled.changed().await.is_ok() {
                let Some(manager) = manager.upgrade() else {
                    return;
                };
                let mut clients = manager.clients.lock().await;
                let generation = manager.pooled_generation();
                clients.retain(|client| client.generation == generation);
            }
        });
    }

    fn pooled_generation(&self) -> u64 {
        self.network_changes
            .get()
            .map_or(0, crate::NetworkChanges::pooled_generation)
    }

    async fn select_client(
        &self,
    ) -> Result<(Arc<XmuxClient>, XmuxUsageLease), XhttpTransportError> {
        let now = (self.clock)();
        let mut clients = self.clients.lock().await;
        // Read under the lock the follower takes too: a flow that finds the
        // slots gone with a network change makes one in the generation that
        // began with it.
        let generation = self.pooled_generation();
        clients.retain(|client| client.generation == generation && client.is_reusable(now));

        if clients.is_empty() || (self.connections > 0 && clients.len() < self.connections as usize)
        {
            let client = self.new_client(&mut clients, now, generation)?;
            let usage = XmuxUsageLease::new(Arc::clone(&client));
            drop(clients);
            return Ok((client, usage));
        }

        let choose = |count| {
            if count == 1 {
                return Ok(0);
            }
            let mut rng = self
                .rng
                .lock()
                .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
            draw_index(count, &mut **rng)
        };
        // Most requests find one eligible xmux client. Avoid a heap
        // allocation in that case, without re-reading open_usage after
        // drawing the index (a concurrent drop can change the set).
        let selected = if self.concurrency <= 0 {
            choose(clients.len())?
        } else {
            let mut eligible = clients.iter().enumerate().filter_map(|(index, client)| {
                (client.open_usage.load(Ordering::Acquire) < self.concurrency).then_some(index)
            });
            let Some(first) = eligible.next() else {
                let client = self.new_client(&mut clients, now, generation)?;
                let usage = XmuxUsageLease::new(Arc::clone(&client));
                return Ok((client, usage));
            };
            if let Some(second) = eligible.next() {
                let mut indices = vec![first, second];
                indices.extend(eligible);
                indices[choose(indices.len())?]
            } else {
                first
            }
        };
        let client = Arc::clone(&clients[selected]);
        let left_usage = client.left_usage.load(Ordering::Acquire);
        if left_usage > 0 {
            client.left_usage.fetch_sub(1, Ordering::AcqRel);
        }
        let usage = XmuxUsageLease::new(Arc::clone(&client));
        drop(clients);
        Ok((client, usage))
    }

    fn new_client(
        &self,
        clients: &mut Vec<Arc<XmuxClient>>,
        now: Instant,
        generation: u64,
    ) -> Result<Arc<XmuxClient>, XhttpTransportError> {
        let (reuse_times, request_times, reusable_secs) = {
            let mut rng = self
                .rng
                .lock()
                .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
            (
                draw_xmux_range(self.policy.c_max_reuse_times, &mut **rng)?,
                draw_xmux_range(self.policy.h_max_request_times, &mut **rng)?,
                draw_xmux_range(self.policy.h_max_reusable_secs, &mut **rng)?,
            )
        };
        let left_usage = if reuse_times > 0 { reuse_times - 1 } else { -1 };
        let left_requests = if request_times > 0 {
            request_times
        } else {
            i32::MAX
        };
        let unreusable_at = if reusable_secs > 0 {
            Some(
                now.checked_add(Duration::from_secs(reusable_secs as u64))
                    .ok_or(XhttpTransportError::XmuxReusableDeadlineOverflow)?,
            )
        } else {
            None
        };
        let client = Arc::new(XmuxClient {
            h1_pool: H1Pool::new(self.h1_idle_limit),
            h2_pool: H2Pool::new(
                self.h2_keep_alive_period,
                self.h2_settings.clone(),
                Arc::clone(&self.clock),
                self.h2_idle_timeout,
            ),
            h3_pool: H3Pool::new(
                Arc::clone(&self.clock),
                self.h2_idle_timeout,
                self.h2_settings.budget.clone(),
            ),
            open_usage: AtomicI32::new(0),
            left_usage: AtomicI32::new(left_usage),
            left_requests: AtomicI32::new(left_requests),
            unreusable_at,
            closed: AtomicBool::new(false),
            generation,
        });
        clients.push(Arc::clone(&client));
        Ok(client)
    }
}

struct XmuxClient {
    h1_pool: H1Pool,
    h2_pool: H2Pool,
    h3_pool: H3Pool,
    open_usage: AtomicI32,
    left_usage: AtomicI32,
    left_requests: AtomicI32,
    unreusable_at: Option<Instant>,
    closed: AtomicBool,
    /// The network generation the slot was made in.
    generation: u64,
}

impl XmuxClient {
    fn is_expired(&self, now: Instant) -> bool {
        self.unreusable_at.is_some_and(|deadline| now > deadline)
    }

    fn is_reusable(&self, now: Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && self.left_usage.load(Ordering::Acquire) != 0
            && self.left_requests.load(Ordering::Acquire) > 0
            && !self.is_expired(now)
    }

    fn consume_request(&self) -> i32 {
        self.left_requests
            .fetch_sub(1, Ordering::AcqRel)
            .wrapping_sub(1)
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
    }

    async fn h2_client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        self.h2_pool.client(dial).await
    }

    async fn fresh_h2_client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        self.h2_pool.fresh_client(dial).await
    }

    async fn h3_client(
        &self,
        dial: XhttpH3Dial,
        leg: H3Leg,
    ) -> Result<H3Checkout, XhttpTransportError> {
        self.h3_pool.client(dial, leg).await
    }
}

struct XmuxUsageLease {
    client: Arc<XmuxClient>,
}

impl XmuxUsageLease {
    fn new(client: Arc<XmuxClient>) -> Self {
        client.open_usage.fetch_add(1, Ordering::AcqRel);
        Self { client }
    }
}

impl Drop for XmuxUsageLease {
    fn drop(&mut self) {
        self.client.open_usage.fetch_sub(1, Ordering::AcqRel);
    }
}

fn draw_xmux_range<R: RngCore + ?Sized>(
    range: XhttpRange,
    rng: &mut R,
) -> Result<i32, XhttpTransportError> {
    if range.from > range.to {
        return Err(XhttpTransportError::DescendingXmuxRange);
    }
    if range.from == range.to {
        return Ok(range.from);
    }
    let span = (i64::from(range.to) - i64::from(range.from)) as u64;
    let offset = draw_below(span, rng)?;
    Ok((i64::from(range.from) + offset as i64) as i32)
}

fn draw_index<R: RngCore + ?Sized>(
    candidates: usize,
    rng: &mut R,
) -> Result<usize, XhttpTransportError> {
    let candidates =
        u64::try_from(candidates).map_err(|_| XhttpTransportError::XmuxCandidateCountTooLarge)?;
    let selected = draw_below(candidates, rng)?;
    usize::try_from(selected).map_err(|_| XhttpTransportError::XmuxCandidateCountTooLarge)
}

fn draw_below<R: RngCore + ?Sized>(upper: u64, rng: &mut R) -> Result<u64, XhttpTransportError> {
    debug_assert!(upper > 0);
    let threshold = upper.wrapping_neg() % upper;
    loop {
        let mut bytes = [0_u8; 8];
        rng.try_fill_bytes(&mut bytes)
            .map_err(XhttpTransportError::Random)?;
        let sample = u64::from_le_bytes(bytes);
        if sample >= threshold {
            return Ok(sample % upper);
        }
    }
}

struct H1Pool {
    idle: AsyncMutex<Vec<BoxedTransportStream>>,
    max_idle: usize,
}

impl H1Pool {
    fn new(max_idle: usize) -> Self {
        Self {
            idle: AsyncMutex::new(Vec::new()),
            max_idle,
        }
    }

    async fn take(&self) -> Option<BoxedTransportStream> {
        self.idle.lock().await.pop()
    }

    async fn put(&self, stream: BoxedTransportStream) {
        let mut idle = self.idle.lock().await;
        if idle.len() < self.max_idle {
            idle.push(stream);
        }
    }
}

#[derive(Clone)]
struct H2PoolSettings {
    budget: Budget,
    window: H2ReceiveWindow,
    params_raw: Option<String>,
    stream_window_configured: bool,
}

struct H2Pool {
    state: Arc<AsyncMutex<H2PoolState>>,
    // Config is immutable. Keep lazy validation at the first H2 dial,
    // but do not parse custom JSON again for every packet POST.
    params: OnceLock<Box<Result<H2ClientParams, String>>>,
    /// Propagated xmux read-idle/PING policy for every connection opened by
    /// this client slot.
    keep_alive_period: Option<Duration>,
    h2_settings: H2PoolSettings,
    clock: XhttpClock,
    idle_timeout: Duration,
    activity_notify: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct H2PoolState {
    connections: Vec<H2PoolConnection>,
    dialing: Option<Arc<H2DialAttempt>>,
}

struct H2PoolConnection {
    client: H2Client,
    lifecycle: Arc<ConnectionLifecycle>,
    fresh: bool,
}

struct H2Checkout {
    client: H2Client,
    activity: ConnectionActivityLease,
    was_pooled: bool,
}

impl H2Checkout {
    fn retire(&self) {
        self.activity.lifecycle.retire();
    }
}

// An idle H2 connection still owns its TLS buffers, driver and socket even
// after every DATA reservation has been returned. Only a bounded number
// across all outbounds may wait for reuse. Never expire an active stream.
struct H2IdleSlots(Arc<Semaphore>);

// A desktop H3 checkout owns a QUIC endpoint and a UDP socket. A burst
// must not leave the entire peak open until the next request. This limit
// is shared by the core and applies only after the last active lease ends.
const DESKTOP_H3_IDLE_LIMIT: usize = 32;
// Adjacent waves should reuse the just-completed handshakes. Immediately
// destroying every surplus endpoint makes the allocator repeatedly clear
// the whole receive buffer for the next burst.
const DESKTOP_H3_BURST_GRACE: Duration = Duration::from_secs(5);

// A successor can check out its own GET just before the old reader
// drops. With no further checkout the old window used to pin the shared
// bulk quota for the entire (normally 300 s) keepalive timeout. Allow
// adjacent waves to reuse a warm connection, then pay the credit back.
const MOBILE_H3_BULK_IDLE_GRACE: Duration = Duration::from_millis(250);
struct DesktopH3IdleSlots(Arc<Semaphore>);

enum IdlePool {
    DesktopH3(std::sync::Weak<AsyncMutex<H3PoolState>>),
    H2(std::sync::Weak<AsyncMutex<H2PoolState>>),
    H3 {
        state: std::sync::Weak<AsyncMutex<H3PoolState>>,
        _slot: OwnedSemaphorePermit,
        leg: H3Leg,
        credit: Option<super::h3::IdleReceiveCredit>,
    },
}

struct IdleTimer {
    _task: AbortTaskGuard,
    // Drop synchronously on checkout. An aborted task can otherwise keep
    // occupying a slot until the runtime next schedules it.
    _slot: Option<OwnedSemaphorePermit>,
    generation: Arc<()>,
}

struct PoolIdle {
    pool: IdlePool,
    runtime: tokio::runtime::Handle,
    budget: Budget,
    timeout: Duration,
    timer: StdMutex<Option<IdleTimer>>,
}

impl PoolIdle {
    fn slots(&self) -> Arc<Semaphore> {
        match self.pool {
            IdlePool::H2(_) => self
                .budget
                .shared(|| {
                    Arc::new(H2IdleSlots(Arc::new(Semaphore::new(
                        if self.budget.is_low_memory() { 12 } else { 24 },
                    ))))
                })
                .0
                .clone(),
            IdlePool::H3 { .. } => H3Slots::for_core(&self.budget).idle.clone(),
            IdlePool::DesktopH3(_) => self
                .budget
                .shared(|| {
                    Arc::new(DesktopH3IdleSlots(Arc::new(Semaphore::new(
                        DESKTOP_H3_IDLE_LIMIT,
                    ))))
                })
                .0
                .clone(),
        }
    }

    fn arm(&self, lifecycle: &Arc<ConnectionLifecycle>, first_checkout_pending: bool) {
        let mut timer = lock_unpoisoned(&self.timer);
        if lifecycle.is_active() || timer.is_some() {
            return;
        }
        let slot = self.slots().try_acquire_owned().ok();
        let reusable = slot.is_some();
        let desktop_burst = !reusable && matches!(self.pool, IdlePool::DesktopH3(_));
        let pressure = self.budget.wait_for_pressure();
        let owner = Arc::downgrade(lifecycle);
        let deadline = Instant::now()
            + if desktop_burst {
                self.timeout.min(DESKTOP_H3_BURST_GRACE)
            } else if matches!(
                &self.pool,
                IdlePool::H3 {
                    leg: H3Leg::Download,
                    credit: Some(credit),
                    ..
                } if credit.holds_bulk()
            ) {
                self.timeout.min(MOBILE_H3_BULK_IDLE_GRACE)
            } else {
                self.timeout
            };
        let generation = Arc::new(());
        let expected = generation.clone();
        let task = self.runtime.spawn(async move {
            if first_checkout_pending {
                // A shared dial may finish after every waiter cancelled.
                // Let the first checkout win even under memory pressure.
                tokio::time::sleep_until(deadline).await;
            } else if reusable || desktop_burst {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {}
                    () = pressure => {}
                }
            }
            let Some(owner) = owner.upgrade() else { return };
            let Some(idle) = &owner.pool_idle else {
                return;
            };
            // Check the generation under the pool lock. An old timer may
            // already be running when checkout aborts it and starts a new
            // lease, which can itself have ended before we get that lock.
            let still_idle = || {
                !owner.is_active()
                    && lock_unpoisoned(&idle.timer)
                        .as_ref()
                        .is_some_and(|timer| Arc::ptr_eq(&timer.generation, &expected))
            };
            match &idle.pool {
                IdlePool::H2(state) => {
                    let Some(pool) = state.upgrade() else { return };
                    let mut state = pool.lock().await;
                    if still_idle() {
                        state
                            .connections
                            .retain(|entry| !Arc::ptr_eq(&owner, &entry.lifecycle));
                    }
                }
                IdlePool::H3 { state, .. } | IdlePool::DesktopH3(state) => {
                    let Some(pool) = state.upgrade() else { return };
                    let mut state = pool.lock().await;
                    if still_idle() {
                        state
                            .connections
                            .retain(|entry| !Arc::ptr_eq(&owner, &entry.lifecycle));
                    }
                }
            }
        });
        *timer = Some(IdleTimer {
            _task: AbortTaskGuard::new(task),
            _slot: slot,
            generation,
        });
    }
}

struct ConnectionLifecycle {
    pool_idle: Option<Box<PoolIdle>>,
    active: AtomicUsize,
    retired: AtomicBool,
    last_idle: StdMutex<Instant>,
    clock: XhttpClock,
    activity_notify: Arc<tokio::sync::Notify>,
}

impl ConnectionLifecycle {
    fn new(clock: XhttpClock, activity_notify: Arc<tokio::sync::Notify>) -> Self {
        let now = clock();
        Self {
            pool_idle: None,
            active: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            last_idle: StdMutex::new(now),
            clock,
            activity_notify,
        }
    }

    fn h2(
        clock: XhttpClock,
        activity: Arc<Notify>,
        state: &Arc<AsyncMutex<H2PoolState>>,
        budget: &Budget,
        max_idle: Duration,
    ) -> Arc<Self> {
        let mut lifecycle = Self::new(clock, activity);
        if budget.is_mobile() {
            lifecycle.pool_idle = Some(Box::new(PoolIdle {
                pool: IdlePool::H2(Arc::downgrade(state)),
                runtime: tokio::runtime::Handle::current(),
                budget: budget.clone(),
                timeout: max_idle.min(Duration::from_secs(if budget.is_low_memory() {
                    5
                } else {
                    15
                })),
                timer: StdMutex::new(None),
            }));
        }
        Arc::new(lifecycle)
    }

    fn checkout(self: &Arc<Self>) -> ConnectionActivityLease {
        self.active.fetch_add(1, Ordering::AcqRel);
        if let Some(idle) = &self.pool_idle {
            lock_unpoisoned(&idle.timer).take();
        }
        ConnectionActivityLease {
            lifecycle: Arc::clone(self),
        }
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) > 0
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(*lock_unpoisoned(&self.last_idle))
    }
}

struct ConnectionActivityLease {
    lifecycle: Arc<ConnectionLifecycle>,
}

impl Drop for ConnectionActivityLease {
    fn drop(&mut self) {
        if self.lifecycle.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            *lock_unpoisoned(&self.lifecycle.last_idle) = (self.lifecycle.clock)();
            if let Some(idle) = &self.lifecycle.pool_idle {
                idle.arm(&self.lifecycle, false);
            }
        }
        self.lifecycle.activity_notify.notify_waiters();
    }
}

impl H2Pool {
    fn new(
        keep_alive_period: Option<Duration>,
        h2_settings: H2PoolSettings,
        clock: XhttpClock,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            state: Arc::new(AsyncMutex::new(H2PoolState::default())),
            params: OnceLock::new(),
            keep_alive_period,
            h2_settings,
            clock,
            idle_timeout,
            activity_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn connect_plan(
        &self,
    ) -> Result<(H2ClientParams, H2ReceiveWindow, Option<Duration>, u32), XhttpTransportError> {
        let params = match self.h2_settings.params_raw.as_deref() {
            Some(raw) => self
                .params
                .get_or_init(|| Box::new(decode_h2_params(raw).map_err(|error| error.to_string())))
                .as_ref()
                .clone()
                .map_err(XhttpTransportError::InvalidH2Params)?,
            None => H2ClientParams {
                refund_on_arrival: true,
                ..H2ClientParams::default()
            },
        };
        let window = if self.h2_settings.stream_window_configured {
            self.h2_settings.window
        } else if params.explicit_stream_window {
            H2ReceiveWindow::Fixed(params.max_stream_window)
        } else {
            self.h2_settings.window
        };
        let connection_window = if params.explicit_connection_window {
            params.max_connection_window
        } else if self.h2_settings.stream_window_configured {
            // The Rust-only h2StreamReceiveWindow extension retains its
            // documented 16 MiB connection credit when h2Params did not set
            // an explicit connection window.
            16 << 20
        } else {
            params.max_connection_window
        };
        let read_idle = params.send_ping_timeout.or(self.keep_alive_period);
        Ok((params, window, read_idle, connection_window))
    }

    async fn client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        let (params, window, read_idle, connection_window) = self.connect_plan()?;
        loop {
            let mut state = self.state.lock().await;
            let now = (self.clock)();
            state.connections.retain(|connection| {
                !connection.lifecycle.is_retired()
                    && connection.client.is_live()
                    && (connection.fresh
                        || connection.lifecycle.is_active()
                        || connection.lifecycle.idle_for(now) < self.idle_timeout)
            });

            if let Some(connection) = state.connections.iter_mut().find(|connection| {
                !connection.lifecycle.is_retired()
                    && connection.lifecycle.active() < connection.client.current_max_send_streams()
            }) {
                let was_pooled = !connection.fresh;
                connection.fresh = false;
                return Ok(H2Checkout {
                    client: connection.client.clone(),
                    activity: connection.lifecycle.checkout(),
                    was_pooled,
                });
            }

            if params.strict_max_concurrent_requests
                && state.dialing.is_none()
                && !state.connections.is_empty()
            {
                let notified = self.activity_notify.notified();
                drop(state);
                let _ = tokio::time::timeout(Duration::from_millis(100), notified).await;
                continue;
            }

            let attempt = match &state.dialing {
                Some(attempt) => Arc::clone(attempt),
                None => {
                    let attempt = Arc::new(H2DialAttempt::new());
                    state.dialing = Some(Arc::clone(&attempt));
                    self.spawn_dial(
                        Arc::clone(&dial),
                        Arc::clone(&attempt),
                        params.clone(),
                        window,
                        read_idle,
                        connection_window,
                    );
                    attempt
                }
            };
            drop(state);
            attempt.wait().await?;
        }
    }

    async fn fresh_client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        let (params, window, read_idle, connection_window) = self.connect_plan()?;
        let io = dial().await.map_err(XhttpTransportError::Dial)?;
        let client = connect_h2_with_options(
            io,
            read_idle,
            window,
            connection_window,
            &params,
            &self.h2_settings.budget,
        )
        .await
        .map_err(XhttpTransportError::Http2)?;
        let lifecycle = ConnectionLifecycle::h2(
            Arc::clone(&self.clock),
            Arc::clone(&self.activity_notify),
            &self.state,
            &self.h2_settings.budget,
            self.idle_timeout,
        );
        let activity = lifecycle.checkout();
        self.state.lock().await.connections.push(H2PoolConnection {
            client: client.clone(),
            lifecycle,
            fresh: false,
        });
        Ok(H2Checkout {
            client,
            activity,
            was_pooled: false,
        })
    }

    fn spawn_dial(
        &self,
        dial: XhttpDial,
        attempt: Arc<H2DialAttempt>,
        params: H2ClientParams,
        window: H2ReceiveWindow,
        read_idle: Option<Duration>,
        connection_window: u32,
    ) {
        let state = Arc::clone(&self.state);
        let clock = Arc::clone(&self.clock);
        let activity_notify = Arc::clone(&self.activity_notify);
        let max_idle = self.idle_timeout;
        let budget = self.h2_settings.budget.clone();
        tokio::spawn(async move {
            let result = async {
                let io = dial().await.map_err(XhttpTransportError::Dial)?;
                connect_h2_with_options(io, read_idle, window, connection_window, &params, &budget)
                    .await
                    .map_err(XhttpTransportError::Http2)
            }
            .await;

            let mut pool_state = state.lock().await;
            let still_current = pool_state
                .dialing
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt));
            if !still_current {
                return;
            }
            pool_state.dialing = None;
            match result {
                Ok(client) => {
                    let lifecycle =
                        ConnectionLifecycle::h2(clock, activity_notify, &state, &budget, max_idle);
                    if let Some(idle) = &lifecycle.pool_idle {
                        idle.arm(&lifecycle, true);
                    }
                    pool_state.connections.push(H2PoolConnection {
                        client,
                        lifecycle,
                        fresh: true,
                    });
                    attempt.complete(H2DialOutcome::Ready);
                }
                Err(error) => {
                    attempt.complete(H2DialOutcome::Failed(Arc::from(error.to_string())));
                }
            }
        });
    }

    async fn connection_activity_counts(&self) -> Vec<usize> {
        self.state
            .lock()
            .await
            .connections
            .iter()
            .map(|connection| connection.lifecycle.active())
            .collect()
    }
}

#[derive(Clone)]
enum H2DialOutcome {
    Pending,
    Ready,
    Failed(Arc<str>),
}

struct H2DialAttempt {
    outcome: watch::Sender<H2DialOutcome>,
}

impl H2DialAttempt {
    fn new() -> Self {
        let (outcome, _) = watch::channel(H2DialOutcome::Pending);
        Self { outcome }
    }

    fn complete(&self, outcome: H2DialOutcome) {
        self.outcome.send_replace(outcome);
    }

    async fn wait(&self) -> Result<(), XhttpTransportError> {
        let mut outcome = self.outcome.subscribe();
        loop {
            let current = outcome.borrow().clone();
            match current {
                H2DialOutcome::Pending => {}
                H2DialOutcome::Ready => return Ok(()),
                H2DialOutcome::Failed(reason) => {
                    return Err(XhttpTransportError::SharedHttp2Dial(reason));
                }
            }
            if outcome.changed().await.is_err() {
                return Err(XhttpTransportError::BackgroundTask(
                    "shared HTTP/2 dial disappeared".to_owned(),
                ));
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum H3Leg {
    Download,
    Upload,
}

/// A long-lived GET cannot consume an upload's place. This matters when
/// the peer only accepts one bidirectional stream on a QUIC connection.
struct H3Slots {
    idle: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    downloads: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
}

impl H3Slots {
    fn for_core(budget: &Budget) -> Arc<Self> {
        budget.shared(|| {
            let count = mobile_connection_limit(budget);
            let uploads = count / 5;
            Arc::new(Self {
                idle: Arc::new(Semaphore::new(if budget.is_low_memory() { 8 } else { 16 })),
                handshakes: Arc::new(Semaphore::new(if budget.is_low_memory() { 4 } else { 8 })),
                downloads: Arc::new(Semaphore::new(count - uploads)),
                uploads: Arc::new(Semaphore::new(uploads)),
            })
        })
    }

    fn for_leg(&self, leg: H3Leg) -> Arc<Semaphore> {
        match leg {
            H3Leg::Download => self.downloads.clone(),
            H3Leg::Upload => self.uploads.clone(),
        }
    }
}

struct H3Pool {
    budget: Budget,
    activity: Arc<Notify>,
    get_capacity: Arc<Notify>,
    post_capacity: Arc<Notify>,
    state: Arc<AsyncMutex<H3PoolState>>,
    clock: XhttpClock,
    idle_timeout: Duration,
}

#[derive(Default)]
struct H3PoolState {
    connections: Vec<H3PoolConnection>,
    dialing: Option<Arc<H3DialAttempt>>,
}

struct H3PoolConnection {
    client: H3Client,
    lifecycle: Arc<ConnectionLifecycle>,
    fresh: bool,
}

impl H3PoolConnection {
    fn serves(&self, requested: H3Leg) -> bool {
        self.lifecycle
            .pool_idle
            .as_ref()
            .is_some_and(|idle| matches!(idle.pool, IdlePool::H3 { leg, .. } if leg == requested))
    }

    fn get_cost(&self) -> Option<(bool, u64)> {
        if !self.lifecycle.is_active() || !self.serves(H3Leg::Download) {
            return None;
        }
        let cost = self.client.pairing_cost()?;
        self.client.is_live().then_some(cost)
    }

    fn checkout(&self) -> H3Checkout {
        H3Checkout {
            client: self.client.clone(),
            activity: self.lifecycle.checkout(),
        }
    }
}

struct H3Checkout {
    client: H3Client,
    activity: ConnectionActivityLease,
}

// QUIC's send window is per connection, held until its driver exits.
// Prefer already funded POSTs to opening a new, credit-starved sender.
// Small control requests need no extra credit and prefer fewer siblings.
fn h3_post_rank(window: u64, active: usize, body: usize) -> (u64, std::cmp::Reverse<usize>) {
    let useful = window.min(body as u64);
    (useful / (active as u64 + 1), std::cmp::Reverse(active))
}

// A failed MAX_STREAMS probe drops its checkout too. Only an actual
// POST may wake other probes, after the lease decrements the active count.
// The two fields are dropped in declaration order, including on abort.
struct PacketActivity {
    _activity: ConnectionActivityLease,
    _release: Option<PostRelease>,
}

struct PostRelease(Arc<Notify>);

impl Drop for PostRelease {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

type PairedPacket = (
    super::h3::H3PacketUpload,
    super::h3::H3PendingResponse,
    ConnectionActivityLease,
);

enum Admission<T> {
    Checkout(H3Checkout),
    Opened(T),
}

// The peer may have accepted the stream before request HEADERS finished.
// A waiter that saw pair_opening must try again on cancellation or error.
// Declare this guard before the checkout: the lease drops before the wake.
struct OpeningGuard<'a>(Option<&'a Notify>);

impl Drop for OpeningGuard<'_> {
    fn drop(&mut self) {
        if let Some(capacity) = self.0 {
            capacity.notify_waiters();
        }
    }
}

impl H3Pool {
    fn mobile_timeout(&self) -> Duration {
        self.idle_timeout
            .min(Duration::from_secs(if self.budget.is_low_memory() {
                1
            } else {
                2
            }))
    }

    // Packet-up starts a new POST as soon as the previous body is sent.
    // Reuse a warm connection while its status is pending, but only when
    // the peer can open the real request stream immediately. A blocked
    // open falls back before writing any HEADERS. Never retry a write.
    async fn open_packet(
        &self,
        dial: XhttpH3Dial,
        request: Request<()>,
        body: Bytes,
    ) -> Result<
        (
            super::h3::H3PacketUpload,
            super::h3::H3PendingResponse,
            PacketActivity,
        ),
        XhttpTransportError,
    > {
        let checkout = if self.budget.is_mobile() {
            let size = if body.is_empty() {
                request.headers().values().map(|value| value.len()).sum()
            } else {
                body.len()
            };
            match self
                .mobile_checkout(dial, H3Leg::Upload, || {
                    self.try_shared_packet(&request, &body, size)
                })
                .await?
            {
                Admission::Checkout(checkout) => checkout,
                Admission::Opened((upload, response, activity)) => {
                    return Ok((upload, response, self.post_started(activity)));
                }
            }
        } else {
            self.client(dial, H3Leg::Upload).await?
        };
        let (upload, response) = checkout.client.start_with_packet(request, body).await?;
        Ok((upload, response, self.post_started(checkout.activity)))
    }

    async fn try_shared_packet(
        &self,
        request: &Request<()>,
        body: &Bytes,
        size: usize,
    ) -> Result<Option<Admission<PairedPacket>>, H3Error> {
        let mut tried = Vec::<std::sync::Weak<ConnectionLifecycle>>::new();
        let mut attempts = None;
        loop {
            let candidate = {
                let state = self.state.lock().await;
                // Bound retries by the original pool size even if concurrent
                // handshakes keep adding members. A failed capacity probe
                // releases its activity lease before the next selection.
                if tried.len() >= *attempts.get_or_insert(state.connections.len()) {
                    break;
                }
                let now = (self.clock)();
                let timeout = self.mobile_timeout();
                let max_active = if self.budget.is_low_memory() { 2 } else { 4 };
                state
                    .connections
                    .iter()
                    .filter(|entry| {
                        !tried
                            .iter()
                            .any(|old| std::ptr::eq(old.as_ptr(), Arc::as_ptr(&entry.lifecycle)))
                            && entry.serves(H3Leg::Upload)
                            && entry.client.is_live()
                    })
                    .filter_map(|entry| {
                        let active = entry.lifecycle.active();
                        if active >= max_active
                            || (active == 0
                                && (!entry.client.reusable_after_idle()
                                    || entry.lifecycle.idle_for(now) >= timeout))
                        {
                            return None;
                        }
                        Some((entry, active))
                    })
                    .max_by_key(|(entry, active)| {
                        h3_post_rank(entry.client.packet_send_window(), *active, size)
                    })
                    .map(|(entry, active)| {
                        (
                            H3Checkout {
                                client: entry.client.clone(),
                                activity: entry.lifecycle.checkout(),
                            },
                            active,
                        )
                    })
            };

            let Some((checkout, active)) = candidate else {
                break;
            };
            if active == 0 {
                return Ok(Some(Admission::Checkout(checkout)));
            }
            let mut guard = OpeningGuard(Some(&self.post_capacity));
            let selected = checkout;
            let response = selected
                .client
                .try_paired_packet(request.clone(), body.clone())
                .await?;
            // Ok(None) has not consumed capacity. Waking here could
            // otherwise make competing probes wake one another forever.
            guard.0 = None;
            if let Some((upload, response)) = response {
                return Ok(Some(Admission::Opened((
                    upload,
                    response,
                    selected.activity,
                ))));
            }
            tried.push(Arc::downgrade(&selected.activity.lifecycle));
        }
        Ok(None)
    }

    fn post_started(&self, activity: ConnectionActivityLease) -> PacketActivity {
        let release = self.budget.is_mobile().then(|| {
            // A just-opened connection may have more streams available.
            self.post_capacity.notify_waiters();
            PostRelease(Arc::clone(&self.post_capacity))
        });
        PacketActivity {
            _activity: activity,
            _release: release,
        }
    }

    async fn probe_get(
        &self,
        checkout: H3Checkout,
        request: &Request<()>,
    ) -> Result<Option<(super::h3::H3PendingResponse, ConnectionActivityLease)>, H3Error> {
        let mut guard = OpeningGuard(Some(&self.get_capacity));
        let selected = checkout;
        let response = selected.client.try_paired_get(request.clone()).await?;
        guard.0 = None;
        Ok(response.map(|r| (r, selected.activity)))
    }

    async fn try_shared_get(
        &self,
        request: &Request<()>,
    ) -> Result<Option<(super::h3::H3PendingResponse, ConnectionActivityLease)>, H3Error> {
        let admission = H3Slots::for_core(&self.budget);
        if admission.downloads.available_permits() > mobile_connection_limit(&self.budget) / 4 {
            return Ok(None);
        }
        // Most peers can open the best candidate immediately. Keep this
        // path allocation-free and prefer already paid receive credit.
        let (first, count) = {
            let state = self.state.lock().await;
            let Some((entry, _)) = state
                .connections
                .iter()
                .filter_map(|entry| Some((entry, entry.get_cost()?)))
                .min_by_key(|(_, cost)| *cost)
            else {
                return Ok(None);
            };
            (entry.checkout(), state.connections.len())
        };
        let rejected = (count > 1).then(|| Arc::downgrade(&first.activity.lifecycle));
        if let Some(opened) = self.probe_get(first, request).await? {
            return Ok(Some(opened));
        }
        // Only Ok(None) proves no HEADERS were written.
        let Some(rejected) = rejected else {
            return Ok(None);
        };
        let mut remaining = {
            let state = self.state.lock().await;
            state
                .connections
                .iter()
                .enumerate()
                .filter_map(|(i, entry)| {
                    if std::ptr::eq(rejected.as_ptr(), Arc::as_ptr(&entry.lifecycle)) {
                        return None;
                    }
                    Some((entry.get_cost()?, i, Arc::downgrade(&entry.lifecycle)))
                })
                .take(count - 1)
                .collect::<Vec<_>>()
        };
        remaining.sort_unstable_by_key(|(cost, i, _)| (*cost, *i));
        for (_, index, owner) in remaining {
            let checkout = {
                let state = self.state.lock().await;
                // Retiring another member may have shifted the index.
                let same = |entry: &H3PoolConnection| {
                    std::ptr::eq(owner.as_ptr(), Arc::as_ptr(&entry.lifecycle))
                };
                let Some(entry) = state
                    .connections
                    .get(index)
                    .filter(|entry| same(entry))
                    .or_else(|| state.connections.iter().find(|entry| same(entry)))
                else {
                    continue;
                };
                if entry.get_cost().is_none() {
                    continue;
                }
                entry.checkout()
            };
            if let Some(opened) = self.probe_get(checkout, request).await? {
                return Ok(Some(opened));
            }
        }
        Ok(None)
    }

    async fn open_get(
        &self,
        dial: XhttpH3Dial,
        request: Request<()>,
    ) -> Result<(super::h3::H3PendingResponse, ConnectionActivityLease), XhttpTransportError> {
        let checkout = if self.budget.is_mobile() {
            match self
                .mobile_checkout(dial, H3Leg::Download, || async {
                    Ok(self.try_shared_get(&request).await?.map(Admission::Opened))
                })
                .await?
            {
                Admission::Checkout(checkout) => checkout,
                Admission::Opened((mut response, activity)) => {
                    response.notify_on_get_release(&self.get_capacity);
                    self.get_capacity.notify_waiters();
                    return Ok((response, activity));
                }
            }
        } else {
            self.client(dial, H3Leg::Download).await?
        };
        let mut response = checkout.client.start_fixed(request, Bytes::new()).await?;
        if self.budget.is_mobile() {
            response.notify_on_get_release(&self.get_capacity);
            self.get_capacity.notify_waiters();
        }
        Ok((response, checkout.activity))
    }

    fn new(clock: XhttpClock, idle_timeout: Duration, budget: Budget) -> Self {
        Self {
            budget,
            activity: Arc::new(Notify::new()),
            get_capacity: Arc::new(Notify::new()),
            post_capacity: Arc::new(Notify::new()),
            state: Arc::new(AsyncMutex::new(H3PoolState::default())),
            clock,
            idle_timeout,
        }
    }

    async fn mobile_checkout<T, F>(
        &self,
        dial: XhttpH3Dial,
        leg: H3Leg,
        probe: impl Fn() -> F,
    ) -> Result<Admission<T>, XhttpTransportError>
    where
        F: Future<Output = Result<Option<Admission<T>>, H3Error>>,
    {
        let admission = H3Slots::for_core(&self.budget);
        let slots = admission.for_leg(leg);
        let timeout = self.mobile_timeout();
        let deadline = tokio::time::sleep(Duration::from_secs(10));
        // Keep our queue position when an unrelated stream finishes. If a
        // matching member becomes reusable while we are waiting for TLS
        // capacity, dropping this future returns both permits.
        let acquire = async {
            let slot = slots
                .acquire_owned()
                .await
                .map_err(|_| H3Error::BudgetExhausted)?;
            let handshake = admission
                .handshakes
                .acquire()
                .await
                .map_err(|_| H3Error::BudgetExhausted)?;
            Ok::<_, H3Error>((slot, handshake))
        };
        tokio::pin!(acquire, deadline);
        let capacity = match leg {
            H3Leg::Download => &self.get_capacity,
            H3Leg::Upload => &self.post_capacity,
        };
        // Pin only semaphore acquisition, never a dial which might be
        // queued on pool.state. An independent lock attempt behind a
        // suspended FIFO mutex waiter would block the same task forever.
        let (slot, handshake) = 'admit: loop {
            let ready = capacity.notified();
            tokio::pin!(ready);
            ready.as_mut().enable();
            if let Some(opened) = probe().await? {
                return Ok(opened);
            }
            loop {
                let changed = self.activity.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let mut state = self.state.lock().await;
                    let now = (self.clock)();
                    // Take only one funded dedicated GET before retiring the
                    // other large idle windows. Keep the existing expiry,
                    // lease and per-leg isolation rules, including POSTs.
                    let allow_warm = leg == H3Leg::Download && !self.budget.under_pressure();
                    let mut warm = None;
                    state.connections.retain(|entry| {
                        if !entry.client.is_live() {
                            return false;
                        }
                        if entry.lifecycle.is_active() {
                            return true;
                        }
                        if entry.lifecycle.idle_for(now) >= timeout {
                            return false;
                        }
                        if allow_warm
                            && warm.is_none()
                            && entry.serves(H3Leg::Download)
                            && entry.client.warm_get()
                        {
                            warm = Some(entry.checkout());
                            return true;
                        }
                        entry.client.reusable_after_idle()
                    });
                    if let Some(checkout) = warm {
                        return Ok(Admission::Checkout(checkout));
                    }
                    // The last lease may have ended since retain().
                    if let Some(entry) = state.connections.iter().find(|entry| {
                        entry.serves(leg)
                            && !entry.lifecycle.is_active()
                            && entry.client.reusable_after_idle()
                    }) {
                        return Ok(Admission::Checkout(entry.checkout()));
                    }
                }
                // No shared dial task here. Dropping this caller cancels its
                // queue position and any in-progress handshake immediately.
                tokio::select! {
                    biased;
                    () = &mut deadline => return Err(H3Error::BudgetExhausted.into()),
                    permits = &mut acquire => break 'admit permits?,
                    () = &mut ready => continue 'admit,
                    // Failed probes also drop leases. A lease change alone
                    // may uncover an idle member but must not trigger probes.
                    () = &mut changed => continue,
                }
            }
        };
        let client = self.budget.scope(async { dial().await }).await?;
        drop(handshake);
        client.notify_on_bidi_capacity(capacity);
        let mut lifecycle = ConnectionLifecycle::new(self.clock.clone(), self.activity.clone());
        lifecycle.pool_idle = Some(Box::new(PoolIdle {
            runtime: tokio::runtime::Handle::current(),
            pool: IdlePool::H3 {
                state: Arc::downgrade(&self.state),
                _slot: slot,
                leg,
                credit: client.dedicated_receive_credit(),
            },
            budget: self.budget.clone(),
            timeout,
            timer: StdMutex::new(None),
        }));
        let lifecycle = Arc::new(lifecycle);
        let activity = lifecycle.checkout();
        self.state.lock().await.connections.push(H3PoolConnection {
            client: client.clone(),
            lifecycle,
            fresh: false,
        });
        Ok(Admission::Checkout(H3Checkout { client, activity }))
    }

    async fn client(
        &self,
        dial: XhttpH3Dial,
        leg: H3Leg,
    ) -> Result<H3Checkout, XhttpTransportError> {
        if self.budget.is_mobile() {
            return match self
                .mobile_checkout::<std::convert::Infallible, _>(dial, leg, || {
                    std::future::ready(Ok(None))
                })
                .await?
            {
                Admission::Checkout(client) => Ok(client),
                Admission::Opened(never) => match never {},
            };
        }
        loop {
            let mut state = self.state.lock().await;
            let now = (self.clock)();
            state.connections.retain(|connection| {
                connection.client.is_live()
                    && (connection.fresh
                        || connection.lifecycle.is_active()
                        || connection.lifecycle.idle_for(now) < self.idle_timeout)
            });

            if let Some(connection) = state
                .connections
                .iter_mut()
                .find(|connection| connection.lifecycle.active() < H3_REQUESTS_PER_CONNECTION)
            {
                connection.fresh = false;
                return Ok(H3Checkout {
                    client: connection.client.clone(),
                    activity: connection.lifecycle.checkout(),
                });
            }

            let attempt = match &state.dialing {
                Some(attempt) => Arc::clone(attempt),
                None => {
                    let attempt = Arc::new(H3DialAttempt::new());
                    state.dialing = Some(Arc::clone(&attempt));
                    self.spawn_dial(Arc::clone(&dial), Arc::clone(&attempt));
                    attempt
                }
            };
            drop(state);
            attempt.wait().await?;
        }
    }

    fn spawn_dial(&self, dial: XhttpH3Dial, attempt: Arc<H3DialAttempt>) {
        let state = Arc::clone(&self.state);
        let clock = Arc::clone(&self.clock);
        let timeout = self.idle_timeout;
        let budget = self.budget.clone();
        tokio::spawn(async move {
            let result = budget
                .scope(async { dial().await })
                .await
                .map_err(XhttpTransportError::Http3);
            let mut pool_state = state.lock().await;
            let still_current = pool_state
                .dialing
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt));
            if !still_current {
                return;
            }
            pool_state.dialing = None;
            match result {
                Ok(client) => {
                    let mut lifecycle = ConnectionLifecycle::new(clock, Arc::new(Notify::new()));
                    lifecycle.pool_idle = Some(Box::new(PoolIdle {
                        pool: IdlePool::DesktopH3(Arc::downgrade(&state)),
                        runtime: tokio::runtime::Handle::current(),
                        budget,
                        timeout,
                        timer: StdMutex::new(None),
                    }));
                    let lifecycle = Arc::new(lifecycle);
                    // The dial outlives its initiating caller. Expire an
                    // unused fresh connection even if all waiters cancel.
                    if let Some(idle) = &lifecycle.pool_idle {
                        idle.arm(&lifecycle, true);
                    }
                    pool_state.connections.push(H3PoolConnection {
                        client,
                        lifecycle,
                        fresh: true,
                    });
                    attempt.complete(H3DialOutcome::Ready);
                }
                Err(error) => {
                    attempt.complete(H3DialOutcome::Failed(Arc::from(error.to_string())));
                }
            }
        });
    }
}

#[derive(Clone)]
enum H3DialOutcome {
    Pending,
    Ready,
    Failed(Arc<str>),
}

struct H3DialAttempt {
    outcome: watch::Sender<H3DialOutcome>,
}

impl H3DialAttempt {
    fn new() -> Self {
        let (outcome, _) = watch::channel(H3DialOutcome::Pending);
        Self { outcome }
    }

    fn complete(&self, outcome: H3DialOutcome) {
        self.outcome.send_replace(outcome);
    }

    async fn wait(&self) -> Result<(), XhttpTransportError> {
        let mut outcome = self.outcome.subscribe();
        loop {
            match outcome.borrow().clone() {
                H3DialOutcome::Pending => {}
                H3DialOutcome::Ready => return Ok(()),
                H3DialOutcome::Failed(reason) => {
                    return Err(XhttpTransportError::SharedHttp3Dial(reason));
                }
            }
            if outcome.changed().await.is_err() {
                return Err(XhttpTransportError::BackgroundTask(
                    "shared HTTP/3 dial disappeared".to_owned(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod packet_buffer_tests {
    use super::super::uplink_pipe::packet_pipe_with_budget;
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn early_status_keeps_the_lease_and_only_a_pending_status_needs_a_task() {
        let manager = XmuxManager::new(
            XhttpXmuxPolicy::default(),
            H2PoolSettings {
                budget: Budget::mobile(),
                window: H2ReceiveWindow::Fixed(65535),
                params_raw: None,
                stream_window_configured: false,
            },
            MAX_H1_IDLE_UPLOAD_STREAMS,
            Arc::new(StdMutex::new(Box::new(OsRng))),
            Arc::new(Instant::now),
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        )
        .unwrap();
        let (client, _usage) = manager.select_client().await.unwrap();
        let lifecycle = Arc::new(ConnectionLifecycle::new(
            Arc::new(Instant::now),
            Arc::new(Notify::new()),
        ));
        let mut responses = JoinSet::new();
        let failure = Arc::new(SharedFailure::new());
        let send = async {
            tokio::task::yield_now().await;
            assert_eq!(lifecycle.active(), 1);
            Ok(())
        };
        PacketMonitor {
            receipt: None,
            client: &client,
            responses: &mut responses,
            failure: &failure,
        }
        .exchange(lifecycle.checkout(), send, async { Ok(()) })
        .await
        .unwrap();
        assert_eq!(lifecycle.active(), 0);
        assert!(responses.is_empty());

        let (reply, wait) = oneshot::channel();
        PacketMonitor {
            receipt: None,
            client: &client,
            responses: &mut responses,
            failure: &failure,
        }
        .exchange(lifecycle.checkout(), async { Ok(()) }, async move {
            wait.await.unwrap();
            Err(XhttpTransportError::BackgroundTask("late failure".into()))
        })
        .await
        .unwrap();
        assert_eq!(lifecycle.active(), 1);
        assert_eq!(responses.len(), 1);
        reply.send(()).unwrap();
        let error = join_packet_response(&mut responses).await.unwrap_err();
        assert!(error.to_string().contains("late failure"));
        assert!(client.closed.load(Ordering::Acquire));
        assert!(failure
            .error()
            .unwrap()
            .0
            .to_string()
            .contains("late failure"));
        assert_eq!(lifecycle.active(), 0);
    }

    #[tokio::test]
    async fn status_drain_crosses_multiple_quanta_and_preserves_a_trailing_error() {
        struct TrailerError(usize);
        impl AsyncRead for TrailerError {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.0 == 0 {
                    return Poll::Ready(Err(io::Error::other("bad trailer")));
                }
                let n = self.0.min(out.remaining());
                out.initialize_unfilled_to(n).fill(11);
                out.advance(n);
                self.0 -= n;
                Poll::Ready(Ok(()))
            }
        }
        let mut body = TrailerError(100_000);
        let error = drain_status(&mut body).await.unwrap_err();
        assert!(error.to_string().contains("bad trailer"));
        assert_eq!(body.0, 0);
        drain_status(tokio::io::empty()).await.unwrap();
    }

    #[test]
    fn pending_halves_observe_first_failure_on_either_side_of_registration() {
        use std::task::{Wake, Waker};
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let cx = Context::from_waker(&waker);
        let failure = SharedFailure::new();
        failure.arm(&cx, &failure.read_waker);
        failure.record_io(&io::Error::other("first"));
        failure.arm(&cx, &failure.write_waker);
        failure.record_io(&io::Error::other("second"));
        assert_eq!(count.0.load(Ordering::Relaxed), 2);
        assert_eq!(failure.error().unwrap().0.to_string(), "first");
    }

    #[tokio::test(start_paused = true)]
    async fn pacing_keeps_one_writable_body_and_observes_failed_responses() {
        use futures_util::FutureExt;
        let budget = Budget::mobile();
        let (mut writer, mut input) = packet_pipe_with_budget(16, Some(budget.clone()));
        let mut responses = JoinSet::new();
        writer.write_all(b"first").await.unwrap();
        let interval = async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            Ok(())
        };
        {
            let next = take_packet_input(&mut input, &mut responses, interval);
            tokio::pin!(next);
            assert!(next.as_mut().now_or_never().is_none());
            writer.write_all(b"-second").await.unwrap();
            assert_eq!(budget.snapshot().used, 16);
            tokio::time::advance(Duration::from_millis(29)).await;
            assert!(next.as_mut().now_or_never().is_none());
            tokio::time::advance(Duration::from_millis(1)).await;
            assert_eq!(next.await.unwrap().unwrap().0, b"first-second");
        }
        assert_eq!(budget.snapshot().used, 0);
        writer.write_all(b"waiting").await.unwrap();
        responses.spawn(async {
            Err(StoredFailure::from_error(
                &XhttpTransportError::UploadCompletionLost,
            ))
        });
        assert!(
            take_packet_input(&mut input, &mut responses, std::future::pending())
                .await
                .is_err()
        );
        assert_eq!(budget.snapshot().used, 16);
        drop(input);
        assert_eq!(budget.snapshot().used, 0);
        assert_eq!(
            writer.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn packet_input_is_taken_whole_while_responses_are_watched() {
        const MAX_PACKET: usize = 500_000;
        let (mut writer, mut input) = packet_pipe(MAX_PACKET);
        let mut responses = JoinSet::new();

        writer.write_all(b"vless-header").await.unwrap();
        let (body, _) = take_packet_input(&mut input, &mut responses, std::future::ready(Ok(())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"vless-header");
        assert!(body.capacity() < MAX_PACKET);

        // An answered POST is reaped while the worker waits for input.
        responses.spawn(async { Ok(()) });
        let full = vec![0x42_u8; MAX_PACKET];
        writer.write_all(&full).await.unwrap();
        let (body, _) = take_packet_input(&mut input, &mut responses, std::future::ready(Ok(())))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body.len(), MAX_PACKET);
        assert_eq!(body.capacity(), MAX_PACKET);

        // A failed one ends the worker though nothing was written.
        responses.spawn(async {
            Err(StoredFailure::from_error(
                &XhttpTransportError::UploadCompletionLost,
            ))
        });
        let failed =
            take_packet_input(&mut input, &mut responses, std::future::ready(Ok(()))).await;
        assert!(failed.is_err());

        drop(writer);
        let closed = take_packet_input(&mut input, &mut responses, std::future::pending())
            .await
            .unwrap();
        assert!(closed.is_none());
    }

    #[tokio::test]
    async fn encoded_post_keeps_quota_until_its_headers_are_submitted() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let (mut writer, mut reader) =
                super::super::uplink_pipe::encoded_packet_pipe(64 << 10, budget.clone());
            writer.write_all(&[1; 8192]).await.unwrap();
            let (body, reservation) = reader.take_reserved().await.unwrap();
            assert_eq!(body.len(), 8192);
            let mut prepared = PreparedRequest {
                request: XhttpRequest {
                    method: "POST".to_owned(),
                    target: "/upload".to_owned(),
                    headers: XhttpHeaderMap::new(),
                    body: XhttpRequestBody::None,
                },
                reservation,
                auto_gzip: false,
            };
            assert!(prepared.take_packet().unwrap().is_empty());
            assert_eq!(budget.snapshot().used, 4 * body.len());
            drop((body, prepared));
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[tokio::test]
    async fn mobile_packet_up_holds_quota_through_last_h2_slice_and_cancellation() {
        use crate::mobile_budget::Category;
        use futures_util::FutureExt;
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let category = Category::XhttpUpload;
            let ceiling = budget.limit(category);
            let per_post = ceiling / 32;
            let mut queue = Vec::new();
            // Frozen line: 16 workers each hold one full POST in flight
            // and one behind it in their pipe, configured for 2 MiB.
            for index in 0..16 {
                let (mut writer, mut reader) =
                    packet_pipe_with_budget(2 << 20, Some(budget.clone()));
                let payload = vec![index; per_post];
                writer.write_all(&payload).await.unwrap();
                let (body, reservation) = reader.take_reserved().await.unwrap();
                let ptr = body.as_ptr();
                let mut request = XhttpRequest {
                    method: "POST".to_owned(),
                    target: "/upload".to_owned(),
                    headers: XhttpHeaderMap::new(),
                    body: XhttpRequestBody::Bytes(body),
                };
                let bytes = take_fixed_packet_body(&mut request, reservation).unwrap();
                assert_eq!(bytes.as_ref(), payload);
                assert_eq!(bytes.as_ptr(), ptr);
                let last_slice = bytes.slice(per_post - 1..);
                drop(bytes);
                writer.write_all(&payload).await.unwrap();
                queue.push((writer, reader, last_slice));
            }
            assert_eq!(budget.snapshot().used, ceiling);
            let (mut waiting, mut reader) = packet_pipe_with_budget(2 << 20, Some(budget.clone()));
            assert!(waiting.write(b"retry").now_or_never().is_none());
            let (writer, pending, last_slice) = queue.pop().unwrap();
            drop(last_slice);
            assert_eq!(budget.snapshot().used, ceiling - per_post);
            waiting.write_all(b"retry").await.unwrap();
            let next = reader.take_reserved().await.unwrap();
            assert_eq!(next.0, b"retry");
            drop((writer, pending, next, queue, waiting, reader));
            assert_eq!(budget.snapshot().used, 0);
            assert_eq!(budget.snapshot().peak, ceiling);
        }
    }

    #[test]
    fn h3_post_selection_uses_paid_credit_without_delaying_small_requests() {
        let bulk = 256 << 10;
        assert!(h3_post_rank(256 << 10, 1, bulk) > h3_post_rank(4 << 10, 0, bulk));
        assert!(h3_post_rank(128 << 10, 0, bulk) > h3_post_rank(256 << 10, 1, bulk));
        assert!(h3_post_rank(4 << 10, 0, 100) > h3_post_rank(256 << 10, 1, 100));
        assert!(h3_post_rank(4 << 10, 1, 0) > h3_post_rank(256 << 10, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn capacity_wake_during_a_pool_lock_wait_cannot_queue_behind_itself() {
        use futures_util::FutureExt;
        for leg in [H3Leg::Download, H3Leg::Upload] {
            let budget = Budget::low_memory();
            let pool = H3Pool::new(
                Arc::new(Instant::now),
                Duration::from_secs(30),
                budget.clone(),
            );
            let slots = H3Slots::for_core(&budget).for_leg(leg);
            let total = slots.available_permits();
            let held = slots
                .clone()
                .acquire_many_owned(total as u32)
                .await
                .unwrap();
            let dials = Arc::new(AtomicUsize::new(0));
            let attempts = dials.clone();
            let dial: XhttpH3Dial = Arc::new(move || {
                attempts.fetch_add(1, Ordering::Relaxed);
                Box::pin(async { Err(H3Error::BudgetExhausted) })
            });
            let open = async {
                let request = Request::builder()
                    .method(if leg == H3Leg::Upload { "POST" } else { "GET" })
                    .uri("https://example.test/flow")
                    .body(())
                    .unwrap();
                match leg {
                    H3Leg::Download => pool.open_get(dial, request).await.map(drop),
                    H3Leg::Upload => pool
                        .open_packet(dial, request, Bytes::new())
                        .await
                        .map(drop),
                }
            };
            tokio::pin!(open);
            assert!(open.as_mut().now_or_never().is_none());
            let locked = pool.state.lock().await;
            pool.activity.notify_waiters();
            assert!(open.as_mut().now_or_never().is_none());
            match leg {
                H3Leg::Download => pool.get_capacity.notify_waiters(),
                H3Leg::Upload => pool.post_capacity.notify_waiters(),
            }
            assert!(open.as_mut().now_or_never().is_none());
            drop((locked, held));
            let result = tokio::time::timeout(Duration::from_secs(1), open)
                .await
                .expect("admission stalled behind its own waiter");
            assert!(matches!(
                result,
                Err(XhttpTransportError::Http3(H3Error::BudgetExhausted))
            ));
            assert_eq!(dials.load(Ordering::Relaxed), 1);
            assert_eq!(slots.available_permits(), total);
        }
    }

    #[tokio::test]
    async fn cancelling_an_opening_wakes_capacity_but_declining_a_probe_does_not() {
        use futures_util::FutureExt;
        let capacity = Notify::new();
        let wake = capacity.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        let mut declined = OpeningGuard(Some(&capacity));
        declined.0 = None;
        drop(declined);
        assert!(wake.as_mut().now_or_never().is_none());
        let attempt = async {
            let _guard = OpeningGuard(Some(&capacity));
            std::future::pending::<()>().await;
        };
        // Poll, then cancel while the stream is open.
        assert!(attempt.now_or_never().is_none());
        assert!(wake.now_or_never().is_some());
    }

    #[tokio::test]
    async fn mobile_h3_admission_cancels_waiters_and_reserves_the_upload_leg() {
        use futures_util::FutureExt;
        let budget = Budget::low_memory();
        let pool = H3Pool::new(
            Arc::new(Instant::now),
            Duration::from_secs(300),
            budget.clone(),
        );
        let slots = H3Slots::for_core(&budget);
        let all = slots.downloads.available_permits();
        let held = slots
            .downloads
            .clone()
            .acquire_many_owned(all as u32)
            .await
            .unwrap();
        let dials = Arc::new(AtomicUsize::new(0));
        let dial: XhttpH3Dial = {
            let attempts = dials.clone();
            Arc::new(move || {
                attempts.fetch_add(1, Ordering::Relaxed);
                Box::pin(std::future::pending())
            })
        };
        for _ in 0..200 {
            tokio::task::yield_now().await;
            assert!(pool
                .client(dial.clone(), H3Leg::Download)
                .now_or_never()
                .is_none());
        }
        assert_eq!(dials.load(Ordering::Relaxed), 0);
        let uploads = slots.uploads.available_permits();
        assert!(pool
            .client(dial.clone(), H3Leg::Upload)
            .now_or_never()
            .is_none());
        assert_eq!(dials.load(Ordering::Relaxed), 1);
        assert_eq!(slots.uploads.available_permits(), uploads);
        drop(held);
        assert_eq!(slots.downloads.available_permits(), all);
        assert!(pool.client(dial, H3Leg::Download).now_or_never().is_none());
        assert_eq!(dials.load(Ordering::Relaxed), 2);
        assert_eq!(slots.downloads.available_permits(), all);
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_h3_two_hundred_waiters_keep_their_order_and_return_all_permits() {
        use futures_util::FutureExt;
        let budget = Budget::low_memory();
        let pool = H3Pool::new(
            Arc::new(Instant::now),
            Duration::from_secs(300),
            budget.clone(),
        );
        let slots = H3Slots::for_core(&budget);
        let total = slots.downloads.available_permits();
        let mut held = slots
            .downloads
            .clone()
            .acquire_many_owned(total as u32)
            .await
            .unwrap();
        let initial_tls = slots.handshakes.available_permits();
        let first = Arc::new(AtomicUsize::new(usize::MAX));
        let mut queued = Vec::new();
        for index in 0..200 {
            tokio::task::yield_now().await;
            let winner = first.clone();
            let dial: XhttpH3Dial = Arc::new(move || {
                winner.store(index, Ordering::Relaxed);
                Box::pin(std::future::pending())
            });
            let mut waiter = Box::pin(pool.client(dial, H3Leg::Download));
            assert!(waiter.as_mut().now_or_never().is_none());
            queued.push(waiter);
        }
        pool.activity.notify_waiters();
        for waiter in queued.iter_mut().rev() {
            tokio::task::yield_now().await;
            assert!(waiter.as_mut().now_or_never().is_none());
        }
        drop(held.split(1).unwrap());
        for waiter in queued.iter_mut().rev() {
            tokio::task::yield_now().await;
            assert!(waiter.as_mut().now_or_never().is_none());
        }
        assert_eq!(first.load(Ordering::Relaxed), 0);
        assert_eq!(slots.handshakes.available_permits(), initial_tls - 1);
        tokio::time::advance(Duration::from_secs(11)).await;
        let last = queued.pop().unwrap();
        assert!(matches!(
            last.await,
            Err(XhttpTransportError::Http3(H3Error::BudgetExhausted))
        ));
        drop((held, queued));
        assert_eq!(slots.downloads.available_permits(), total);
        assert_eq!(slots.handshakes.available_permits(), initial_tls);
    }

    #[test]
    fn take_fixed_packet_body_transfers_vec_without_copying_and_clears_request() {
        let payload = vec![0x7a_u8; 256];
        let ptr = payload.as_ptr();
        let mut request = XhttpRequest {
            method: "POST".to_owned(),
            target: "/upload".to_owned(),
            headers: XhttpHeaderMap::new(),
            body: XhttpRequestBody::Bytes(payload),
        };

        let taken = take_fixed_packet_body(&mut request, None).unwrap();
        assert_eq!(taken.as_ptr(), ptr);
        assert_eq!(taken.len(), 256);
        assert!(matches!(request.body, XhttpRequestBody::None));
    }
}

#[cfg(test)]
mod request_sanitizer_tests {
    use super::*;
    use crate::stream::http_headers::HeaderMap as XhttpHeaderMap;

    fn request(method: &str, headers: XhttpHeaderMap) -> XhttpRequest {
        XhttpRequest {
            method: method.to_owned(),
            target: "/resource".to_owned(),
            headers,
            body: XhttpRequestBody::None,
        }
    }

    fn endpoint() -> XhttpEndpoint {
        XhttpEndpoint::new(super::super::config::XhttpScheme::Https, "example.com")
            .expect("test endpoint")
    }

    #[test]
    fn zero_content_length_is_emitted_only_for_post_put_and_patch() {
        for (method, expected) in [
            ("POST", true),
            ("PUT", true),
            ("PATCH", true),
            ("DELETE", false),
            ("OPTIONS", false),
            ("GET", false),
            ("HEAD", false),
            ("PURGE", false),
        ] {
            let request = request(method, XhttpHeaderMap::new());
            for output in [
                h2_request(&request, &endpoint(), Some(0)).expect("H2 request"),
                h3_request(&request, &endpoint(), Some(0)).expect("H3 request"),
            ] {
                assert_eq!(
                    output.headers().contains_key(header::CONTENT_LENGTH),
                    expected,
                    "method={method} version={:?}",
                    output.version()
                );
            }
        }
    }

    #[test]
    fn positive_content_length_is_emitted_for_arbitrary_methods() {
        let request = request("PURGE", XhttpHeaderMap::new());
        for output in [
            h2_request(&request, &endpoint(), Some(7)).expect("H2 request"),
            h3_request(&request, &endpoint(), Some(7)).expect("H3 request"),
        ] {
            assert_eq!(output.headers()[header::CONTENT_LENGTH], "7");
        }
    }

    #[test]
    fn user_agent_absent_empty_and_custom_are_distinct() {
        let absent = request("GET", XhttpHeaderMap::new());
        assert_eq!(
            h2_request(&absent, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "Go-http-client/2.0"
        );
        assert_eq!(
            h3_request(&absent, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "quic-go HTTP/3"
        );

        let mut empty_headers = XhttpHeaderMap::new();
        empty_headers.set("User-Agent", "");
        let empty = request("GET", empty_headers);
        assert!(!h2_request(&empty, &endpoint(), None)
            .unwrap()
            .headers()
            .contains_key(header::USER_AGENT));
        assert!(!h3_request(&empty, &endpoint(), None)
            .unwrap()
            .headers()
            .contains_key(header::USER_AGENT));

        let mut custom_headers = XhttpHeaderMap::new();
        custom_headers.set("User-Agent", "custom-agent");
        let custom = request("GET", custom_headers);
        assert_eq!(
            h2_request(&custom, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "custom-agent"
        );
        assert_eq!(
            h3_request(&custom, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "custom-agent"
        );
    }

    #[test]
    fn multiplexed_cookie_is_split_and_connection_headers_are_removed() {
        let mut headers = XhttpHeaderMap::new();
        headers.set("Cookie", "a=1; b=2; c=3");
        headers.set("Connection", "close");
        headers.set("Keep-Alive", "timeout=5");
        let request = request("GET", headers);
        for output in [
            h2_request(&request, &endpoint(), None).expect("H2 request"),
            h3_request(&request, &endpoint(), None).expect("H3 request"),
        ] {
            let cookies: Vec<_> = output
                .headers()
                .get_all(header::COOKIE)
                .iter()
                .map(|value| value.to_str().expect("ASCII cookie"))
                .collect();
            assert_eq!(cookies, ["a=1", "b=2", "c=3"]);
            assert!(!output.headers().contains_key(header::CONNECTION));
            assert!(!output.headers().contains_key("keep-alive"));
        }
    }

    #[test]
    fn duplicate_canonical_headers_keep_add_order_on_multiplexed_requests() {
        let mut headers = XhttpHeaderMap::new();
        headers.add("X-Foo", "first");
        headers.add("X-Foo", "second");
        let mut request = request("GET", headers);

        // Auto-gzip rebuilds the header map before every downlink request; it
        // must replace only Accept-Encoding and preserve unrelated Add values.
        assert!(prepare_auto_gzip(&mut request, true));
        for output in [
            h2_request(&request, &endpoint(), None).expect("H2 request"),
            h3_request(&request, &endpoint(), None).expect("H3 request"),
        ] {
            let values: Vec<_> = output
                .headers()
                .get_all("x-foo")
                .iter()
                .map(|value| value.to_str().expect("ASCII test header"))
                .collect();
            assert_eq!(values, ["first", "second"]);
        }
    }

    #[test]
    fn auto_gzip_matches_go_transport_request_conditions() {
        let mut absent = request("GET", XhttpHeaderMap::new());
        assert!(prepare_auto_gzip(&mut absent, true));
        assert_eq!(absent.headers.get("Accept-Encoding"), Some("gzip"));

        let mut empty_headers = XhttpHeaderMap::new();
        empty_headers.set("accept-encoding", "");
        let mut explicit_empty = request("GET", empty_headers);
        assert!(prepare_auto_gzip(&mut explicit_empty, true));
        assert_eq!(explicit_empty.headers.get("Accept-Encoding"), Some("gzip"));
        assert_eq!(
            explicit_empty
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Accept-Encoding"))
                .count(),
            1
        );

        let mut custom_headers = XhttpHeaderMap::new();
        custom_headers.set("Accept-Encoding", "br");
        let mut custom = request("GET", custom_headers);
        assert!(!prepare_auto_gzip(&mut custom, true));
        assert_eq!(custom.headers.get("Accept-Encoding"), Some("br"));

        let mut range_headers = XhttpHeaderMap::new();
        range_headers.set("Range", "bytes=0-9");
        let mut ranged = request("GET", range_headers);
        assert!(!prepare_auto_gzip(&mut ranged, true));
        assert!(ranged.headers.get("Accept-Encoding").is_none());

        let mut empty_range_headers = XhttpHeaderMap::new();
        empty_range_headers.set("Range", "");
        let mut empty_range = request("GET", empty_range_headers);
        assert!(prepare_auto_gzip(&mut empty_range, true));

        let mut head = request("HEAD", XhttpHeaderMap::new());
        assert!(!prepare_auto_gzip(&mut head, true));
        assert!(head.headers.get("Accept-Encoding").is_none());
    }

    #[test]
    fn raw_h1_packet_path_bypasses_auto_gzip() {
        let mut packet = request("POST", XhttpHeaderMap::new());
        assert!(!prepare_auto_gzip(&mut packet, false));
        assert!(packet.headers.get("Accept-Encoding").is_none());
    }

    #[test]
    fn stored_gzip_failure_remains_request_local_across_packet_worker_round_trips() {
        let decode = io::Error::new(
            io::ErrorKind::InvalidData,
            GzipDecodeError(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed member",
            )),
        );
        let first = StoredFailure::from_io(&decode);
        assert!(!first.retires_client);

        let transport_error = first.into_transport_error();
        assert!(!transport_error.retires_client());
        let second = StoredFailure::from_error(&transport_error);
        assert!(!second.retires_client);
    }
}

#[cfg(test)]
mod xmux_reservation_tests {
    use rand::rngs::mock::StepRng;

    use super::*;

    #[tokio::test]
    async fn simultaneous_selections_reserve_max_concurrency_before_unlocking() {
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> =
            Arc::new(StdMutex::new(Box::new(StepRng::new(0, 0))));
        // Keep every range exact so this locking test cannot enter random
        // rejection sampling. Only maxConcurrency is relevant here.
        let policy = XhttpXmuxPolicy {
            max_concurrency: XhttpRange::exact(1),
            max_connections: XhttpRange::exact(0),
            c_max_reuse_times: XhttpRange::exact(0),
            h_max_request_times: XhttpRange::exact(1),
            h_max_reusable_secs: XhttpRange::exact(0),
            h_keep_alive_period_secs: 0,
        };
        let manager = XmuxManager::new(
            policy,
            H2PoolSettings {
                budget: Budget::current(),
                window: H2ReceiveWindow::Fixed(
                    super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW,
                ),
                params_raw: None,
                stream_window_configured: false,
            },
            MAX_H1_IDLE_UPLOAD_STREAMS,
            rng,
            Arc::new(Instant::now),
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        )
        .expect("xmux manager");

        // `join!` polls both selections before this test can construct any
        // follow-up state. If reservation happened after selection, both
        // futures would deterministically observe usage zero and return the
        // same explicitly selected maxConcurrency=1 client.
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(manager.select_client(), manager.select_client())
        })
        .await
        .expect("simultaneous xmux selections deadlocked");
        let (first_client, first_usage) = first.expect("first selection");
        let (second_client, second_usage) = second.expect("second selection");

        assert!(!Arc::ptr_eq(&first_client, &second_client));
        assert_eq!(first_client.open_usage.load(Ordering::Acquire), 1);
        assert_eq!(second_client.open_usage.load(Ordering::Acquire), 1);

        drop((first_usage, second_usage));
        assert_eq!(first_client.open_usage.load(Ordering::Acquire), 0);
        assert_eq!(second_client.open_usage.load(Ordering::Acquire), 0);
    }
}

#[cfg(test)]
mod h2_params_runtime_tests {
    use super::*;

    #[tokio::test]
    async fn mobile_h2_pooled_and_fresh_reads_share_the_gate_and_keep_uploads_live() {
        use super::super::read_gate::ReadGate;
        use crate::mobile_budget::Category;
        use tokio::io::AsyncReadExt;
        let dial: XhttpDial = Arc::new(|| {
            let (io, server_io) = tokio::io::duplex(128 * 1024);
            tokio::spawn(async move {
                let mut server = h2::server::handshake(server_io).await.unwrap();
                while let Some(Ok((mut request, mut respond))) = server.accept().await {
                    tokio::spawn(async move {
                        let stall = request.uri().path() == "/stall";
                        let mut uploaded = 0;
                        while let Some(Ok(bytes)) = request.body_mut().data().await {
                            uploaded += bytes.len();
                            request
                                .body_mut()
                                .flow_control()
                                .release_capacity(bytes.len())
                                .unwrap();
                        }
                        let Ok(mut send) = respond.send_response(http::Response::new(()), false)
                        else {
                            return;
                        };
                        let body = if stall {
                            Bytes::from(vec![42; 48 * 1024])
                        } else {
                            Bytes::from(uploaded.to_string())
                        };
                        let _ = send.send_data(body, true);
                    });
                }
            });
            Box::pin(async move { Ok(Box::new(io) as BoxedTransportStream) })
        });
        for (budget, configured, params) in [
            (Budget::mobile(), false, None),
            (Budget::low_memory(), true, None),
            (Budget::mobile(), false, Some(r#"{"MaxReceiveBufferPerStream":8388608,"MaxReceiveBufferPerConnection":16777216}"#.to_owned())),
        ] {
            let pool = H2Pool::new(
                None,
                H2PoolSettings {
                    budget: budget.clone(),
                    window: if configured { H2ReceiveWindow::Fixed(8 << 20) } else { H2ReceiveWindow::for_host(crate::MemoryClass::Constrained) },
                    params_raw: params,
                    stream_window_configured: configured,
                },
                Arc::new(Instant::now),
                Duration::from_secs(300),
            );
            let limit = budget.limit(Category::H2);
            let gate = budget.shared(|| ReadGate::new(limit - limit / 8));
            tokio::time::timeout(Duration::from_secs(5), async {
                let pooled = pool.client(dial.clone()).await.unwrap();
                let fresh = pool.fresh_client(dial.clone()).await.unwrap();
                let mut stalled = Vec::new();
                for checkout in [&pooled, &fresh] {
                    for _ in 0..12 {
                        let request = Request::get("https://example.test/stall").body(()).unwrap();
                        stalled.push(checkout.client.send_fixed(request, Bytes::new()).await.unwrap());
                    }
                    let expected = stalled.len() * 48 * 1024;
                    while gate.unread() < expected { tokio::task::yield_now().await; }
                    assert_eq!(gate.unread(), expected);
                    assert_eq!(budget.snapshot().by_category[Category::H2 as usize], expected);
                    let request = Request::post("https://example.test/up").body(()).unwrap();
                    let mut short = checkout.client.send_fixed(request, Bytes::from(vec![7; 128 * 1024])).await.unwrap();
                    let mut body = Vec::new();
                    short.read_to_end(&mut body).await.unwrap();
                    assert_eq!(body, b"131072");
                }
                drop(stalled);
                while gate.unread() != 0 { tokio::task::yield_now().await; }
                let request = Request::get("https://example.test/stall").body(()).unwrap();
                let mut partial = pooled.client.send_fixed(request, Bytes::new()).await.unwrap();
                assert_eq!(partial.read_u8().await.unwrap(), 42);
                let request = Request::get("https://example.test/stall").body(()).unwrap();
                let unopened = fresh.client.start_fixed(request, Bytes::new()).await.unwrap();
                while gate.unread() != 96 * 1024 - 1 { tokio::task::yield_now().await; }
                use super::super::read_gate::{Check, STALL_AFTER};
                assert_eq!(gate.check(Instant::now() + STALL_AFTER, Check::Frozen), 96 * 1024 - 1);
                assert_eq!(partial.read_u8().await.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
                assert!(matches!(unopened.open().await, Err(H2Error::RequestBodyReset)));
                drop(partial);
                drop((pooled, fresh));
                assert_eq!(budget.snapshot().used, 0);
                assert!(pool.client(dial.clone()).await.unwrap().was_pooled);
            }).await.expect("stalled H2 downloads blocked a short upload");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_h2_reaps_idle_tls_without_a_new_request_and_keeps_reused_connections() {
        let dial: XhttpDial = Arc::new(|| {
            let (io, peer) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                if let Ok(mut server) = h2::server::handshake(peer).await {
                    while server.accept().await.is_some() {}
                }
            });
            Box::pin(async move { Ok(Box::new(io) as BoxedTransportStream) })
        });
        let budget = Budget::low_memory();
        let pool = H2Pool::new(
            None,
            H2PoolSettings {
                budget: budget.clone(),
                window: H2ReceiveWindow::for_host(crate::MemoryClass::Constrained),
                params_raw: None,
                stream_window_configured: false,
            },
            Arc::new(Instant::now),
            Duration::from_secs(300),
        );
        let first = pool.client(dial.clone()).await.unwrap();
        let fresh = pool.fresh_client(dial.clone()).await.unwrap();
        drop(first);
        tokio::time::advance(Duration::from_secs(2)).await;
        let reused = pool.client(dial.clone()).await.unwrap();
        assert!(reused.was_pooled);
        drop(fresh);
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.connection_activity_counts().await, vec![1]);
        drop(reused);
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert!(pool.connection_activity_counts().await.is_empty());

        budget.set_pressure(true);
        let active = pool.client(dial.clone()).await.unwrap();
        budget.set_pressure(false);
        let idle = pool.fresh_client(dial.clone()).await.unwrap();
        let slots = idle.activity.lifecycle.pool_idle.as_ref().unwrap().slots();
        let capacity = slots.available_permits();
        drop(idle);
        assert_eq!(slots.available_permits(), capacity - 1);
        // A brief pressure signal before the timer's first poll must trim
        // an already idle connection, leaving the active checkout alone.
        budget.set_pressure(true);
        budget.set_pressure(false);
        tokio::task::yield_now().await;
        assert_eq!(pool.connection_activity_counts().await, vec![1]);
        assert_eq!(slots.available_permits(), capacity);
        drop(active);
        for _ in 0..32 {
            let reused = pool.client(dial.clone()).await.unwrap();
            assert!(reused.was_pooled);
            assert_eq!(slots.available_permits(), capacity);
            drop(reused);
            assert_eq!(slots.available_permits(), capacity - 1);
        }
        budget.set_pressure(true);
        let reused = pool.client(dial).await.unwrap();
        assert!(reused.was_pooled);
        budget.set_pressure(false);
        drop(reused);
        tokio::task::yield_now().await;
        assert_eq!(pool.connection_activity_counts().await, vec![0]);
        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert!(pool.connection_activity_counts().await.is_empty());
        assert_eq!(slots.available_permits(), capacity);
    }

    #[tokio::test]
    async fn strict_max_concurrent_requests_waits_instead_of_dialing_again() {
        let dials = Arc::new(AtomicUsize::new(0));
        let dial: XhttpDial = {
            let dials = Arc::clone(&dials);
            Arc::new(move || {
                dials.fetch_add(1, Ordering::AcqRel);
                let (client, server_io) = tokio::io::duplex(1024 * 1024);
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    builder.max_concurrent_streams(1);
                    let Ok(mut connection) = builder.handshake::<_, Bytes>(server_io).await else {
                        return;
                    };
                    while connection.accept().await.is_some() {}
                });
                Box::pin(async move { Ok(Box::new(client) as BoxedTransportStream) })
            })
        };
        let pool = H2Pool::new(
            Some(Duration::from_secs(45)),
            H2PoolSettings {
                budget: Budget::current(),
                window: H2ReceiveWindow::Fixed(4 << 20),
                params_raw: Some(r#"{"StrictMaxConcurrentRequests": true}"#.to_owned()),
                stream_window_configured: false,
            },
            Arc::new(Instant::now),
            Duration::from_secs(300),
        );
        let first = tokio::time::timeout(Duration::from_secs(3), pool.client(Arc::clone(&dial)))
            .await
            .expect("first H2 checkout")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while first.client.current_max_send_streams() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("server SETTINGS stream limit");

        let mut second = Box::pin(pool.client(Arc::clone(&dial)));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err(),
            "strict mode must wait for the existing connection"
        );
        assert_eq!(dials.load(Ordering::Acquire), 1);

        drop(first);
        let _second = tokio::time::timeout(Duration::from_secs(3), second)
            .await
            .expect("released slot wakes the strict waiter")
            .unwrap();
        assert_eq!(dials.load(Ordering::Acquire), 1);
    }
}
