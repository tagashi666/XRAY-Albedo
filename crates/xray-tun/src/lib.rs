use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex as StdMutex;

use bytes::Bytes;
use thiserror::Error;
use tokio::sync::{mpsc, Mutex, Notify};

const TCP_SLOW_FLOW_EVENT_CAPACITY: usize = 64;
const TCP_FLOW_SUMMARY_EVENT_CAPACITY: usize = 64;
const TCP_REMOTE_WRITE_SLOW_EVENT_CAPACITY: usize = 64;
const TCP_OPEN_ERROR_EVENT_CAPACITY: usize = 64;
const UDP_SLOW_FLOW_EVENT_CAPACITY: usize = 64;
const UDP_RESPONSE_GAP_EVENT_CAPACITY: usize = 64;
const UDP_QUIC_BLOCKED_EVENT_CAPACITY: usize = 256;
/// Bytes each queue slot may hold on average. A queue of `depth` packets
/// holds at most `depth × 1500` bytes, as it did before the MTU could grow
/// beyond 1500, so a jumbo MTU does not multiply its worst-case memory; at an
/// MTU of 1500 or less the packet count binds first and nothing changes.
const QUEUE_BYTES_PER_SLOT: usize = 1500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunConfig {
    pub mtu: usize,
    /// Queue depths of zero are treated as a minimum capacity of one packet.
    pub queue_depth: usize,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TunError {
    #[error("packet length {len} exceeds mtu {mtu}")]
    PacketTooLarge { len: usize, mtu: usize },
    #[error("tun queue is full")]
    QueueFull,
    #[error("tun queue is closed")]
    QueueClosed,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunStats {
    pub inbound_packets: u64,
    pub outbound_packets: u64,
    pub dropped_packets: u64,
    pub inbound_dropped_packets: u64,
    pub outbound_dropped_packets: u64,
    pub tcp_stack_to_remote_bytes: u64,
    pub tcp_remote_written_bytes: u64,
    pub tcp_remote_read_bytes: u64,
    pub tcp_backpressure_events: u64,
    pub tcp_stack_to_remote_backpressure_events: u64,
    pub tcp_remote_to_stack_backpressure_events: u64,
    pub tcp_remote_write_batches: u64,
    pub tcp_remote_write_batch_messages: u64,
    pub tcp_remote_write_batch_max_messages: u64,
    pub tcp_remote_write_batch_max_bytes: u64,
    pub tcp_remote_write_wait_events: u64,
    pub tcp_remote_write_wait_ms_total: u64,
    pub tcp_remote_write_wait_ms_max: u64,
    pub tcp_remote_flush_wait_events: u64,
    pub tcp_remote_flush_wait_ms_total: u64,
    pub tcp_remote_flush_wait_ms_max: u64,
    pub tcp_pending_remote_bytes: u64,
    pub tcp_pending_remote_flows: u64,
    pub tcp_pending_remote_max_bytes: u64,
    pub tcp_pending_upload_bytes: u64,
    pub tcp_pending_upload_max_bytes: u64,
    pub tcp_pending_total_bytes: u64,
    pub tcp_remote_buffer_limit_bytes: u64,
    pub tcp_buffer_hard_limit_bytes: u64,
    pub tcp_remote_buffer_pressure_active: bool,
    pub tcp_remote_write_errors: u64,
    pub tcp_remote_closed_events: u64,
    pub tcp_remote_read_errors: u64,
    pub tcp_open_errors: u64,
    pub tcp_open_events: u64,
    pub tcp_open_duration_ms_total: u64,
    pub tcp_open_duration_ms_max: u64,
    pub tcp_first_byte_events: u64,
    pub tcp_first_byte_duration_ms_total: u64,
    pub tcp_first_byte_duration_ms_max: u64,
    pub tcp443_open_events: u64,
    pub tcp443_open_duration_ms_total: u64,
    pub tcp443_open_duration_ms_max: u64,
    pub tcp443_first_byte_events: u64,
    pub tcp443_first_byte_duration_ms_total: u64,
    pub tcp443_first_byte_duration_ms_max: u64,
    pub active_tcp_flows: u64,
    pub active_udp_flows: u64,
    pub udp_flow_limit: u64,
    pub udp_budget_drops: u64,
    /// UDP flows evicted to make room for new ones. A destination joined to
    /// a full-cone leg, which shares the leg's socket or session, counts as
    /// one.
    pub udp_evicted_flows: u64,
    pub udp_channel_dropped_packets: u64,
    pub udp_remote_open_events: u64,
    pub udp_remote_udp443_open_events: u64,
    pub udp_remote_written_bytes: u64,
    pub udp_remote_read_bytes: u64,
    pub udp_open_errors: u64,
    pub udp_vision_udp443_rejections: u64,
    pub udp_remote_write_errors: u64,
    pub udp_remote_read_errors: u64,
    pub udp_remote_closed_events: u64,
    pub udp_quic_blocked_packets: u64,
    pub inbound_queue_depth: u64,
    pub outbound_queue_depth: u64,
    pub inbound_queue_max_packets: u64,
    pub outbound_queue_max_packets: u64,
    pub tun_fd_write_batches: u64,
    pub tun_fd_write_batch_packets: u64,
    pub tun_fd_write_batch_max_packets: u64,
    pub tun_fd_read_loop_exits: u64,
    pub tun_fd_write_loop_exits: u64,
    pub tun_fd_transient_io_errors: u64,
    /// UDP datagrams larger than the outbound path admits, dropped one by
    /// one with an ICMP "packet too big" back to the host; the flow stays up.
    pub udp_oversize_datagrams: u64,
    /// Turns of the TUN runtime loop: one per wakeup of the task that owns the
    /// packet stack. The path counters from here on are always on, start at
    /// zero with the endpoint and wrap modulo 2^64, so the difference of two
    /// snapshots, taken with `wrapping_sub`, is the count in between.
    pub tun_loop_turns: u64,
    /// Passes of the packet stack over its sockets: each `Interface::poll`,
    /// and each ingress-plus-egress drive of the runtime loop.
    pub tun_stack_polls: u64,
    /// `read` calls the fd-backed pump made on the TUN descriptor.
    pub tun_fd_read_calls: u64,
    /// Those of them that returned no packet because none was ready (`EAGAIN`).
    pub tun_fd_read_would_block: u64,
    /// `write`/`writev` calls the fd-backed pump made on the TUN descriptor,
    /// including those that returned `EAGAIN`.
    pub tun_fd_write_calls: u64,
    pub tcp_listeners: u64,
    pub tcp_opening: u64,
    pub tcp_established: u64,
    pub tcp_closing: u64,
    pub tcp_waiting: u64,
    pub tcp_flow_limit: u64,
    pub tcp_open_limit: u64,
    pub tcp_rejected_flow_limit: u64,
    pub tcp_rejected_open_limit: u64,
    pub tcp_rejected_memory: u64,
    pub tcp_dial_errors: u64,
    pub tcp_dial_timeouts: u64,
    pub tcp_queue_timeouts: u64,
    pub tcp_handshake_timeouts: u64,
    pub inbound_queued_bytes: u64,
    pub outbound_queued_bytes: u64,
    pub udp_queued_bytes: u64,
    pub mobile_budget_used_bytes: u64,
    pub mobile_budget_peak_bytes: u64,
    pub mobile_budget_limit_bytes: u64,
    pub mobile_budget_pressure: u64,
    pub mobile_budget_denied: u64,
    pub tun_tcp_budget_bytes: u64,
    pub tun_udp_budget_bytes: u64,
    pub tun_packet_budget_bytes: u64,
    pub xhttp_upload_budget_bytes: u64,
    pub h2_budget_bytes: u64,
    pub h3_budget_bytes: u64,
    pub kcp_tx_budget_bytes: u64,
    pub kcp_rx_budget_bytes: u64,
    pub hy2_budget_bytes: u64,
    pub hy2_udp_budget_bytes: u64,
    pub grpc_budget_bytes: u64,
}

/// Counters with one writing task each, kept on their own cache line (128
/// bytes on Apple silicon) so that task's adds do not contend with others.
#[repr(align(128))]
#[derive(Default)]
struct PathCounterLine([AtomicU64; 2]);

impl PathCounterLine {
    fn add(&self, index: usize, count: u64) {
        if count > 0 {
            self.0[index].fetch_add(count, Ordering::Relaxed);
        }
    }

    fn get(&self, index: usize) -> u64 {
        self.0[index].load(Ordering::Relaxed)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunTcpBufferState {
    pub remote_bytes: usize,
    pub remote_flows: usize,
    pub remote_max_bytes: usize,
    pub upload_bytes: usize,
    pub upload_max_bytes: usize,
    pub total_bytes: usize,
    pub per_flow_limit_bytes: usize,
    pub hard_limit_bytes: usize,
    pub pressure_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunTcpSlowFlowKind {
    Open,
    FirstByte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpSlowFlowEvent {
    pub kind: TunTcpSlowFlowKind,
    pub target: String,
    pub open_duration_ms: u64,
    pub first_byte_duration_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpFlowSummaryEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub closed: bool,
    pub duration_ms: u64,
    pub open_duration_ms: u64,
    pub first_byte_duration_ms: u64,
    pub remote_read_bytes: u64,
    pub ms_to_64kib: u64,
    pub ms_to_128kib: u64,
    pub ms_to_256kib: u64,
    pub ms_to_512kib: u64,
    pub ms_to_1mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpRemoteWriteSlowEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub duration_ms: u64,
    pub bytes: u64,
    pub messages: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunTcpOpenErrorEvent {
    pub target: String,
    pub outbound_tag: Option<String>,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpSlowFlowEvent {
    pub target: String,
    pub first_response_duration_ms: u64,
    pub written_bytes: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpResponseGapEvent {
    pub target: String,
    pub response_gap_duration_ms: u64,
    pub written_bytes: u64,
    pub read_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunUdpQuicBlockedEvent {
    pub target: String,
    pub bytes: u64,
}

/// Optional shared accounting supplied by the Core. The charge follows the
/// packet until its last slice is released, even after it leaves the queue.
pub trait TunPacketBudget: Send + Sync {
    fn track(&self, packet: Bytes) -> Result<Bytes, Bytes>;
    fn direction_limit(&self) -> usize;
    fn snapshot(&self, stats: &mut TunStats);
}

#[derive(Clone, Copy, Debug)]
pub enum TcpRefusal {
    FlowLimit,
    OpenLimit,
    Memory,
    DialError,
    DialTimeout,
    QueueTimeout,
    HandshakeTimeout,
}

#[derive(Default, Debug)]
pub struct TcpOccupancy {
    pub listeners: usize,
    pub opening: usize,
    pub established: usize,
    pub closing: usize,
    pub waiting: usize,
    pub flow_limit: usize,
    pub open_limit: usize,
    pub udp_queued_bytes: usize,
}

pub struct TunEndpoint {
    budget: std::sync::OnceLock<Box<dyn TunPacketBudget>>,
    tcp_listeners: AtomicU64,
    tcp_opening: AtomicU64,
    tcp_established: AtomicU64,
    tcp_closing: AtomicU64,
    tcp_waiting: AtomicU64,
    tcp_flow_limit: AtomicU64,
    tcp_open_limit: AtomicU64,
    tcp_rejected_flow_limit: AtomicU64,
    tcp_rejected_open_limit: AtomicU64,
    tcp_rejected_memory: AtomicU64,
    tcp_dial_errors: AtomicU64,
    tcp_dial_timeouts: AtomicU64,
    tcp_queue_timeouts: AtomicU64,
    tcp_handshake_timeouts: AtomicU64,
    udp_queued_bytes: AtomicU64,
    config: TunConfig,
    inbound_tx: mpsc::Sender<Bytes>,
    inbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    outbound_tx: mpsc::Sender<Bytes>,
    outbound_rx: Mutex<mpsc::Receiver<Bytes>>,
    inbound_queued_bytes: AtomicUsize,
    outbound_queued_bytes: AtomicUsize,
    inbound_queue_depth: usize,
    outbound_queue_depth: usize,
    inbound_packets: AtomicU64,
    outbound_packets: AtomicU64,
    dropped_packets: AtomicU64,
    inbound_dropped_packets: AtomicU64,
    outbound_dropped_packets: AtomicU64,
    inbound_queue_max_packets: AtomicU64,
    outbound_queue_max_packets: AtomicU64,
    tun_fd_write_batches: AtomicU64,
    tun_fd_write_batch_packets: AtomicU64,
    tun_fd_write_batch_max_packets: AtomicU64,
    tun_fd_read_loop_exits: AtomicU64,
    tun_fd_write_loop_exits: AtomicU64,
    tun_fd_transient_io_errors: AtomicU64,
    udp_oversize_datagrams: AtomicU64,
    /// Loop turns and stack polls; fd reads and reads that would block; fd
    /// write calls. Each task adds its own counts once per turn.
    loop_counts: PathCounterLine,
    fd_read_counts: PathCounterLine,
    fd_write_counts: PathCounterLine,
    tcp_stack_to_remote_bytes: AtomicU64,
    tcp_remote_written_bytes: AtomicU64,
    tcp_remote_read_bytes: AtomicU64,
    tcp_backpressure_events: AtomicU64,
    tcp_stack_to_remote_backpressure_events: AtomicU64,
    tcp_remote_to_stack_backpressure_events: AtomicU64,
    tcp_remote_write_batches: AtomicU64,
    tcp_remote_write_batch_messages: AtomicU64,
    tcp_remote_write_batch_max_messages: AtomicU64,
    tcp_remote_write_batch_max_bytes: AtomicU64,
    tcp_remote_write_wait_events: AtomicU64,
    tcp_remote_write_wait_ms_total: AtomicU64,
    tcp_remote_write_wait_ms_max: AtomicU64,
    tcp_remote_flush_wait_events: AtomicU64,
    tcp_remote_flush_wait_ms_total: AtomicU64,
    tcp_remote_flush_wait_ms_max: AtomicU64,
    tcp_pending_remote_bytes: AtomicU64,
    tcp_pending_remote_flows: AtomicU64,
    tcp_pending_remote_max_bytes: AtomicU64,
    tcp_pending_upload_bytes: AtomicU64,
    tcp_pending_upload_max_bytes: AtomicU64,
    tcp_pending_total_bytes: AtomicU64,
    tcp_remote_buffer_limit_bytes: AtomicU64,
    tcp_buffer_hard_limit_bytes: AtomicU64,
    tcp_remote_buffer_pressure_active: AtomicBool,
    tcp_remote_write_errors: AtomicU64,
    tcp_remote_closed_events: AtomicU64,
    tcp_remote_read_errors: AtomicU64,
    tcp_open_errors: AtomicU64,
    tcp_open_events: AtomicU64,
    tcp_open_duration_ms_total: AtomicU64,
    tcp_open_duration_ms_max: AtomicU64,
    tcp_first_byte_events: AtomicU64,
    tcp_first_byte_duration_ms_total: AtomicU64,
    tcp_first_byte_duration_ms_max: AtomicU64,
    tcp443_open_events: AtomicU64,
    tcp443_open_duration_ms_total: AtomicU64,
    tcp443_open_duration_ms_max: AtomicU64,
    tcp443_first_byte_events: AtomicU64,
    tcp443_first_byte_duration_ms_total: AtomicU64,
    tcp443_first_byte_duration_ms_max: AtomicU64,
    active_tcp_flows: AtomicU64,
    active_udp_flows: AtomicU64,
    udp_flow_limit: AtomicU64,
    udp_budget_drops: AtomicU64,
    udp_evicted_flows: AtomicU64,
    udp_channel_dropped_packets: AtomicU64,
    udp_remote_open_events: AtomicU64,
    udp_remote_udp443_open_events: AtomicU64,
    udp_remote_written_bytes: AtomicU64,
    udp_remote_read_bytes: AtomicU64,
    udp_open_errors: AtomicU64,
    udp_vision_udp443_rejections: AtomicU64,
    udp_remote_write_errors: AtomicU64,
    udp_remote_read_errors: AtomicU64,
    udp_remote_closed_events: AtomicU64,
    udp_quic_blocked_packets: AtomicU64,
    tcp_slow_flow_events: StdMutex<VecDeque<TunTcpSlowFlowEvent>>,
    tcp_flow_summary_events: StdMutex<VecDeque<TunTcpFlowSummaryEvent>>,
    tcp_remote_write_slow_events: StdMutex<VecDeque<TunTcpRemoteWriteSlowEvent>>,
    tcp_open_error_events: StdMutex<VecDeque<TunTcpOpenErrorEvent>>,
    udp_slow_flow_events: StdMutex<VecDeque<TunUdpSlowFlowEvent>>,
    udp_response_gap_events: StdMutex<VecDeque<TunUdpResponseGapEvent>>,
    udp_quic_blocked_events: StdMutex<VecDeque<TunUdpQuicBlockedEvent>>,
    closed: AtomicBool,
    closed_notify: Notify,
    /// Producers waiting in `push_inbound_waiting` for the inbound queue to
    /// have room, and the notification a dequeue sends them.
    inbound_waiters: AtomicUsize,
    inbound_space: Notify,
}

/// Why a packet was not queued; a full queue hands the packet back.
enum Refused {
    Full(Bytes),
    Other(TunError),
}

/// Counts one producer in `inbound_waiters` for as long as it lives, so a
/// waiting push that is dropped (cancelled) leaves no waiter behind.
struct InboundWaiter<'a>(&'a AtomicUsize);

impl<'a> InboundWaiter<'a> {
    fn register(waiters: &'a AtomicUsize) -> Self {
        waiters.fetch_add(1, Ordering::SeqCst);
        Self(waiters)
    }
}

impl Drop for InboundWaiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl TunEndpoint {
    pub fn new(config: TunConfig) -> Self {
        let queue_depth = config.queue_depth.max(1);
        Self::new_with_queue_depths(config, queue_depth, queue_depth)
    }

    pub fn new_with_queue_depths(
        config: TunConfig,
        inbound_queue_depth: usize,
        outbound_queue_depth: usize,
    ) -> Self {
        let inbound_queue_depth = inbound_queue_depth.max(1);
        let outbound_queue_depth = outbound_queue_depth.max(1);
        let (inbound_tx, inbound_rx) = mpsc::channel(inbound_queue_depth);
        let (outbound_tx, outbound_rx) = mpsc::channel(outbound_queue_depth);

        Self {
            config,
            budget: std::sync::OnceLock::new(),
            tcp_listeners: AtomicU64::new(0),
            tcp_opening: AtomicU64::new(0),
            tcp_established: AtomicU64::new(0),
            tcp_closing: AtomicU64::new(0),
            tcp_waiting: AtomicU64::new(0),
            tcp_flow_limit: AtomicU64::new(0),
            tcp_open_limit: AtomicU64::new(0),
            tcp_rejected_flow_limit: AtomicU64::new(0),
            tcp_rejected_open_limit: AtomicU64::new(0),
            tcp_rejected_memory: AtomicU64::new(0),
            tcp_dial_errors: AtomicU64::new(0),
            tcp_dial_timeouts: AtomicU64::new(0),
            tcp_queue_timeouts: AtomicU64::new(0),
            tcp_handshake_timeouts: AtomicU64::new(0),
            udp_queued_bytes: AtomicU64::new(0),
            inbound_tx,
            inbound_rx: Mutex::new(inbound_rx),
            outbound_tx,
            outbound_rx: Mutex::new(outbound_rx),
            inbound_queued_bytes: AtomicUsize::new(0),
            outbound_queued_bytes: AtomicUsize::new(0),
            inbound_queue_depth,
            outbound_queue_depth,
            inbound_packets: AtomicU64::new(0),
            outbound_packets: AtomicU64::new(0),
            dropped_packets: AtomicU64::new(0),
            inbound_dropped_packets: AtomicU64::new(0),
            outbound_dropped_packets: AtomicU64::new(0),
            inbound_queue_max_packets: AtomicU64::new(0),
            outbound_queue_max_packets: AtomicU64::new(0),
            tun_fd_write_batches: AtomicU64::new(0),
            tun_fd_write_batch_packets: AtomicU64::new(0),
            tun_fd_write_batch_max_packets: AtomicU64::new(0),
            tun_fd_read_loop_exits: AtomicU64::new(0),
            tun_fd_write_loop_exits: AtomicU64::new(0),
            tun_fd_transient_io_errors: AtomicU64::new(0),
            udp_oversize_datagrams: AtomicU64::new(0),
            loop_counts: PathCounterLine::default(),
            fd_read_counts: PathCounterLine::default(),
            fd_write_counts: PathCounterLine::default(),
            tcp_stack_to_remote_bytes: AtomicU64::new(0),
            tcp_remote_written_bytes: AtomicU64::new(0),
            tcp_remote_read_bytes: AtomicU64::new(0),
            tcp_backpressure_events: AtomicU64::new(0),
            tcp_stack_to_remote_backpressure_events: AtomicU64::new(0),
            tcp_remote_to_stack_backpressure_events: AtomicU64::new(0),
            tcp_remote_write_batches: AtomicU64::new(0),
            tcp_remote_write_batch_messages: AtomicU64::new(0),
            tcp_remote_write_batch_max_messages: AtomicU64::new(0),
            tcp_remote_write_batch_max_bytes: AtomicU64::new(0),
            tcp_remote_write_wait_events: AtomicU64::new(0),
            tcp_remote_write_wait_ms_total: AtomicU64::new(0),
            tcp_remote_write_wait_ms_max: AtomicU64::new(0),
            tcp_remote_flush_wait_events: AtomicU64::new(0),
            tcp_remote_flush_wait_ms_total: AtomicU64::new(0),
            tcp_remote_flush_wait_ms_max: AtomicU64::new(0),
            tcp_pending_remote_bytes: AtomicU64::new(0),
            tcp_pending_remote_flows: AtomicU64::new(0),
            tcp_pending_remote_max_bytes: AtomicU64::new(0),
            tcp_pending_upload_bytes: AtomicU64::new(0),
            tcp_pending_upload_max_bytes: AtomicU64::new(0),
            tcp_pending_total_bytes: AtomicU64::new(0),
            tcp_remote_buffer_limit_bytes: AtomicU64::new(0),
            tcp_buffer_hard_limit_bytes: AtomicU64::new(0),
            tcp_remote_buffer_pressure_active: AtomicBool::new(false),
            tcp_remote_write_errors: AtomicU64::new(0),
            tcp_remote_closed_events: AtomicU64::new(0),
            tcp_remote_read_errors: AtomicU64::new(0),
            tcp_open_errors: AtomicU64::new(0),
            tcp_open_events: AtomicU64::new(0),
            tcp_open_duration_ms_total: AtomicU64::new(0),
            tcp_open_duration_ms_max: AtomicU64::new(0),
            tcp_first_byte_events: AtomicU64::new(0),
            tcp_first_byte_duration_ms_total: AtomicU64::new(0),
            tcp_first_byte_duration_ms_max: AtomicU64::new(0),
            tcp443_open_events: AtomicU64::new(0),
            tcp443_open_duration_ms_total: AtomicU64::new(0),
            tcp443_open_duration_ms_max: AtomicU64::new(0),
            tcp443_first_byte_events: AtomicU64::new(0),
            tcp443_first_byte_duration_ms_total: AtomicU64::new(0),
            tcp443_first_byte_duration_ms_max: AtomicU64::new(0),
            active_tcp_flows: AtomicU64::new(0),
            active_udp_flows: AtomicU64::new(0),
            udp_flow_limit: AtomicU64::new(0),
            udp_budget_drops: AtomicU64::new(0),
            udp_evicted_flows: AtomicU64::new(0),
            udp_channel_dropped_packets: AtomicU64::new(0),
            udp_remote_open_events: AtomicU64::new(0),
            udp_remote_udp443_open_events: AtomicU64::new(0),
            udp_remote_written_bytes: AtomicU64::new(0),
            udp_remote_read_bytes: AtomicU64::new(0),
            udp_open_errors: AtomicU64::new(0),
            udp_vision_udp443_rejections: AtomicU64::new(0),
            udp_remote_write_errors: AtomicU64::new(0),
            udp_remote_read_errors: AtomicU64::new(0),
            udp_remote_closed_events: AtomicU64::new(0),
            udp_quic_blocked_packets: AtomicU64::new(0),
            tcp_slow_flow_events: StdMutex::new(VecDeque::new()),
            tcp_flow_summary_events: StdMutex::new(VecDeque::new()),
            tcp_remote_write_slow_events: StdMutex::new(VecDeque::new()),
            tcp_open_error_events: StdMutex::new(VecDeque::new()),
            udp_slow_flow_events: StdMutex::new(VecDeque::new()),
            udp_response_gap_events: StdMutex::new(VecDeque::new()),
            udp_quic_blocked_events: StdMutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            closed_notify: Notify::new(),
            inbound_waiters: AtomicUsize::new(0),
            inbound_space: Notify::new(),
        }
    }

    /// Install before publishing this endpoint to packet producers.
    pub fn set_packet_budget(&self, budget: Box<dyn TunPacketBudget>) {
        assert!(
            self.budget.set(budget).is_ok(),
            "TUN budget already installed"
        );
    }

    pub fn record_tcp_occupancy(&self, current: TcpOccupancy) {
        self.tcp_listeners
            .store(current.listeners as u64, Ordering::Relaxed);
        self.tcp_opening
            .store(current.opening as u64, Ordering::Relaxed);
        self.tcp_established
            .store(current.established as u64, Ordering::Relaxed);
        self.tcp_closing
            .store(current.closing as u64, Ordering::Relaxed);
        self.tcp_waiting
            .store(current.waiting as u64, Ordering::Relaxed);
        self.tcp_flow_limit
            .store(current.flow_limit as u64, Ordering::Relaxed);
        self.tcp_open_limit
            .store(current.open_limit as u64, Ordering::Relaxed);
        self.udp_queued_bytes
            .store(current.udp_queued_bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_refusal(&self, reason: TcpRefusal) {
        let counter = match reason {
            TcpRefusal::FlowLimit => &self.tcp_rejected_flow_limit,
            TcpRefusal::OpenLimit => &self.tcp_rejected_open_limit,
            TcpRefusal::Memory => &self.tcp_rejected_memory,
            TcpRefusal::DialError => &self.tcp_dial_errors,
            TcpRefusal::DialTimeout => &self.tcp_dial_timeouts,
            TcpRefusal::QueueTimeout => &self.tcp_queue_timeouts,
            TcpRefusal::HandshakeTimeout => &self.tcp_handshake_timeouts,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn push_inbound(&self, packet: Bytes) -> Result<(), TunError> {
        self.push_packet(packet, Direction::Inbound).await
    }

    /// Like [`push_inbound`](Self::push_inbound), but a full inbound queue,
    /// by bytes or by packets, makes it wait for room instead of dropping the
    /// packet: for a producer that can leave further packets where they are,
    /// as the fd pump leaves them in the kernel's TUN queue. A packet longer
    /// than the MTU is still dropped and counted; a closed queue returns
    /// `QueueClosed`. Dropping the future while it waits is safe.
    pub async fn push_inbound_waiting(&self, packet: Bytes) -> Result<(), TunError> {
        let mut packet = match self.try_enqueue(packet, Direction::Inbound, false) {
            Ok(()) => return self.accepted(Direction::Inbound).await,
            Err(Refused::Other(error)) => return Err(error),
            Err(Refused::Full(packet)) => packet,
        };
        let _waiter = InboundWaiter::register(&self.inbound_waiters);
        loop {
            // Armed before the retry, so room made between the retry and the
            // wait still wakes it.
            let space = self.inbound_space.notified();
            let closed = self.closed_notify.notified();
            tokio::pin!(space, closed);
            space.as_mut().enable();
            closed.as_mut().enable();
            packet = match self.try_enqueue(packet, Direction::Inbound, false) {
                Ok(()) => return self.accepted(Direction::Inbound).await,
                Err(Refused::Other(error)) => return Err(error),
                Err(Refused::Full(packet)) => packet,
            };
            tokio::select! {
                () = space => {}
                () = closed => {}
                // The shared budget may free room outside this queue.
                () = tokio::time::sleep(std::time::Duration::from_millis(25)), if self.budget.get().is_some() => {}
            }
        }
    }

    pub async fn poll_inbound(&self) -> Result<Bytes, TunError> {
        self.poll_packet(Direction::Inbound).await
    }

    pub async fn try_poll_inbound(&self) -> Result<Option<Bytes>, TunError> {
        self.try_poll_packet(Direction::Inbound).await
    }

    /// Append a bounded burst without waiting. Release the queue bytes and
    /// wake a blocked fd pump once per burst, before processing any packet.
    /// A closed channel still yields all packets preceding disconnection.
    pub fn try_drain_inbound(
        &self,
        out: &mut VecDeque<Bytes>,
        limit: usize,
    ) -> Result<(), TunError> {
        let Ok(mut rx) = self.inbound_rx.try_lock() else {
            return Ok(());
        };
        if self.closed.load(Ordering::Acquire) {
            rx.close();
        }
        let initial = out.len();
        let mut bytes = 0;
        for i in 0..limit {
            match rx.try_recv() {
                Ok(packet) => {
                    bytes += packet.len();
                    out.push_back(packet);
                }
                Err(mpsc::error::TryRecvError::Disconnected) if i == 0 => {
                    return Err(TunError::QueueClosed)
                }
                Err(_) => break,
            }
        }
        if out.len() != initial {
            self.inbound_queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
            if self.inbound_waiters.load(Ordering::Relaxed) != 0 {
                self.inbound_space.notify_waiters();
            }
        }
        Ok(())
    }

    pub async fn push_outbound(&self, packet: Bytes) -> Result<(), TunError> {
        self.push_packet(packet, Direction::Outbound).await
    }

    /// The stack already charged the outgoing packet at construction time.
    /// A failed enqueue leaves its caller's clone and charge in the stack.
    pub async fn push_accounted_outbound(&self, packet: Bytes) -> Result<(), TunError> {
        match self.try_transfer_outbound(packet)? {
            Some(_) => Err(TunError::QueueFull),
            None => Ok(()),
        }
    }

    /// Transfer an already charged stack packet without cloning its owner.
    /// On backpressure the caller gets the same packet back for retry.
    pub fn try_transfer_outbound(&self, packet: Bytes) -> Result<Option<Bytes>, TunError> {
        match self.try_enqueue(packet, Direction::Outbound, true) {
            Ok(()) => Ok(None),
            Err(Refused::Full(packet)) => Ok(Some(packet)),
            Err(Refused::Other(error)) => Err(error),
        }
    }

    /// Move a ready prefix of an already accounted stack burst. A zero
    /// result leaves the front packet for the normal single-packet path,
    /// including oversize handling or contention with a second producer.
    /// No await or caller code runs between acquiring permits and sending.
    pub fn try_transfer_outbound_batch(
        &self,
        packets: &mut VecDeque<Bytes>,
    ) -> Result<usize, TunError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TunError::QueueClosed);
        }
        let slots = self.outbound_tx.capacity().min(packets.len()).min(64);
        if slots < 2 {
            return Ok(0);
        }
        let limit = self.queue_byte_limit(self.outbound_queue_depth);
        let available = limit.saturating_sub(self.outbound_queued_bytes.load(Ordering::Acquire));
        let mut bytes = 0;
        let mut count = 0;
        for packet in packets.iter().take(slots) {
            if packet.len() > self.config.mtu || packet.len() > available - bytes {
                break;
            }
            count += 1;
            bytes += packet.len();
        }
        if count < 2 {
            return Ok(0);
        }
        let permits = match self.outbound_tx.try_reserve_many(count) {
            Ok(permits) => permits,
            Err(mpsc::error::TrySendError::Full(())) => return Ok(0),
            Err(mpsc::error::TrySendError::Closed(())) => return Err(TunError::QueueClosed),
        };
        if self
            .outbound_queued_bytes
            .fetch_add(bytes, Ordering::AcqRel)
            > limit - bytes
        {
            self.outbound_queued_bytes
                .fetch_sub(bytes, Ordering::AcqRel);
            return Ok(0);
        }
        if self.closed.load(Ordering::Acquire) {
            self.outbound_queued_bytes
                .fetch_sub(bytes, Ordering::AcqRel);
            return Err(TunError::QueueClosed);
        }
        // The entire prefix was accepted. Publish it before waking a
        // consumer. Closing the receiver waits for outstanding permits.
        self.outbound_packets
            .fetch_add(count as u64, Ordering::Relaxed);
        self.record_queue_occupancy(Direction::Outbound);
        for (permit, packet) in permits.zip(packets.drain(..count)) {
            permit.send(packet);
        }
        Ok(count)
    }

    pub async fn poll_outbound(&self) -> Result<Bytes, TunError> {
        self.poll_packet(Direction::Outbound).await
    }

    pub async fn try_poll_outbound(&self) -> Result<Option<Bytes>, TunError> {
        self.try_poll_packet(Direction::Outbound).await
    }

    pub fn mtu(&self) -> usize {
        self.config.mtu
    }

    /// Waits for at least one outbound packet (or queue close), then drains up
    /// to `max_packets` without further waiting. Holding the receiver lock for
    /// the whole batch keeps per-packet locking off the host packet pump path.
    pub async fn poll_outbound_batch(&self, max_packets: usize) -> Result<Vec<Bytes>, TunError> {
        let mut packets = Vec::with_capacity(max_packets.min(64));
        self.poll_outbound_batch_into(max_packets, &mut packets)
            .await?;
        Ok(packets)
    }

    /// Reuses `packets` while waiting for and draining an outbound batch under
    /// one receiver lock. The vector is cleared before it is filled.
    pub async fn poll_outbound_batch_into(
        &self,
        max_packets: usize,
        packets: &mut Vec<Bytes>,
    ) -> Result<(), TunError> {
        let max_packets = max_packets.max(1);
        packets.clear();
        if packets.capacity() < max_packets.min(64) {
            packets.reserve(max_packets.min(64));
        }
        let mut rx = self.outbound_rx.lock().await;

        loop {
            let closed = self.closed_notify.notified();

            if self.closed.load(Ordering::Acquire) {
                // Drain all accepted packets, including any outstanding
                // sender permits, before reporting permanent closure.
                rx.close();
            }

            tokio::select! {
                count = rx.recv_many(packets, max_packets) => {
                    if count == 0 {
                        return Err(TunError::QueueClosed);
                    }
                    let bytes = packets.iter().map(Bytes::len).sum();
                    self.outbound_queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
                    return Ok(());
                }
                () = closed => {}
            }
        }
    }

    pub async fn stats(&self) -> TunStats {
        let mut stats = TunStats {
            inbound_packets: self.inbound_packets.load(Ordering::Relaxed),
            outbound_packets: self.outbound_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
            inbound_dropped_packets: self.inbound_dropped_packets.load(Ordering::Relaxed),
            outbound_dropped_packets: self.outbound_dropped_packets.load(Ordering::Relaxed),
            tcp_stack_to_remote_bytes: self.tcp_stack_to_remote_bytes.load(Ordering::Relaxed),
            tcp_remote_written_bytes: self.tcp_remote_written_bytes.load(Ordering::Relaxed),
            tcp_remote_read_bytes: self.tcp_remote_read_bytes.load(Ordering::Relaxed),
            tcp_backpressure_events: self.tcp_backpressure_events.load(Ordering::Relaxed),
            tcp_stack_to_remote_backpressure_events: self
                .tcp_stack_to_remote_backpressure_events
                .load(Ordering::Relaxed),
            tcp_remote_to_stack_backpressure_events: self
                .tcp_remote_to_stack_backpressure_events
                .load(Ordering::Relaxed),
            tcp_remote_write_batches: self.tcp_remote_write_batches.load(Ordering::Relaxed),
            tcp_remote_write_batch_messages: self
                .tcp_remote_write_batch_messages
                .load(Ordering::Relaxed),
            tcp_remote_write_batch_max_messages: self
                .tcp_remote_write_batch_max_messages
                .load(Ordering::Relaxed),
            tcp_remote_write_batch_max_bytes: self
                .tcp_remote_write_batch_max_bytes
                .load(Ordering::Relaxed),
            tcp_remote_write_wait_events: self.tcp_remote_write_wait_events.load(Ordering::Relaxed),
            tcp_remote_write_wait_ms_total: self
                .tcp_remote_write_wait_ms_total
                .load(Ordering::Relaxed),
            tcp_remote_write_wait_ms_max: self.tcp_remote_write_wait_ms_max.load(Ordering::Relaxed),
            tcp_remote_flush_wait_events: self.tcp_remote_flush_wait_events.load(Ordering::Relaxed),
            tcp_remote_flush_wait_ms_total: self
                .tcp_remote_flush_wait_ms_total
                .load(Ordering::Relaxed),
            tcp_remote_flush_wait_ms_max: self.tcp_remote_flush_wait_ms_max.load(Ordering::Relaxed),
            tcp_pending_remote_bytes: self.tcp_pending_remote_bytes.load(Ordering::Relaxed),
            tcp_pending_remote_flows: self.tcp_pending_remote_flows.load(Ordering::Relaxed),
            tcp_pending_remote_max_bytes: self.tcp_pending_remote_max_bytes.load(Ordering::Relaxed),
            tcp_pending_upload_bytes: self.tcp_pending_upload_bytes.load(Ordering::Relaxed),
            tcp_pending_upload_max_bytes: self.tcp_pending_upload_max_bytes.load(Ordering::Relaxed),
            tcp_pending_total_bytes: self.tcp_pending_total_bytes.load(Ordering::Relaxed),
            tcp_remote_buffer_limit_bytes: self
                .tcp_remote_buffer_limit_bytes
                .load(Ordering::Relaxed),
            tcp_buffer_hard_limit_bytes: self.tcp_buffer_hard_limit_bytes.load(Ordering::Relaxed),
            tcp_remote_buffer_pressure_active: self
                .tcp_remote_buffer_pressure_active
                .load(Ordering::Relaxed),
            tcp_remote_write_errors: self.tcp_remote_write_errors.load(Ordering::Relaxed),
            tcp_remote_closed_events: self.tcp_remote_closed_events.load(Ordering::Relaxed),
            tcp_remote_read_errors: self.tcp_remote_read_errors.load(Ordering::Relaxed),
            tcp_open_errors: self.tcp_open_errors.load(Ordering::Relaxed),
            tcp_open_events: self.tcp_open_events.load(Ordering::Relaxed),
            tcp_open_duration_ms_total: self.tcp_open_duration_ms_total.load(Ordering::Relaxed),
            tcp_open_duration_ms_max: self.tcp_open_duration_ms_max.load(Ordering::Relaxed),
            tcp_first_byte_events: self.tcp_first_byte_events.load(Ordering::Relaxed),
            tcp_first_byte_duration_ms_total: self
                .tcp_first_byte_duration_ms_total
                .load(Ordering::Relaxed),
            tcp_first_byte_duration_ms_max: self
                .tcp_first_byte_duration_ms_max
                .load(Ordering::Relaxed),
            tcp443_open_events: self.tcp443_open_events.load(Ordering::Relaxed),
            tcp443_open_duration_ms_total: self
                .tcp443_open_duration_ms_total
                .load(Ordering::Relaxed),
            tcp443_open_duration_ms_max: self.tcp443_open_duration_ms_max.load(Ordering::Relaxed),
            tcp443_first_byte_events: self.tcp443_first_byte_events.load(Ordering::Relaxed),
            tcp443_first_byte_duration_ms_total: self
                .tcp443_first_byte_duration_ms_total
                .load(Ordering::Relaxed),
            tcp443_first_byte_duration_ms_max: self
                .tcp443_first_byte_duration_ms_max
                .load(Ordering::Relaxed),
            active_tcp_flows: self.active_tcp_flows.load(Ordering::Relaxed),
            active_udp_flows: self.active_udp_flows.load(Ordering::Relaxed),
            udp_flow_limit: self.udp_flow_limit.load(Ordering::Relaxed),
            udp_budget_drops: self.udp_budget_drops.load(Ordering::Relaxed),
            udp_evicted_flows: self.udp_evicted_flows.load(Ordering::Relaxed),
            udp_channel_dropped_packets: self.udp_channel_dropped_packets.load(Ordering::Relaxed),
            udp_remote_open_events: self.udp_remote_open_events.load(Ordering::Relaxed),
            udp_remote_udp443_open_events: self
                .udp_remote_udp443_open_events
                .load(Ordering::Relaxed),
            udp_remote_written_bytes: self.udp_remote_written_bytes.load(Ordering::Relaxed),
            udp_remote_read_bytes: self.udp_remote_read_bytes.load(Ordering::Relaxed),
            udp_open_errors: self.udp_open_errors.load(Ordering::Relaxed),
            udp_vision_udp443_rejections: self.udp_vision_udp443_rejections.load(Ordering::Relaxed),
            udp_remote_write_errors: self.udp_remote_write_errors.load(Ordering::Relaxed),
            udp_remote_read_errors: self.udp_remote_read_errors.load(Ordering::Relaxed),
            udp_remote_closed_events: self.udp_remote_closed_events.load(Ordering::Relaxed),
            udp_quic_blocked_packets: self.udp_quic_blocked_packets.load(Ordering::Relaxed),
            inbound_queue_depth: self.inbound_queue_depth as u64,
            outbound_queue_depth: self.outbound_queue_depth as u64,
            inbound_queue_max_packets: self.inbound_queue_max_packets.load(Ordering::Relaxed),
            outbound_queue_max_packets: self.outbound_queue_max_packets.load(Ordering::Relaxed),
            tun_fd_write_batches: self.tun_fd_write_batches.load(Ordering::Relaxed),
            tun_fd_write_batch_packets: self.tun_fd_write_batch_packets.load(Ordering::Relaxed),
            tun_fd_write_batch_max_packets: self
                .tun_fd_write_batch_max_packets
                .load(Ordering::Relaxed),
            tun_fd_read_loop_exits: self.tun_fd_read_loop_exits.load(Ordering::Relaxed),
            tun_fd_write_loop_exits: self.tun_fd_write_loop_exits.load(Ordering::Relaxed),
            tun_fd_transient_io_errors: self.tun_fd_transient_io_errors.load(Ordering::Relaxed),
            udp_oversize_datagrams: self.udp_oversize_datagrams.load(Ordering::Relaxed),
            tun_loop_turns: self.loop_counts.get(0),
            tun_stack_polls: self.loop_counts.get(1),
            tun_fd_read_calls: self.fd_read_counts.get(0),
            tun_fd_read_would_block: self.fd_read_counts.get(1),
            tun_fd_write_calls: self.fd_write_counts.get(0),
            tcp_listeners: self.tcp_listeners.load(Ordering::Relaxed),
            tcp_opening: self.tcp_opening.load(Ordering::Relaxed),
            tcp_established: self.tcp_established.load(Ordering::Relaxed),
            tcp_closing: self.tcp_closing.load(Ordering::Relaxed),
            tcp_waiting: self.tcp_waiting.load(Ordering::Relaxed),
            tcp_flow_limit: self.tcp_flow_limit.load(Ordering::Relaxed),
            tcp_open_limit: self.tcp_open_limit.load(Ordering::Relaxed),
            tcp_rejected_flow_limit: self.tcp_rejected_flow_limit.load(Ordering::Relaxed),
            tcp_rejected_open_limit: self.tcp_rejected_open_limit.load(Ordering::Relaxed),
            tcp_rejected_memory: self.tcp_rejected_memory.load(Ordering::Relaxed),
            tcp_dial_errors: self.tcp_dial_errors.load(Ordering::Relaxed),
            tcp_dial_timeouts: self.tcp_dial_timeouts.load(Ordering::Relaxed),
            tcp_queue_timeouts: self.tcp_queue_timeouts.load(Ordering::Relaxed),
            tcp_handshake_timeouts: self.tcp_handshake_timeouts.load(Ordering::Relaxed),
            udp_queued_bytes: self.udp_queued_bytes.load(Ordering::Relaxed),
            inbound_queued_bytes: self.inbound_queued_bytes.load(Ordering::Relaxed) as u64,
            outbound_queued_bytes: self.outbound_queued_bytes.load(Ordering::Relaxed) as u64,
            ..TunStats::default()
        };
        if let Some(budget) = self.budget.get() {
            budget.snapshot(&mut stats);
        }
        stats
    }

    /// Adds one turn of the TUN runtime loop and the stack polls it made.
    pub fn record_tun_loop_turn(&self, stack_polls: u64) {
        self.loop_counts.add(0, 1);
        self.loop_counts.add(1, stack_polls);
    }

    /// Adds the fd-backed pump's `read` calls and those that would block.
    pub fn record_tun_fd_reads(&self, calls: u64, would_block: u64) {
        self.fd_read_counts.add(0, calls);
        self.fd_read_counts.add(1, would_block);
    }

    /// Adds the fd-backed pump's `write`/`writev` calls.
    pub fn record_tun_fd_write_calls(&self, calls: u64) {
        self.fd_write_counts.add(0, calls);
    }

    pub fn record_tcp_stack_to_remote(&self, bytes: usize) {
        self.tcp_stack_to_remote_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_written(&self, bytes: usize) {
        self.tcp_remote_written_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_read(&self, bytes: usize) {
        self.tcp_remote_read_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_backpressure(&self) {
        self.tcp_backpressure_events.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_stack_to_remote_backpressure(&self) {
        self.record_tcp_backpressure();
        self.tcp_stack_to_remote_backpressure_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_to_stack_backpressure(&self) {
        self.record_tcp_backpressure();
        self.tcp_remote_to_stack_backpressure_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_batch(&self, messages: usize, bytes: usize) {
        self.tcp_remote_write_batches
            .fetch_add(1, Ordering::Relaxed);
        self.tcp_remote_write_batch_messages
            .fetch_add(messages as u64, Ordering::Relaxed);
        self.tcp_remote_write_batch_max_messages
            .fetch_max(messages as u64, Ordering::Relaxed);
        self.tcp_remote_write_batch_max_bytes
            .fetch_max(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_wait(&self, duration_ms: u64) {
        record_duration_ms(
            &self.tcp_remote_write_wait_events,
            &self.tcp_remote_write_wait_ms_total,
            &self.tcp_remote_write_wait_ms_max,
            duration_ms,
        );
    }

    pub fn record_tcp_remote_flush_wait(&self, duration_ms: u64) {
        record_duration_ms(
            &self.tcp_remote_flush_wait_events,
            &self.tcp_remote_flush_wait_ms_total,
            &self.tcp_remote_flush_wait_ms_max,
            duration_ms,
        );
    }

    pub fn record_tcp_buffer_state(&self, state: TunTcpBufferState) {
        self.tcp_pending_remote_bytes
            .store(state.remote_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_remote_flows
            .store(state.remote_flows as u64, Ordering::Relaxed);
        self.tcp_pending_remote_max_bytes
            .store(state.remote_max_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_upload_bytes
            .store(state.upload_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_upload_max_bytes
            .store(state.upload_max_bytes as u64, Ordering::Relaxed);
        self.tcp_pending_total_bytes
            .store(state.total_bytes as u64, Ordering::Relaxed);
        self.tcp_remote_buffer_limit_bytes
            .store(state.per_flow_limit_bytes as u64, Ordering::Relaxed);
        self.tcp_buffer_hard_limit_bytes
            .store(state.hard_limit_bytes as u64, Ordering::Relaxed);
        self.tcp_remote_buffer_pressure_active
            .store(state.pressure_active, Ordering::Relaxed);
    }

    pub fn record_tun_fd_write_batch(&self, packets: usize) {
        self.tun_fd_write_batches.fetch_add(1, Ordering::Relaxed);
        self.tun_fd_write_batch_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
        self.tun_fd_write_batch_max_packets
            .fetch_max(packets as u64, Ordering::Relaxed);
    }

    /// Records outbound packets that the fd-backed pump dequeued but could not
    /// deliver. This is separate from queue admission drops because ownership
    /// has already moved into the pump's pending batch.
    pub fn record_tun_fd_outbound_drops(&self, packets: usize) {
        self.record_stack_outbound_drops(packets);
    }

    /// Outgoing datagrams or inline control responses discarded due to pressure.
    pub fn record_stack_outbound_drops(&self, packets: usize) {
        if packets == 0 {
            return;
        }
        self.dropped_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
        self.outbound_dropped_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
    }

    /// Records that the fd-backed read pump gave up. A non-zero value means the
    /// tunnel has stopped ingesting packets while still reporting as connected.
    pub fn record_tun_fd_read_loop_exit(&self) {
        self.tun_fd_read_loop_exits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records that the fd-backed write pump gave up.
    pub fn record_tun_fd_write_loop_exit(&self) {
        self.tun_fd_write_loop_exits.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a retried pump I/O error. Steady growth here without a loop exit
    /// means the descriptor is unhealthy but still recovering.
    pub fn record_tun_fd_transient_io_error(&self) {
        self.tun_fd_transient_io_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_write_error(&self) {
        self.tcp_remote_write_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_closed(&self) {
        self.tcp_remote_closed_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_remote_read_error(&self) {
        self.tcp_remote_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_open_error(&self) {
        self.tcp_open_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_tcp_open_timing(&self, duration_ms: u64, is_tcp443: bool) {
        record_duration_ms(
            &self.tcp_open_events,
            &self.tcp_open_duration_ms_total,
            &self.tcp_open_duration_ms_max,
            duration_ms,
        );
        if is_tcp443 {
            record_duration_ms(
                &self.tcp443_open_events,
                &self.tcp443_open_duration_ms_total,
                &self.tcp443_open_duration_ms_max,
                duration_ms,
            );
        }
    }

    pub fn record_tcp_first_byte_timing(&self, duration_ms: u64, is_tcp443: bool) {
        record_duration_ms(
            &self.tcp_first_byte_events,
            &self.tcp_first_byte_duration_ms_total,
            &self.tcp_first_byte_duration_ms_max,
            duration_ms,
        );
        if is_tcp443 {
            record_duration_ms(
                &self.tcp443_first_byte_events,
                &self.tcp443_first_byte_duration_ms_total,
                &self.tcp443_first_byte_duration_ms_max,
                duration_ms,
            );
        }
    }

    pub fn record_tcp_slow_flow_event(&self, event: TunTcpSlowFlowEvent) {
        let mut events = self
            .tcp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_SLOW_FLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_slow_flow_event(&self) -> Option<TunTcpSlowFlowEvent> {
        self.tcp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_flow_summary_event(&self, event: TunTcpFlowSummaryEvent) {
        let mut events = self
            .tcp_flow_summary_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_FLOW_SUMMARY_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_flow_summary_event(&self) -> Option<TunTcpFlowSummaryEvent> {
        self.tcp_flow_summary_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_remote_write_slow_event(&self, event: TunTcpRemoteWriteSlowEvent) {
        let mut events = self
            .tcp_remote_write_slow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_REMOTE_WRITE_SLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_remote_write_slow_event(&self) -> Option<TunTcpRemoteWriteSlowEvent> {
        self.tcp_remote_write_slow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_tcp_open_error_event(&self, event: TunTcpOpenErrorEvent) {
        let mut events = self
            .tcp_open_error_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= TCP_OPEN_ERROR_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_tcp_open_error_event(&self) -> Option<TunTcpOpenErrorEvent> {
        self.tcp_open_error_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_slow_flow_event(&self, event: TunUdpSlowFlowEvent) {
        let mut events = self
            .udp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_SLOW_FLOW_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_slow_flow_event(&self) -> Option<TunUdpSlowFlowEvent> {
        self.udp_slow_flow_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_response_gap_event(&self, event: TunUdpResponseGapEvent) {
        let mut events = self
            .udp_response_gap_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_RESPONSE_GAP_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_response_gap_event(&self) -> Option<TunUdpResponseGapEvent> {
        self.udp_response_gap_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_udp_quic_blocked_event(&self, event: TunUdpQuicBlockedEvent) {
        let mut events = self
            .udp_quic_blocked_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if events.len() >= UDP_QUIC_BLOCKED_EVENT_CAPACITY {
            events.pop_front();
        }
        events.push_back(event);
    }

    pub fn poll_udp_quic_blocked_event(&self) -> Option<TunUdpQuicBlockedEvent> {
        self.udp_quic_blocked_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    pub fn record_flow_budget(
        &self,
        active_tcp_flows: usize,
        active_udp_flows: usize,
        udp_flow_limit: usize,
        udp_budget_drops: u64,
        udp_evicted_flows: u64,
        udp_channel_dropped_packets: u64,
    ) {
        self.active_tcp_flows
            .store(active_tcp_flows as u64, Ordering::Relaxed);
        self.active_udp_flows
            .store(active_udp_flows as u64, Ordering::Relaxed);
        self.udp_flow_limit
            .store(udp_flow_limit as u64, Ordering::Relaxed);
        self.udp_budget_drops
            .store(udp_budget_drops, Ordering::Relaxed);
        self.udp_evicted_flows
            .store(udp_evicted_flows, Ordering::Relaxed);
        self.udp_channel_dropped_packets
            .store(udp_channel_dropped_packets, Ordering::Relaxed);
    }

    pub fn record_udp_open_error(&self) {
        self.udp_open_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_open(&self, is_udp443: bool) {
        self.udp_remote_open_events.fetch_add(1, Ordering::Relaxed);
        if is_udp443 {
            self.udp_remote_udp443_open_events
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_udp_remote_written(&self, bytes: usize) {
        self.udp_remote_written_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_udp_remote_read(&self, bytes: usize) {
        self.udp_remote_read_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn record_udp_vision_udp443_rejection(&self) {
        self.udp_vision_udp443_rejections
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_oversize_datagram(&self) {
        self.udp_oversize_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_write_error(&self) {
        self.udp_remote_write_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_read_error(&self) {
        self.udp_remote_read_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_remote_closed(&self) {
        self.udp_remote_closed_events
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_udp_quic_blocked(&self) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        self.inbound_dropped_packets.fetch_add(1, Ordering::Relaxed);
        self.udp_quic_blocked_packets
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.closed_notify.notify_waiters();
    }

    async fn push_packet(&self, packet: Bytes, direction: Direction) -> Result<(), TunError> {
        match self.try_enqueue(packet, direction, false) {
            Ok(()) => self.accepted(direction).await,
            Err(Refused::Full(_)) => {
                self.record_drop(direction);
                Err(TunError::QueueFull)
            }
            Err(Refused::Other(error)) => Err(error),
        }
    }

    /// Queues the packet or says why not. Counts only an oversize packet as
    /// dropped: what a full queue means is the caller's to decide.
    fn try_enqueue(
        &self,
        packet: Bytes,
        direction: Direction,
        accounted: bool,
    ) -> Result<(), Refused> {
        if self.closed.load(Ordering::Acquire) {
            return Err(Refused::Other(TunError::QueueClosed));
        }

        let len = packet.len();
        if len > self.config.mtu {
            self.record_drop(direction);
            return Err(Refused::Other(TunError::PacketTooLarge {
                len,
                mtu: self.config.mtu,
            }));
        }

        let (queued_bytes, depth) = self.queued_bytes(direction);
        let byte_limit = self.queue_byte_limit(depth);
        if queued_bytes.fetch_add(len, Ordering::AcqRel) + len > byte_limit {
            queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(Refused::Full(packet));
        }
        let slot = match direction {
            Direction::Inbound => self.inbound_tx.try_reserve(),
            Direction::Outbound => self.outbound_tx.try_reserve(),
        };
        let slot = match slot {
            Ok(slot) => slot,
            Err(error) => {
                queued_bytes.fetch_sub(len, Ordering::AcqRel);
                return Err(match error {
                    mpsc::error::TrySendError::Full(()) => Refused::Full(packet),
                    mpsc::error::TrySendError::Closed(()) => Refused::Other(TunError::QueueClosed),
                });
            }
        };
        let packet = match self.budget.get().filter(|_| !accounted) {
            Some(budget) => budget.track(packet).map_err(|packet| {
                queued_bytes.fetch_sub(len, Ordering::AcqRel);
                Refused::Full(packet)
            })?,
            None => packet,
        };
        // The budget callback can overlap shutdown. Roll back this packet's
        // bytes and release its permit if closure won the race.
        if self.closed.load(Ordering::Acquire) {
            queued_bytes.fetch_sub(len, Ordering::AcqRel);
            return Err(Refused::Other(TunError::QueueClosed));
        }
        // All fallible admission checks have passed. Publish the counters
        // before send wakes a consumer on another worker. The permit already
        // occupies its slot and sending through it cannot fail.
        match direction {
            Direction::Inbound => self.inbound_packets.fetch_add(1, Ordering::Relaxed),
            Direction::Outbound => self.outbound_packets.fetch_add(1, Ordering::Relaxed),
        };
        self.record_queue_occupancy(direction);
        slot.send(packet);
        Ok(())
    }

    /// Yields at inbound saturation after publishing the packet.
    async fn accepted(&self, direction: Direction) -> Result<(), TunError> {
        if matches!(direction, Direction::Inbound) && self.inbound_tx.capacity() == 0 {
            // Cooperate once at saturation so a single hot producer
            // cannot repeatedly refill the last slot before the TUN
            // runtime gets scheduled. Full queues still reject via
            // `try_send`; this only improves fairness after acceptance.
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    fn receiver(&self, direction: Direction) -> &Mutex<mpsc::Receiver<Bytes>> {
        match direction {
            Direction::Inbound => &self.inbound_rx,
            Direction::Outbound => &self.outbound_rx,
        }
    }

    fn queue_byte_limit(&self, depth: usize) -> usize {
        // Always room for one full packet, however shallow the queue.
        depth
            .saturating_mul(QUEUE_BYTES_PER_SLOT)
            .min(
                self.budget
                    .get()
                    .map_or(usize::MAX, |b| b.direction_limit()),
            )
            .max(self.config.mtu)
    }

    fn queued_bytes(&self, direction: Direction) -> (&AtomicUsize, usize) {
        match direction {
            Direction::Inbound => (&self.inbound_queued_bytes, self.inbound_queue_depth),
            Direction::Outbound => (&self.outbound_queued_bytes, self.outbound_queue_depth),
        }
    }

    /// Releases a received packet's bytes from its queue's byte budget.
    fn dequeued(&self, direction: Direction, packet: Bytes) -> Bytes {
        self.queued_bytes(direction)
            .0
            .fetch_sub(packet.len(), Ordering::AcqRel);
        // The byte counter's read-modify-writes order this load after a
        // waiter's registration: a waiter that found the queue full counted
        // itself before its own add to that counter.
        if matches!(direction, Direction::Inbound)
            && self.inbound_waiters.load(Ordering::Relaxed) != 0
        {
            self.inbound_space.notify_waiters();
        }
        packet
    }

    async fn poll_packet(&self, direction: Direction) -> Result<Bytes, TunError> {
        let mut rx = self.receiver(direction).lock().await;

        loop {
            let closed = self.closed_notify.notified();

            if self.closed.load(Ordering::Acquire) {
                // A producer can be between the final closed check and
                // Permit::send. recv waits for that permit before returning None.
                rx.close();
            }

            tokio::select! {
                packet = rx.recv() => {
                    return packet
                        .map(|packet| self.dequeued(direction, packet))
                        .ok_or(TunError::QueueClosed);
                }
                () = closed => {}
            }
        }
    }

    async fn try_poll_packet(&self, direction: Direction) -> Result<Option<Bytes>, TunError> {
        let Ok(mut rx) = self.receiver(direction).try_lock() else {
            return Ok(None);
        };

        if self.closed.load(Ordering::Acquire) {
            rx.close();
        }
        match rx.try_recv() {
            Ok(packet) => Ok(Some(self.dequeued(direction, packet))),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(TunError::QueueClosed),
        }
    }

    fn record_drop(&self, direction: Direction) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
        match direction {
            Direction::Inbound => self.inbound_dropped_packets.fetch_add(1, Ordering::Relaxed),
            Direction::Outbound => self
                .outbound_dropped_packets
                .fetch_add(1, Ordering::Relaxed),
        };
    }

    fn record_queue_occupancy(&self, direction: Direction) {
        let (depth, capacity, max_packets) = match direction {
            Direction::Inbound => (
                self.inbound_queue_depth,
                self.inbound_tx.capacity(),
                &self.inbound_queue_max_packets,
            ),
            Direction::Outbound => (
                self.outbound_queue_depth,
                self.outbound_tx.capacity(),
                &self.outbound_queue_max_packets,
            ),
        };
        let queued = depth.saturating_sub(capacity);
        if queued as u64 > max_packets.load(Ordering::Relaxed) {
            max_packets.fetch_max(queued as u64, Ordering::Relaxed);
        }
    }
}

fn record_duration_ms(
    events: &AtomicU64,
    total_ms: &AtomicU64,
    max_ms: &AtomicU64,
    duration_ms: u64,
) {
    events.fetch_add(1, Ordering::Relaxed);
    total_ms.fetch_add(duration_ms, Ordering::Relaxed);
    max_ms.fetch_max(duration_ms, Ordering::Relaxed);
}

#[derive(Debug, Clone, Copy)]
enum Direction {
    Inbound,
    Outbound,
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accounted_batch_respects_both_limits_and_drains_before_close() {
        let tun = TunEndpoint::new(TunConfig {
            mtu: 4096,
            queue_depth: 4,
        });
        let mut packets = [2500, 3400, 200, 300, 400, 500]
            .into_iter()
            .enumerate()
            .map(|(i, n)| Bytes::from(vec![i as u8; n]))
            .collect::<VecDeque<_>>();
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(2));
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(0));
        assert_eq!(tun.stats().await.outbound_queued_bytes, 5900);
        assert_eq!(tun.poll_outbound().await.unwrap()[0], 0);
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(3));
        assert_eq!(tun.stats().await.outbound_queued_bytes, 4300);
        assert_eq!(tun.stats().await.outbound_queue_max_packets, 4);
        tun.close();
        assert_eq!(
            tun.try_transfer_outbound_batch(&mut packets),
            Err(TunError::QueueClosed)
        );
        assert_eq!(packets[0][0], 5);
        let mut out = vec![Bytes::new()];
        tun.poll_outbound_batch_into(2, &mut out).await.unwrap();
        assert_eq!(out.iter().map(|p| p[0]).collect::<Vec<_>>(), [1, 2]);
        assert_eq!(tun.stats().await.outbound_queued_bytes, 700);
        tun.poll_outbound_batch_into(8, &mut out).await.unwrap();
        assert_eq!(out.iter().map(|p| p[0]).collect::<Vec<_>>(), [3, 4]);
        assert_eq!(
            tun.poll_outbound_batch_into(8, &mut out).await,
            Err(TunError::QueueClosed)
        );
        let stats = tun.stats().await;
        assert_eq!(
            (
                stats.outbound_packets,
                stats.outbound_queued_bytes,
                stats.dropped_packets
            ),
            (5, 0, 0)
        );
    }

    #[tokio::test]
    async fn a_burst_crosses_an_mpsc_block_without_eating_an_oversize_tail() {
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 128,
        });
        let mut packets = (0..70u8)
            .map(|id| Bytes::from(vec![id]))
            .collect::<VecDeque<_>>();
        packets.push_back(Bytes::from(vec![0; 1501]));
        packets.push_back(Bytes::new());
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(64));
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(6));
        assert_eq!(tun.try_transfer_outbound_batch(&mut packets), Ok(0));
        assert_eq!(packets.len(), 2);
        assert_eq!(tun.stats().await.outbound_packets, 70);
        let batch = tun.poll_outbound_batch(128).await.unwrap();
        assert!(batch.iter().map(|p| p[0]).eq(0..70));
        assert_eq!(tun.stats().await.outbound_queued_bytes, 0);
    }

    #[tokio::test]
    async fn burst_wakes_a_blocked_producer_even_for_an_empty_packet() {
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        tun.push_inbound(Bytes::new()).await.unwrap();
        let send = tun.push_inbound_waiting(Bytes::from_static(b"next"));
        tokio::pin!(send);
        tokio::select! {
            biased;
            result = &mut send => panic!("full queue returned {result:?}"),
            () = tokio::task::yield_now() => {}
        }
        let mut burst = VecDeque::new();
        tun.try_drain_inbound(&mut burst, 1).unwrap();
        assert_eq!(burst.pop_front(), Some(Bytes::new()));
        tokio::time::timeout(std::time::Duration::from_secs(1), send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tun.poll_inbound().await.unwrap(), &b"next"[..]);
    }

    #[tokio::test]
    async fn burst_preserves_fifo_byte_credit_and_close_order() {
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 4,
        });
        for i in 1..=4 {
            tun.push_inbound(Bytes::from(vec![i as u8; i]))
                .await
                .unwrap();
        }
        let mut burst = VecDeque::new();
        tun.try_drain_inbound(&mut burst, 2).unwrap();
        assert_eq!(tun.stats().await.inbound_queued_bytes, 7);
        tun.close();
        tun.try_drain_inbound(&mut burst, 32).unwrap();
        assert_eq!(tun.stats().await.inbound_queued_bytes, 0);
        assert_eq!(
            tun.try_drain_inbound(&mut burst, 1),
            Err(TunError::QueueClosed)
        );
        assert_eq!(burst.len(), 4);
        for (i, packet) in burst.into_iter().enumerate() {
            assert_eq!(packet, vec![i as u8 + 1; i + 1]);
        }
    }

    #[tokio::test]
    async fn consumers_see_accepted_counts_before_the_producer_resumes() {
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        for direction in [Direction::Inbound, Direction::Outbound] {
            let packet = Bytes::from_static(&[0x45, 0, 0, 20]);
            assert!(tun.try_enqueue(packet.clone(), direction, false).is_ok());
            assert!(matches!(
                tun.try_enqueue(packet.clone(), direction, false),
                Err(Refused::Full(_))
            ));
            // Observe the queue between the synchronous send and the
            // producer's cooperative scheduling point.
            assert_eq!(tun.poll_packet(direction).await.unwrap(), packet);
            let stats = tun.stats().await;
            match direction {
                Direction::Inbound => {
                    assert_eq!(stats.inbound_packets, 1);
                    assert_eq!(stats.inbound_queue_max_packets, 1);
                }
                Direction::Outbound => {
                    assert_eq!(stats.outbound_packets, 1);
                    assert_eq!(stats.outbound_queue_max_packets, 1);
                }
            }
            tun.accepted(direction).await.unwrap();
        }
        let stats = tun.stats().await;
        assert_eq!((stats.inbound_packets, stats.outbound_packets), (1, 1));
        assert_eq!(stats.dropped_packets, 0);
    }
}
