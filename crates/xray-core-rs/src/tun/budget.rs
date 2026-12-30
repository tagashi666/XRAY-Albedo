//! Reservations belong to the bytes or socket, independently of queue hops.
use super::*;
use xray_transport::mobile_budget::Reservation;
use xray_tun::{TunPacketBudget, TunStats};

struct Charged {
    bytes: Bytes,
    _slot: Reservation,
}

impl AsRef<[u8]> for Charged {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

pub(super) fn charged_bytes(bytes: Bytes, slot: Reservation) -> Bytes {
    debug_assert_eq!(bytes.len(), slot.bytes());
    Bytes::from_owner(Charged { bytes, _slot: slot })
}

/// Cover the complete reply while the producer waits on stack_tx. Repeated
/// overload discards a datagram, never an entire UDP flow.
pub(super) fn charge_udp_reply(context: &TunRuntimeContext, payload: Bytes) -> Option<Bytes> {
    let budget = context.outbound_router.factory().mobile_budget();
    if !budget.is_mobile() {
        return Some(payload);
    }
    let Some(slot) = budget.try_reserve(Category::TunUdp, payload.len()) else {
        context.tun.record_stack_outbound_drops(1);
        return None;
    };
    Some(charged_bytes(payload, slot))
}

pub(super) fn copy_udp(mobile: &Budget, payload: &[u8]) -> Option<Bytes> {
    if !mobile.is_mobile() {
        return Some(Bytes::copy_from_slice(payload));
    }
    let slot = mobile.try_reserve(Category::TunUdp, payload.len())?;
    Some(charged_bytes(Bytes::copy_from_slice(payload), slot))
}

pub(super) fn queued_datagram(
    mobile: &Budget,
    queued: &Arc<QueuedBytes>,
    payload: &[u8],
    joined: Option<(SocketAddr, u64)>,
) -> Option<QueuedDatagram> {
    let Some((original, generation)) = joined else {
        return Some(QueuedDatagram::new(
            copy_udp(mobile, payload)?,
            Arc::clone(queued),
        ));
    };
    let slot = mobile.try_reserve(
        Category::TunUdp,
        joined_datagram_len(original, payload.len()),
    )?;
    let datagram = QueuedDatagram::to(original, generation, payload, Arc::clone(queued));
    Some(if mobile.is_mobile() {
        datagram.map_payload(|bytes| charged_bytes(bytes, slot))
    } else {
        datagram
    })
}

struct PacketBudget(Budget);
impl TunPacketBudget for PacketBudget {
    fn track(&self, packet: Bytes) -> Result<Bytes, Bytes> {
        match self.0.try_reserve(Category::TunPacket, packet.len()) {
            Some(slot) => Ok(charged_bytes(packet, slot)),
            None => Err(packet),
        }
    }

    fn direction_limit(&self) -> usize {
        // Leave a quarter of the packet quota for stack egress, ACKs and
        // packets being handled while both endpoint queues are full.
        self.0.limit(Category::TunPacket) * 3 / 8
    }

    fn snapshot(&self, stats: &mut TunStats) {
        let c = self.0.snapshot();
        stats.mobile_budget_used_bytes = c.used as u64;
        stats.mobile_budget_peak_bytes = c.peak as u64;
        stats.mobile_budget_limit_bytes = c.limit as u64;
        stats.mobile_budget_pressure = u64::from(c.pressure);
        stats.mobile_budget_denied = c.denied;
        stats.tun_tcp_budget_bytes = c.by_category[Category::TunTcp as usize] as u64;
        stats.tun_udp_budget_bytes = c.by_category[Category::TunUdp as usize] as u64;
        stats.tun_packet_budget_bytes = c.by_category[Category::TunPacket as usize] as u64;
        stats.xhttp_upload_budget_bytes = c.by_category[Category::XhttpUpload as usize] as u64;
        stats.h2_budget_bytes = c.by_category[Category::H2 as usize] as u64;
        stats.h3_budget_bytes = c.by_category[Category::H3 as usize] as u64;
        stats.kcp_tx_budget_bytes = c.by_category[Category::KcpTx as usize] as u64;
        stats.kcp_rx_budget_bytes = c.by_category[Category::KcpRx as usize] as u64;
        stats.hy2_budget_bytes = c.by_category[Category::Hy2 as usize] as u64;
        stats.hy2_udp_budget_bytes = c.by_category[Category::Hy2Udp as usize] as u64;
        stats.grpc_budget_bytes = (c.by_category[Category::Grpc as usize]
            + c.by_category[Category::GrpcTx as usize]) as u64;
    }
}

pub(crate) fn attach_packet_budget(endpoint: &TunEndpoint, budget: &Budget) {
    if budget.is_mobile() {
        endpoint.set_packet_budget(Box::new(PacketBudget(budget.clone())));
    }
}

// A socket is guaranteed room for at least one outgoing segment even when
// the read queues exhaust their quota. The unused part is credit, not RSS.
const SEND_FLOOR: usize = 4096;
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Debug)]
pub(super) struct SocketCredit {
    mobile: Budget,
    slot: Reservation,
    tx_floor: usize,
    expires: Option<TokioInstant>,
}
impl SocketCredit {
    pub(super) fn new(mobile: &Budget, mtu: usize) -> Option<Self> {
        let tx_floor = mtu.clamp(SEND_FLOOR, TCP_BUFFER_SIZE);
        let slot =
            mobile.try_reserve(Category::TunTcp, tcp_initial_rx_buffer_size(mtu) + tx_floor)?;
        // Unlike a queued read, the advertised receive window cannot shrink.
        // Even a burst of large-MTU opens must leave room for a payload grant.
        if mobile.snapshot().by_category[Category::TunTcp as usize]
            > mobile.limit(Category::TunTcp) - TCP_DOWNLOAD_CHUNK_SIZE
        {
            return None;
        }
        Some(Self {
            mobile: mobile.clone(),
            slot,
            tx_floor,
            expires: Some(TokioInstant::now() + HANDSHAKE_DEADLINE),
        })
    }

    fn cover(&mut self, rx: usize, tx: usize) -> bool {
        let target = rx.saturating_add(tx.max(self.tx_floor));
        if target > self.slot.bytes() {
            // Receive rings cannot shrink after the TCP window is advertised.
            // Keep space for payload and other sockets, even if all are busy.
            let extra = target - self.slot.bytes();
            let usage = self.mobile.snapshot();
            if usage.pressure
                || usage.by_category[Category::TunTcp as usize] + extra
                    > self.mobile.limit(Category::TunTcp) * 3 / 4
            {
                return false;
            }
            return self.slot.try_grow(extra);
        }
        self.slot.shrink_to(target);
        true
    }
}

#[derive(Default, Debug)]
pub(super) struct SocketCredits(HashMap<SocketHandle, SocketCredit>);

impl SocketCredits {
    pub(super) fn insert(&mut self, handle: SocketHandle, credit: SocketCredit) {
        self.0.insert(handle, credit);
    }
    pub(super) fn remove(&mut self, handle: SocketHandle) {
        self.0.remove(&handle);
    }

    /// Keep a small window after the request/response of a quiet connection.
    /// Bulk data promotes the socket if the budget allows a larger ring.
    pub(super) fn grow_receive(
        &mut self,
        handle: SocketHandle,
        socket: &mut tcp::Socket<'static>,
        size: usize,
    ) -> bool {
        let Some(credit) = self.0.get_mut(&handle) else {
            return false;
        };
        if socket.recv_capacity() < size
            && socket.recv_queue() >= socket.recv_capacity() / 2
            && credit.cover(size, socket.send_capacity())
        {
            grow_tcp_recv_buffer(socket, size);
        }
        true
    }

    pub(super) fn grow_send(
        &mut self,
        handle: SocketHandle,
        socket: &mut tcp::Socket<'static>,
        pending: usize,
    ) -> bool {
        let Some(credit) = self.0.get_mut(&handle) else {
            return false;
        };
        // Don't promote an entire wave of short responses to 32 KiB.
        // A second queued chunk promotes an active download immediately.
        let queued = pending.saturating_add(socket.send_queue());
        let size = queued
            .clamp(credit.tx_floor, TCP_BUFFER_SIZE)
            .next_power_of_two()
            .min(TCP_BUFFER_SIZE);
        if socket.send_capacity() < size && credit.cover(socket.recv_capacity(), size) {
            socket.grow_send_buffer(vec![0; size]);
        } else if socket.send_capacity() == 0 {
            socket.grow_send_buffer(vec![0; credit.tx_floor]);
        }
        true
    }

    pub(super) fn reconcile(
        &mut self,
        sockets: &SocketSet<'static>,
        half_closed: &HashMap<SocketHandle, Option<Box<tcp::Socket<'static>>>>,
    ) {
        for (handle, credit) in &mut self.0 {
            let socket = half_closed
                .get(handle)
                .and_then(Option::as_deref)
                .unwrap_or_else(|| sockets.get::<tcp::Socket>(*handle));
            credit.cover(socket.recv_capacity(), socket.send_capacity());
        }
    }

    pub(super) fn next_expiry(&self) -> Option<TokioInstant> {
        self.0.values().filter_map(|c| c.expires).min()
    }

    pub(super) fn reap_handshakes(
        &mut self,
        sockets: &mut SocketSet<'static>,
        listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
        now: TokioInstant,
        tun: &TunEndpoint,
    ) -> bool {
        let mut dirty = false;
        self.0.retain(|handle, credit| {
            let Some(deadline) = credit.expires else {
                return true;
            };
            let socket = sockets.get_mut::<tcp::Socket>(*handle);
            if !matches!(socket.state(), tcp::State::SynReceived | tcp::State::Listen) {
                credit.expires = None;
            } else if now >= deadline {
                tun.record_tcp_open_error();
                tun.record_tcp_refusal(TcpRefusal::HandshakeTimeout);
                socket.abort();
                dirty = true;
                credit.expires = None;
                // A SYN not accepted by smoltcp can still have a listener.
                let before = listeners.len();
                listeners.retain(|_, l| l.handle != *handle);
                if listeners.len() != before {
                    sockets.remove(*handle);
                    return false;
                }
            }
            true
        });
        dirty
    }
}

pub(super) fn effective_policy(
    mut base: TcpFlowBudgetPolicy,
    mobile: &Budget,
) -> TcpFlowBudgetPolicy {
    // At most one extra wave of short opens, only while the profile has spare
    // memory. Each still needs its own socket credit and dial permit.
    if mobile.is_mobile() && !mobile.under_pressure() {
        base.max_active_flows += base.max_pending_opens;
    }
    base
}

pub(super) fn wait_limit(base: TcpFlowBudgetPolicy, mobile: &Budget) -> usize {
    if mobile.is_mobile() {
        base.max_active_flows
    } else {
        0
    }
}

#[derive(Debug)]
pub(super) enum OpenSlot {
    Ready(OwnedSemaphorePermit),
    Waiting(OwnedSemaphorePermit),
}
impl OpenSlot {
    pub(super) fn try_enter(
        open: &Arc<Semaphore>,
        waiting: &Arc<Semaphore>,
        can_wait: bool,
    ) -> Option<Self> {
        if let Ok(permit) = open.clone().try_acquire_owned() {
            return Some(Self::Ready(permit));
        }
        if !can_wait {
            return None;
        }
        waiting.clone().try_acquire_owned().ok().map(Self::Waiting)
    }

    pub(super) async fn acquire(
        self,
        open: &Arc<Semaphore>,
        timeout: Duration,
    ) -> Option<OwnedSemaphorePermit> {
        match self {
            Self::Ready(permit) => Some(permit),
            Self::Waiting(waiter) => {
                let result = tokio::time::timeout(timeout, open.clone().acquire_owned()).await;
                drop(waiter);
                result.ok()?.ok()
            }
        }
    }
}

pub(super) fn record_occupancy(
    context: &TunRuntimeContext,
    state: &mut FlowBudgetState,
    flows: &HashMap<SocketHandle, TcpFlow>,
    listeners: &HashMap<IpEndpoint, TcpListenerState>,
) {
    let base = context.runtime_policy.flows.tcp;
    let opening = base
        .max_pending_opens
        .saturating_sub(context.tcp_pending_open_permits.available_permits());
    let waiting =
        wait_limit(base, &state.mobile).saturating_sub(context.tcp_waiters.available_permits());
    // Only a lifecycle transition can change the number of closing
    // flows. Uploads and pure ACK turns keep the previous count.
    let closing = *state.closing_count.get_or_insert_with(|| {
        flows
            .values()
            .filter(|f| f.remote_closed || f.remote_aborted || f.to_remote.is_none())
            .count()
    });
    context.tun.record_tcp_occupancy(TcpOccupancy {
        listeners: listeners.len(),
        opening,
        waiting,
        closing,
        established: flows.len().saturating_sub(opening + waiting + closing),
        flow_limit: effective_policy(base, &state.mobile).max_active_flows,
        open_limit: base.max_pending_opens,
        udp_queued_bytes: state.udp_queued_bytes.load(Ordering::Acquire),
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use xray_tun::TunConfig;

    #[test]
    fn busy_uploads_leave_space_for_new_sockets_and_downloads() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let mut state = FlowBudgetState::new(MOBILE_FLOW_BUDGET_POLICY);
            state.mobile = budget.clone();
            let bulk = budget.limit(Category::TunTcp) / 4;
            let limit = MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES;
            assert_eq!(state.available_upload_bytes(limit, 0), limit);
            let backlog = state.reserve_pending_upload(bulk, None).unwrap();
            assert_eq!(state.available_upload_bytes(limit, 0), 8192);
            assert_eq!(state.available_upload_bytes(limit, 8191), 1);
            assert_eq!(state.available_upload_bytes(limit, 8192), 0);
            assert_eq!(state.available_upload_bytes(400, 40), 360);
            let charged = budget.try_reserve(Category::TunTcp, bulk).unwrap();
            let sockets: Vec<_> = (0..256)
                .map(|_| SocketCredit::new(&budget, 1500).unwrap())
                .collect();
            let download = budget
                .try_reserve(Category::TunTcp, TCP_DOWNLOAD_CHUNK_SIZE)
                .unwrap();
            drop((download, sockets, charged, backlog));
            assert_eq!(state.available_upload_bytes(limit, 0), limit);
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn new_sockets_leave_room_for_a_download_even_at_large_mtu() {
        let mobile = Budget::low_memory();
        let mtu = 32_000;
        let cost = tcp_initial_rx_buffer_size(mtu) + mtu;
        let hold = mobile
            .try_reserve(Category::TunTcp, mobile.limit(Category::TunTcp) - cost)
            .unwrap();
        assert!(SocketCredit::new(&mobile, mtu).is_none());
        assert_eq!(mobile.snapshot().used, hold.bytes());
        let grant = mobile
            .try_reserve(Category::TunTcp, TCP_DOWNLOAD_CHUNK_SIZE)
            .unwrap();
        drop((hold, grant));
        assert_eq!(mobile.snapshot().used, 0);
    }

    #[test]
    fn mobile_burst_slots_require_real_headroom_and_keep_the_normal_limit() {
        for (base, budget) in [
            (MOBILE_FLOW_BUDGET_POLICY.tcp, Budget::mobile()),
            (LOW_MEMORY_FLOW_BUDGET_POLICY.tcp, Budget::low_memory()),
        ] {
            let extended = effective_policy(base, &budget);
            assert!(tcp_listener_capacity_available(
                extended,
                base.max_active_flows,
                19
            ));
            assert!(!tcp_listener_capacity_available(
                extended,
                base.max_active_flows,
                base.max_pending_opens
            ));
            budget.set_pressure(true);
            assert_eq!(effective_policy(base, &budget), base);
            budget.set_pressure(false);
            assert_eq!(effective_policy(base, &budget), extended);
        }
        let desktop = DESKTOP_FLOW_BUDGET_POLICY.tcp;
        assert_eq!(effective_policy(desktop, &Budget::standard()), desktop);
    }

    #[tokio::test(start_paused = true)]
    async fn pending_dials_queue_timeout_or_take_a_returned_permit() {
        for limit in [32, 64] {
            let open = Arc::new(Semaphore::new(limit));
            let wait = Arc::new(Semaphore::new(1));
            let mut active: Vec<_> = (0..limit)
                .map(|_| OpenSlot::try_enter(&open, &wait, true).unwrap())
                .collect();
            let slot = OpenSlot::try_enter(&open, &wait, true).unwrap();
            assert!(OpenSlot::try_enter(&open, &wait, true).is_none());
            assert!(slot.acquire(&open, Duration::from_secs(2)).await.is_none());
            assert_eq!(wait.available_permits(), 1);
            let slot = OpenSlot::try_enter(&open, &wait, true).unwrap();
            let pending = slot.acquire(&open, Duration::from_secs(2));
            tokio::pin!(pending);
            assert!(futures_util::poll!(&mut pending).is_pending());
            active.pop();
            let permit = pending.await.unwrap();
            assert_eq!(wait.available_permits(), 1);
            assert_eq!(open.available_permits(), 0);
            drop((active, permit));
            assert_eq!(open.available_permits(), limit);
        }
    }

    #[tokio::test]
    async fn mobile_packet_charges_cross_queues_once_and_leave_room_under_tcp_load() {
        let mobile = Budget::low_memory();
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 2,
        });
        attach_packet_budget(&tun, &mobile);
        let full = mobile
            .try_reserve(Category::TunTcp, mobile.limit(Category::TunTcp))
            .unwrap();
        assert!(mobile.try_reserve(Category::TunTcp, 1).is_none());
        let mut device = PacketDevice::new(1500);
        device.budget = Some(mobile.clone());
        assert!(device.push_outbound(Bytes::from_static(b"abcdefgh")));
        assert_eq!(tun.stats().await.tun_packet_budget_bytes, 8);
        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Complete
        );
        let stats = tun.stats().await;
        assert_eq!(
            (stats.outbound_queued_bytes, stats.tun_packet_budget_bytes),
            (8, 8)
        );
        let received = tun.poll_outbound().await.unwrap();
        assert_eq!(tun.stats().await.tun_packet_budget_bytes, 8);
        drop(received);
        for id in 0..2400u16 {
            let packet = build_ipv4_udp_packet(
                TUN_CLIENT_IPV4,
                49152,
                TUN_DNS_ANCHOR,
                DNS_PORT,
                &id.to_be_bytes(),
            )
            .unwrap();
            tun.push_inbound(packet).await.unwrap();
            let udp = parse_udp_packet(&tun.poll_inbound().await.unwrap()).unwrap();
            assert_eq!(udp.payload.as_ref(), id.to_be_bytes());
            assert_eq!(udp.target.port, DNS_PORT);
        }
        drop(full);
        let stats = tun.stats().await;
        assert_eq!(stats.inbound_packets, 2400);
        assert_eq!(stats.dropped_packets, 0);
        assert_eq!(stats.mobile_budget_used_bytes, 0);
        assert_eq!(stats.mobile_budget_denied, 1);
    }

    #[test]
    fn a_burst_preserves_boundaries_and_retains_credit_until_its_last_slice() {
        let mobile = Budget::mobile();
        let mut device = PacketDevice::new(1500);
        device.budget = Some(mobile.clone());
        for id in 0..10u8 {
            let len = if id == 3 { 52 } else { 1450 };
            device
                .transmit(Instant::now())
                .unwrap()
                .consume(len, |packet| packet.fill(id));
        }
        assert!(device.push_outbound(Bytes::from_static(b"udp")));
        assert!(device.burst.is_none());
        let mut out = std::iter::from_fn(|| device.pop_outbound()).collect::<Vec<_>>();
        assert_eq!(out.len(), 11);
        assert_eq!(out.pop().unwrap(), &b"udp"[..]);
        for (i, packet) in out.iter().enumerate() {
            assert_eq!(packet.len(), if i == 3 { 52 } else { 1450 });
            assert!(packet.iter().all(|&b| b == i as u8));
        }
        let pinned = out[3].clone();
        assert_eq!(mobile.snapshot().used, 9 * 1450 + 52);
        drop(out);
        assert_eq!(mobile.snapshot().used, 7 * 1450 + 52);
        drop(pinned);
        assert_eq!(mobile.snapshot().used, 0);
    }

    #[test]
    fn a_single_mtu_of_credit_is_enough_to_send_and_retry_when_the_burst_cannot_fit() {
        let mobile = Budget::low_memory();
        let mut device = PacketDevice::new(1500);
        device.budget = Some(mobile.clone());
        let rest = mobile
            .try_reserve(
                Category::TunPacket,
                mobile.limit(Category::TunPacket) - 1500,
            )
            .unwrap();
        device
            .transmit(Instant::now())
            .unwrap()
            .consume(1500, |packet| packet.fill(7));
        assert!(device.burst.is_none());
        assert!(device.transmit(Instant::now()).is_none());
        let first = device.pop_outbound().unwrap();
        assert_eq!(first, vec![7; 1500]);
        drop(first);
        assert!(device.transmit(Instant::now()).is_some());
        drop(rest);
        assert_eq!(mobile.snapshot().used, 0);
    }

    #[test]
    fn mobile_ack_ingress_keeps_working_with_exhausted_egress_credit() {
        let mobile = Budget::low_memory();
        let mut device = PacketDevice::new(1500);
        device.budget = Some(mobile.clone());
        let credit = mobile
            .try_reserve(Category::TunPacket, mobile.limit(Category::TunPacket))
            .unwrap();
        device.push_inbound(Bytes::from_static(b"ack"));
        let (rx, _tx) = device.receive(Instant::now()).unwrap();
        rx.consume(|bytes| assert_eq!(bytes, b"ack"));
        assert!(device.transmit(Instant::now()).is_none());
        assert!(device.blocked);
        drop(credit);
        assert!(device.transmit(Instant::now()).is_some());
        assert_eq!(mobile.snapshot().used, 0);
    }

    #[tokio::test]
    async fn mobile_download_waits_without_reading_and_releases_after_last_slice() {
        let b = Budget::mobile();
        let full = b
            .try_reserve(Category::TunTcp, b.limit(Category::TunTcp))
            .unwrap();
        let (mut client, mut writer) = tokio::io::duplex(128);
        writer.write_all(b"hello").await.unwrap();
        let read = b.scope(read_remote_batch(&mut client, 16));
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        drop(full);
        let (data, end) = tokio::time::timeout(Duration::from_secs(1), read)
            .await
            .unwrap();
        assert_eq!(end, None);
        assert_eq!(data.as_ref(), b"hello");
        let tail = data.slice(2..);
        drop(data);
        assert_eq!(b.snapshot().used, 5);
        drop(tail);
        assert_eq!(b.snapshot().used, 0);
    }

    #[tokio::test]
    async fn a_quiet_reader_or_cancelled_sender_leaves_no_download_credit() {
        let b = Budget::low_memory();
        let (mut client, _writer) = tokio::io::duplex(128);
        let read = b.scope(read_remote_batch(&mut client, 16));
        tokio::pin!(read);
        assert!(futures_util::poll!(&mut read).is_pending());
        assert_eq!(b.snapshot().used, 0);
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 128]),
            tcp::SocketBuffer::new(vec![0; 128]),
        ));
        let (tx, mut rx) = mpsc::channel(1);
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        {
            let send = b.scope(send_remote_data(
                &tx,
                &gate,
                handle,
                1,
                Bytes::from_static(b"abc"),
            ));
            tokio::pin!(send);
            assert!(futures_util::poll!(&mut send).is_pending());
        }
        assert_eq!(b.snapshot().used, 3);
        let event = rx.recv().await.unwrap();
        assert_eq!(b.snapshot().used, 3);
        drop(event);
        assert_eq!(b.snapshot().used, 0);
    }

    #[tokio::test]
    async fn only_unfinished_handshakes_expire_and_release_socket_credit() {
        let mobile = Budget::mobile();
        let tun = TunEndpoint::new(TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        let endpoint = IpEndpoint::new(Ipv4Addr::LOCALHOST.into(), 443);
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners[&endpoint].handle;
        let mut credits = SocketCredits::default();
        credits.insert(handle, SocketCredit::new(&mobile, 1500).unwrap());
        let deadline = credits.next_expiry().unwrap();
        assert!(!credits.reap_handshakes(
            &mut sockets,
            &mut listeners,
            deadline - Duration::from_millis(1),
            &tun
        ));
        assert!(credits.reap_handshakes(&mut sockets, &mut listeners, deadline, &tun));
        assert!(listeners.is_empty());
        assert_eq!(mobile.snapshot().used, 0);
        assert_eq!(tun.stats().await.tcp_handshake_timeouts, 1);
    }
}
