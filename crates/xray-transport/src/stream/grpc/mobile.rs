//! Per-Core limits for HTTP/2 DATA, independent of XHTTP. Unread DATA
//! cannot consume the decoder's whole allowance. A single legal Hunk may
//! require 4 MiB despite the much smaller window on the wire.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Arc,
    },
    task::{ready, Context, Poll},
};

use bytes::Bytes;
use h2::SendStream;

use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::xhttp::read_gate::{ConnectionStreams, ReadGate, StreamUnread};
use crate::TransportError;

const CONNECTION_BYTES: usize = 8 * 1024;
// Wait for more than handshake chatter before spending per-Core credit.
// Track each direction separately. A client can read a reply and synchronously
// write a large batch while its peer is echoing the data.
const BULK_THRESHOLD: usize = 24 << 10;

#[derive(Default)]
pub(super) struct Demand {
    received: usize,
    sent: usize,
    active: bool,
}

impl Demand {
    pub fn record(&mut self, n: usize) {
        self.received = self.received.saturating_add(n);
    }

    /// The caller can be waiting to finish its write before reading again.
    pub fn upload(&mut self, n: usize) -> bool {
        let before = self.sent;
        self.sent = before.saturating_add(n);
        before < BULK_THRESHOLD && self.sent >= BULK_THRESHOLD && self.received < BULK_THRESHOLD
    }

    pub fn estimate(&mut self, mobile: &Mobile, stream: &StreamUnread) -> usize {
        if self.received.max(self.sent) < BULK_THRESHOLD {
            return 0;
        }
        let estimate = mobile.estimate.load(Ordering::Relaxed) as usize;
        if estimate == 0 {
            return 0; // Explicit initialWindowsSize.
        }
        let gate = &mobile.gate;
        if !self.active {
            self.active = stream.track_reader(&gate.readers);
            if !self.active {
                return 0;
            }
        }
        // A BDP measurement covers the entire connection. Applying it
        // independently to every call lets the first stream spend all the
        // growth credit before its siblings have completed their first RTT.
        let share = gate.extra / gate.readers.load(Ordering::Relaxed).max(1);
        estimate.min(gate.opening + share)
    }
}

// Keep a single blocked call to about one DATA frame. As on the standard
// path, a short write ends on a Hunk boundary.
pub(super) const WRITE_LIMIT: usize = 16 * 1024;

struct ChargedHunk {
    wire: Vec<u8>,
    _charge: Reservation,
}

impl AsRef<[u8]> for ChargedHunk {
    fn as_ref(&self) -> &[u8] {
        &self.wire
    }
}

pub(super) struct WriteWait {
    bytes: usize,
    ready: Pin<Box<dyn Future<Output = bool> + Send>>,
}

// Keep the charge with the final Bytes slice, even if the stream is
// cancelled while h2 still holds a DATA frame. A pending notification
// itself owns no quota, so a cancelled writer cannot strand a grant.
pub(super) fn poll_hunk(
    budget: &Budget,
    wait: &mut Option<WriteWait>,
    tx: &mut SendStream<Bytes>,
    cx: &mut Context<'_>,
    input: &[u8],
) -> Poll<io::Result<Bytes>> {
    // Five-byte gRPC header, protobuf key and at most three length bytes.
    let bytes = input.len() + 9;
    if wait.as_ref().is_some_and(|w| w.bytes != bytes) {
        *wait = None;
    }
    loop {
        if let Some(waiting) = wait {
            if tx.poll_reset(cx).is_ready() {
                *wait = None;
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            let fits = ready!(waiting.ready.as_mut().poll(cx));
            *wait = None;
            if !fits {
                return Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()));
            }
        }
        // A peer advertising a zero stream window must not be able to
        // fill the Core's shared send budget. Check for one byte first.
        tx.reserve_capacity(1);
        if tx.capacity() == 0 && !matches!(ready!(tx.poll_capacity(cx)), Some(Ok(_))) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(mut charge) = budget.try_reserve(Category::GrpcTx, bytes) {
            let wire = super::framing::encode_hunk(input);
            charge.shrink_to(wire.capacity());
            return Poll::Ready(Ok(Bytes::from_owner(ChargedHunk {
                wire,
                _charge: charge,
            })));
        }
        tx.reserve_capacity(0);
        *wait = Some(WriteWait {
            bytes,
            ready: Box::pin(budget.wait_available(Category::GrpcTx, bytes)),
        });
    }
}

// Distinct resource type keeps XHTTP and gRPC read gates independent.
#[derive(Debug)]
struct GrpcGate {
    unread: Arc<ReadGate>,
    readers: Arc<AtomicUsize>,
    opening: usize,
    extra: usize,
}

#[derive(Debug)]
pub(super) struct Mobile {
    pub streams: Arc<ConnectionStreams>,
    pub estimate: Arc<AtomicU32>,
    gate: Arc<GrpcGate>,
    _connection: Reservation,
}

pub(super) fn initial(budget: &Budget) -> u32 {
    if budget.is_low_memory() {
        24 << 10
    } else {
        48 << 10
    }
}

impl Mobile {
    pub fn acquire(budget: &Budget) -> Result<Option<Self>, TransportError> {
        if !budget.is_mobile() {
            return Ok(None);
        }
        let reserve = |bytes| {
            budget
                .try_reserve(Category::Grpc, bytes)
                .ok_or_else(|| TransportError::Grpc("gRPC mobile pool budget exhausted".to_owned()))
        };
        let connection = reserve(CONNECTION_BYTES)?;
        let gate = budget.shared(|| {
            // Share the bandwidth-delay product across all nodes. A 40 ms
            // link at 400 Mbit/s needs 2 MB in flight even if one call is
            // carrying all the traffic. Credit is not an allocation: the
            // socket reader still charges DATA against the Core on arrival.
            // Leave a 4 MiB Hunk and 512 KiB of connection, partial-frame
            // and decoder overhead outside the unread gate in both profiles.
            let limit = budget.limit(Category::Grpc) - (4 << 20) - (512 << 10);
            let opening = initial(budget) as usize;
            // Leave room for 24 paused calls and two control exchanges even
            // when every active reader stops with a fully grown window.
            let extra = limit - opening * 26;
            Arc::new(GrpcGate {
                unread: ReadGate::mobile(limit, opening, extra),
                readers: Arc::new(AtomicUsize::new(0)),
                opening,
                extra,
            })
        });
        Ok(Some(Self {
            streams: ConnectionStreams::new(Arc::clone(&gate.unread)),
            gate,
            estimate: Arc::new(AtomicU32::new(0)),
            _connection: connection,
        }))
    }
}

pub(super) fn windows(budget: &Budget) -> (u32, u32) {
    // Keep explicit stream settings clamped as before. Connection credit
    // must accommodate a fast reader plus a batch of outstanding refunds.
    if budget.is_low_memory() || budget.under_pressure() {
        (128 << 10, 2 << 20)
    } else {
        (256 << 10, 6 << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::xhttp::read_gate::FrameCounter;

    fn receive(node: &Mobile, id: u32, mut bytes: usize) {
        let mut frame = vec![0; 9 + (16 << 10)];
        frame[5..9].copy_from_slice(&id.to_be_bytes());
        let mut counter = FrameCounter::default();
        while bytes > 0 {
            let len = bytes.min(16 << 10);
            frame[1..3].copy_from_slice(&(len as u16).to_be_bytes());
            assert_eq!(counter.observe(&node.streams, &frame[..9 + len]), len);
            bytes -= len;
        }
    }

    #[test]
    fn mobile_wire_allowance_preserves_maximum_hunk_and_global_limits() {
        for (budget, limit, gate) in [
            (Budget::mobile(), 24 << 20, 6 << 20),
            (Budget::low_memory(), 16 << 20, 1536 << 10),
        ] {
            let nodes: Vec<_> = (0..40)
                .map(|_| Mobile::acquire(&budget).unwrap().unwrap())
                .collect();
            assert_eq!(nodes[0].gate.extra + 26 * nodes[0].gate.opening, gate);
            let _queued = budget.try_reserve(Category::Grpc, gate).unwrap();
            let _decoder = budget
                .try_reserve(Category::Grpc, (4 << 20) + 5 + (16 << 10))
                .unwrap();
            assert_eq!(budget.snapshot().limit, limit);
            assert!(budget.try_reserve(Category::Grpc, 512 << 10).is_none());
        }
    }

    #[test]
    fn hundred_quiet_calls_leave_all_growth_for_twenty_four_downloads() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let nodes: Vec<_> = (0..40)
                .map(|_| Mobile::acquire(&budget).unwrap().unwrap())
                .collect();
            for node in &nodes {
                node.estimate.store(3 << 20, Ordering::Relaxed);
            }
            let mut quiet: Vec<_> = (0..100).map(|_| Demand::default()).collect();
            let mut held = Vec::new();
            for (i, request) in quiet.iter_mut().enumerate() {
                let node = &nodes[i % nodes.len()];
                let id = (i as u32 + 1) * 2 + 1;
                let stream = node.streams.register(id);
                receive(node, id, 20 << 10);
                assert!(!request.upload(20 << 10));
                request.record(20 << 10);
                assert_eq!(
                    stream.consumed_with_estimate(20 << 10, request.estimate(node, &stream)),
                    (20 << 10, 0)
                );
                held.push(stream);
            }
            let gate = &nodes[0].gate;
            assert_eq!(gate.readers.load(Ordering::Relaxed), 0);
            let streams: Vec<_> = nodes[..24]
                .iter()
                .map(|node| node.streams.register(1))
                .collect();
            let mut bulk: Vec<_> = (0..24).map(|_| Demand::default()).collect();
            for (i, request) in bulk.iter_mut().enumerate() {
                request.record(BULK_THRESHOLD);
                assert!(request.estimate(&nodes[i], &streams[i]) > gate.opening);
            }
            let mut granted = 0;
            for (i, request) in bulk.iter_mut().enumerate() {
                let estimate = request.estimate(&nodes[i], &streams[i]);
                receive(&nodes[i], 1, gate.opening);
                let (_, extra) = streams[i].consumed_with_estimate(gate.opening, estimate);
                assert_eq!(extra, gate.extra / 24);
                granted += extra;
                receive(&nodes[i], 1, gate.opening + extra);
            }
            assert!(granted <= gate.extra);
            assert_eq!(gate.unread.unread(), gate.opening * 24 + granted);
            let control = nodes[39].streams.register(1);
            receive(&nodes[39], 1, 1024);
            assert!(!gate.unread.is_closed());
            assert_eq!(control.consumed(1024), (1024, 0));
            drop(streams);
            drop(bulk);
            assert_eq!(gate.unread.unread(), 0);
            assert_eq!(gate.readers.load(Ordering::Relaxed), 0);
            let next = nodes[39].streams.register(205);
            receive(&nodes[39], 205, gate.opening);
            assert_eq!(
                next.consumed_with_estimate(gate.opening, gate.opening + gate.extra)
                    .1,
                gate.extra
            );
        }
    }

    #[test]
    fn a_duplex_call_can_grow_after_a_short_response_but_static_calls_cannot() {
        let budget = Budget::mobile();
        let mobile = Mobile::acquire(&budget).unwrap().unwrap();
        let call = mobile.streams.register(1);
        receive(&mobile, 1, 32);
        let mut demand = Demand::default();
        demand.record(32);
        assert_eq!(
            call.consumed_with_estimate(32, demand.estimate(&mobile, &call))
                .1,
            0
        );
        assert!(demand.upload(BULK_THRESHOLD));
        assert_eq!(demand.estimate(&mobile, &call), 0);
        mobile.estimate.store(128 << 10, Ordering::Relaxed);
        assert_eq!(
            call.consumed_with_estimate(0, demand.estimate(&mobile, &call))
                .1,
            80 << 10
        );
        assert!(!demand.upload(BULK_THRESHOLD));
    }

    #[test]
    fn one_unread_limit_per_core_for_forty_grpc_nodes() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let nodes: Vec<_> = (0..40)
                .map(|_| Mobile::acquire(&budget).unwrap().unwrap())
                .collect();
            assert!(Arc::ptr_eq(
                nodes[0].streams.gate(),
                nodes[39].streams.gate()
            ));
            let independent = Mobile::acquire(&Budget::mobile()).unwrap().unwrap();
            assert!(!Arc::ptr_eq(
                nodes[0].streams.gate(),
                independent.streams.gate()
            ));
            assert_eq!(budget.snapshot().used, CONNECTION_BYTES * 40);
            drop(nodes);
            assert_eq!(budget.snapshot().used, 0);
        }
    }
}
