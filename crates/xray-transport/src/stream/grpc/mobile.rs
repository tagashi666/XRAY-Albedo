//! Per-Core limits for HTTP/2 DATA, independent of XHTTP. Unread DATA
//! cannot consume the decoder's whole allowance. A single legal Hunk may
//! require 4 MiB despite the much smaller window on the wire.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{atomic::AtomicU32, Arc},
    task::{ready, Context, Poll},
};

use bytes::Bytes;
use h2::SendStream;

use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::xhttp::read_gate::{ConnectionStreams, ReadGate};
use crate::TransportError;

const CONNECTION_BYTES: usize = 8 * 1024;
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
struct GrpcGate(Arc<ReadGate>);

#[derive(Debug)]
pub(super) struct Mobile {
    pub streams: Arc<ConnectionStreams>,
    pub estimate: Arc<AtomicU32>,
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
            let limit = if budget.is_low_memory() {
                1 << 20
            } else {
                2 << 20
            };
            // Even fully grown calls leave room for 24 paused readers and
            // a new control request at the automatic opening window.
            Arc::new(GrpcGate(ReadGate::mobile(
                limit,
                initial(budget) as usize,
                limit * 3 / 8,
            )))
        });
        Ok(Some(Self {
            streams: ConnectionStreams::new(Arc::clone(&gate.0)),
            estimate: Arc::new(AtomicU32::new(0)),
            _connection: connection,
        }))
    }
}

pub(super) fn windows(budget: &Budget) -> (u32, u32) {
    // Four stream windows in flight. The connection refunds DATA on
    // arrival so unread streams remain bounded by the separate gate.
    if budget.is_low_memory() || budget.under_pressure() {
        (128 << 10, 512 << 10)
    } else {
        (256 << 10, 1 << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
