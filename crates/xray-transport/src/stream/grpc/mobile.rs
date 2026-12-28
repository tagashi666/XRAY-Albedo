//! Per-Core limits for HTTP/2 DATA, independent of XHTTP. Unread DATA
//! cannot consume the decoder's whole allowance. A single legal Hunk may
//! require 4 MiB despite the much smaller window on the wire.
use std::sync::Arc;

use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::xhttp::read_gate::{ConnectionStreams, ReadGate};
use crate::TransportError;

const CONNECTION_BYTES: usize = 8 * 1024;

// Distinct resource type keeps XHTTP and gRPC read gates independent.
struct GrpcGate(Arc<ReadGate>);

#[derive(Debug)]
pub(super) struct Mobile {
    pub streams: Arc<ConnectionStreams>,
    _connection: Reservation,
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
            Arc::new(GrpcGate(ReadGate::new(limit)))
        });
        Ok(Some(Self {
            streams: ConnectionStreams::new(Arc::clone(&gate.0)),
            _connection: connection,
        }))
    }
}

pub(super) fn windows(budget: &Budget) -> (u32, u32) {
    // At least three stalled stream windows and one live reader.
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
