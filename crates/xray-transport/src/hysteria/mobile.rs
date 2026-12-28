//! Bound QUIC credit before authentication. An inactive node holds only
//! the opening windows. Each direction of a bulk transfer can expand its
//! own window once, shared by every TCP stream on the QUIC connection.
use super::HysteriaError;
use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::H3QuicConfig;
use quinn::{Connection, VarInt};

const KIB: usize = 1024;
const START: usize = 12 * KIB;
pub(super) const DATAGRAM_QUEUE: usize = 8 * KIB;
const CONNECTION: usize = 8 * KIB + 2 * DATAGRAM_QUEUE + 2 * START;
pub(super) const BULK_THRESHOLD: usize = 8 * KIB;

// Applied after ChromeParrot fills in transport parameters. Keep a smaller
// explicit wire limit, and leave the desktop configuration unchanged.
pub(crate) fn mobile_quic_config(config: &mut H3QuicConfig) {
    if Budget::current().is_mobile() {
        config.initial_stream_receive_window = config
            .initial_stream_receive_window
            .min(BULK_THRESHOLD as u64);
        config.initial_connection_receive_window =
            config.initial_connection_receive_window.min(START as u64);
    }
}

pub(crate) fn mobile_send_window() -> u64 {
    if Budget::current().is_mobile() {
        START as u64
    } else {
        2 * 1024 * 1024
    }
}

pub(super) struct Windows {
    budget: Budget,
    charge: Reservation,
    receive: usize,
    // Older streams can keep MAX_STREAM_DATA after a smaller offer.
    // Track their combined extra credit until no earlier slot survives.
    outstanding: usize,
    send: usize,
    max_stream: u64,
    max_conn: u64,
}

impl Windows {
    pub(super) fn acquire(config: &H3QuicConfig) -> Result<Option<Self>, HysteriaError> {
        let budget = Budget::current();
        if !budget.is_mobile() {
            return Ok(None);
        }
        let charge = budget
            .try_reserve(Category::Hy2, CONNECTION)
            .ok_or(HysteriaError::SessionLimit)?;
        let populated = config.populated();
        Ok(Some(Self {
            budget,
            charge,
            receive: populated
                .initial_connection_receive_window
                .min(START as u64) as usize,
            outstanding: 0,
            send: START,
            max_stream: populated.initial_stream_receive_window,
            max_conn: populated.initial_connection_receive_window,
        }))
    }

    // MAX_DATA already sent cannot be taken back. Keep the high-water
    // receive grant charged until the connection closes, and reuse it
    // across streams rather than repeatedly shrinking and readvertising it.
    fn extend_receive(&mut self, connection: &Connection, wanted: usize) -> bool {
        let wanted = wanted.min(usize::try_from(self.max_conn).unwrap_or(usize::MAX));
        if wanted <= self.receive {
            return true;
        }
        if !self.charge.try_grow(wanted - self.receive) {
            return false;
        }
        self.receive = wanted;
        connection.set_receive_window(VarInt::from_u32(wanted as u32));
        true
    }

    pub(super) fn admit(
        &mut self,
        connection: &Connection,
        streams: usize,
    ) -> Result<(), HysteriaError> {
        // A stopped reader cannot use up the credit needed for another
        // stream's response. Slots include handshakes still in progress.
        // Quinn sends a new MAX_DATA only after the application has
        // consumed 1/8 of the connection window. Leave room for that
        // threshold in addition to *all* stalled streams, or the one
        // live reader could run out of credit before the next update.
        if streams == 1 {
            self.outstanding = 0;
        }
        let initial = self.initial_stream();
        let previous = self.outstanding + streams.saturating_sub(1) * initial;
        // A caller-specified MAX_DATA ceiling can leave no safe room
        // for even the first response byte. Refuse that slot promptly.
        let max = usize::try_from(self.max_conn).unwrap_or(usize::MAX);
        if streams > 1 && previous >= max - max / 8 {
            return Err(HysteriaError::SessionLimit);
        }
        let wanted = (previous + initial) * 5 / 4;
        if !self.extend_receive(connection, wanted) {
            return Err(HysteriaError::SessionLimit);
        }
        // New streams start from the handshake grant. A past expansion
        // cannot be divided again when another reader joins later.
        connection.set_stream_receive_window(VarInt::from_u32(initial as u32));
        Ok(())
    }

    fn initial_stream(&self) -> usize {
        self.max_stream.min(BULK_THRESHOLD as u64) as usize
    }

    fn bulk_offer(&mut self, streams: usize, extra: usize) -> usize {
        let initial = self.initial_stream();
        // Raising Quinn's window applies to *all* open streams, not only
        // the reader crossing the bulk threshold. Include every slot.
        // A temporary spike in the stream count can leave MAX_DATA
        // large. Reuse at most one bulk allowance across such churn.
        let free = (self.receive * 4 / 5)
            .min(initial * streams + extra)
            .saturating_sub(self.outstanding);
        let per_stream = (free / streams).max(initial);
        let offer = self.max_stream.min(per_stream as u64) as usize;
        self.outstanding += (offer - initial) * streams;
        offer
    }

    pub(super) fn bulk(&mut self, connection: &Connection, streams: usize, upload: bool) {
        if self.budget.under_pressure() {
            return;
        }
        let extra = if self.budget.is_low_memory() { 48 } else { 96 } * KIB;
        let free = self
            .budget
            .limit(Category::Hy2)
            .saturating_sub(self.budget.snapshot().by_category[Category::Hy2 as usize]);
        // Keep room for more ordinary streams even during a large upload.
        let extra = extra.min(free.saturating_sub(512 * KIB) / 2);
        if upload {
            // FIN does not discard unacknowledged writes, and shrinking
            // Quinn's send window does not free them. Keep this grant
            // through retransmissions and reuse it for later uploads.
            let wanted = START + extra;
            if wanted > self.send && self.charge.try_grow(wanted - self.send) {
                self.send = wanted;
                connection.set_send_window(wanted as u64);
            }
        } else if self.outstanding == 0 {
            self.extend_receive(connection, START + extra);
            let offer = self.bulk_offer(streams, extra);
            connection.set_stream_receive_window(VarInt::from_u32(offer as u32));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_bulk_allowance_cannot_be_re_advertised_on_every_stream_change() {
        let budget = Budget::low_memory();
        budget.sync_scope(|| {
            let mut windows = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            windows.receive = 512 * KIB;
            let extra = 48 * KIB;
            assert!(windows.bulk_offer(2, extra) > BULK_THRESHOLD);
            assert_eq!(windows.outstanding, extra);
            for streams in 1..=16 {
                assert_eq!(windows.bulk_offer(streams, extra), BULK_THRESHOLD);
                assert_eq!(windows.outstanding, extra);
            }
        });
    }

    #[test]
    fn mobile_windows_apply_after_population_and_charge_only_dialled_nodes() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                for chrome_parrot in [false, true] {
                    let quic = H3QuicConfig {
                        chrome_parrot,
                        ..Default::default()
                    };
                    let mut wire = quic.populated().into_owned();
                    mobile_quic_config(&mut wire);
                    assert_eq!(wire.initial_connection_receive_window, START as u64);
                    assert_eq!(wire.initial_stream_receive_window, BULK_THRESHOLD as u64);
                    assert_eq!(mobile_send_window(), START as u64);
                    assert_eq!(budget.snapshot().used, 0);
                    let mut nodes: Vec<_> = (0..40)
                        .map(|_| Windows::acquire(&quic).unwrap().unwrap())
                        .collect();
                    assert_eq!(budget.snapshot().used, CONNECTION * 40);
                    nodes.truncate(1);
                    assert_eq!(budget.snapshot().used, CONNECTION);
                    let _all = budget
                        .try_reserve(Category::Hy2, budget.limit(Category::Hy2) - CONNECTION)
                        .unwrap();
                    assert!(matches!(
                        Windows::acquire(&quic),
                        Err(HysteriaError::SessionLimit)
                    ));
                }
            });
            assert_eq!(budget.snapshot().used, 0);
        }
    }
}
