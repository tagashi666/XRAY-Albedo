//! Bound QUIC credit before authentication. An inactive node holds only
//! the opening windows. Application progress earns per-stream receive
//! credit and a connection-wide send window, subject to the Core budget.
use super::HysteriaError;
use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::H3QuicConfig;
use quinn::{Connection, VarInt};

const KIB: usize = 1024;
const START: usize = 12 * KIB;
const ADMISSION_SPARE: usize = 512 * KIB;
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
    // Sum of live per-stream grants beyond the initial handshake credit.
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
    fn extend_receive(&mut self, connection: &Connection, wanted: usize, spare: usize) -> bool {
        let wanted = wanted.min(usize::try_from(self.max_conn).unwrap_or(usize::MAX));
        if wanted <= self.receive {
            return true;
        }
        if !self
            .charge
            .try_grow_preserving(wanted - self.receive, spare)
        {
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
        let initial = self.initial_stream();
        let previous = self.outstanding + streams.saturating_sub(1) * initial;
        // A caller-specified MAX_DATA ceiling can leave no safe room
        // for even the first response byte. Refuse that slot promptly.
        let max = usize::try_from(self.max_conn).unwrap_or(usize::MAX);
        if streams > 1 && previous >= max - max / 8 {
            return Err(HysteriaError::SessionLimit);
        }
        let wanted = (previous + initial) * 5 / 4;
        if !self.extend_receive(connection, wanted, 0) {
            return Err(HysteriaError::SessionLimit);
        }
        Ok(())
    }

    fn initial_stream(&self) -> usize {
        self.max_stream.min(BULK_THRESHOLD as u64) as usize
    }

    // Each increase requires new application progress. One initial sample
    // earns the original 96/48 KiB, then follow sustained traffic up to the
    // profile ceiling. Leave room for ordinary sessions in either direction.
    fn target(&self, bytes: usize) -> usize {
        if bytes < BULK_THRESHOLD {
            return 0;
        }
        let (first, max) = if self.budget.is_low_memory() {
            (48 * KIB, 1024 * KIB)
        } else {
            (96 * KIB, 2048 * KIB)
        };
        bytes.saturating_mul(2).clamp(first, max)
    }

    fn allowance(&self) -> usize {
        self.budget
            .limit(Category::Hy2)
            .saturating_sub(self.budget.snapshot().by_category[Category::Hy2 as usize])
            .saturating_sub(ADMISSION_SPARE)
            / 2
    }

    pub(super) fn upload(&mut self, connection: &Connection, bytes: usize) {
        if self.budget.under_pressure() {
            return;
        }
        // FIN does not discard unacknowledged writes. Keep the high-water
        // charge through retransmissions and reuse it for later uploads.
        let wanted = (START + self.target(bytes)).min(self.send + self.allowance());
        if wanted > self.send
            && self
                .charge
                .try_grow_preserving(wanted - self.send, ADMISSION_SPARE)
        {
            self.send = wanted;
            connection.set_send_window(wanted as u64);
        }
    }

    // Work in terms of actual outstanding credit, including readers that
    // made progress earlier and are now parked. Never assume that their
    // advertised MAX_STREAM_DATA can be reduced when another slot opens.
    fn offer(&self, streams: usize, held: usize, bytes: usize, allowance: usize) -> usize {
        let initial = self.initial_stream();
        let other = self.outstanding - held + streams * initial;
        let ceiling = usize::try_from(self.max_conn).unwrap_or(usize::MAX);
        let capacity = ceiling.min(self.receive + allowance) * 4 / 5;
        // Reserve headroom for 16 more handshake windows, scaled down
        // when an explicit MAX_DATA limit is unusually small.
        let spare = (16 * initial).min(ceiling / 5);
        let usable = capacity.min(ceiling.saturating_sub(ceiling / 5 + spare));
        let stream_cap = usize::try_from(self.max_stream).unwrap_or(usize::MAX);
        // A warm connection has already paid for its high-water mark.
        // A new reader can use its free share after the first sample
        // instead of repeating every round trip of the previous ramp.
        let paid = if bytes >= BULK_THRESHOLD {
            (self.receive * 4 / 5).saturating_sub(other).min(512 * KIB)
        } else {
            0
        };
        self.target(bytes)
            .max(paid)
            .min(stream_cap.saturating_sub(initial))
            .min(usable.saturating_sub(other))
            .min(usable / streams)
            .max(held)
    }

    pub(super) fn download(
        &mut self,
        connection: &Connection,
        streams: usize,
        recv: &mut quinn::RecvStream,
        held: &mut usize,
        bytes: usize,
    ) {
        if self.budget.under_pressure() {
            return;
        }
        let mut offer = self.offer(streams, *held, bytes, self.allowance());
        if offer <= *held {
            return;
        }
        let total = streams * self.initial_stream() + self.outstanding + offer - *held;
        if !self.extend_receive(connection, (total * 5).div_ceil(4), ADMISSION_SPARE) {
            // Another category can exhaust the Core between snapshot and
            // reservation. Only reuse credit that is already paid for.
            offer = self.offer(streams, *held, bytes, 0);
        }
        if offer > *held
            && recv
                .set_receive_window(VarInt::from_u32((self.initial_stream() + offer) as u32))
                .is_ok()
        {
            self.outstanding += offer - *held;
            *held = offer;
        }
    }

    pub(super) fn release(&mut self, held: usize) {
        self.outstanding -= held;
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
            let extra = windows.target(BULK_THRESHOLD);
            assert_eq!(extra, 48 * KIB);
            // Four parked readers own the full grant. Simulate refusal
            // of every subsequent connection-level growth request.
            windows.receive = 4 * (extra + BULK_THRESHOLD) * 5 / 4;
            windows.outstanding = 4 * extra;
            for streams in 5..=16 {
                assert_eq!(windows.offer(streams, 0, 512 * KIB, 0), 0);
                assert_eq!(windows.offer(streams, extra, 512 * KIB, 0), extra);
            }
            windows.release(extra);
            assert_eq!(windows.offer(4, 0, 512 * KIB, 0), extra);
            assert_eq!(windows.outstanding, 3 * extra);
        });
    }

    #[test]
    fn mobile_bulk_progress_respects_explicit_limits_and_spare_capacity() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let mut windows = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let first = windows.target(BULK_THRESHOLD);
                assert_eq!(
                    first,
                    if budget.is_low_memory() {
                        48 * KIB
                    } else {
                        96 * KIB
                    }
                );
                let next = windows.offer(1, 0, 256 * KIB, windows.allowance());
                assert!(next > first);
                assert_eq!(windows.offer(1, 0, 0, windows.allowance()), 0);
                windows.max_stream = (BULK_THRESHOLD + 333) as u64;
                assert_eq!(windows.offer(1, 0, 256 * KIB, windows.allowance()), 333);
                windows.max_conn = START as u64;
                assert_eq!(windows.offer(1, 0, 256 * KIB, windows.allowance()), 0);
                let used = budget.snapshot().used;
                let _busy = budget
                    .try_reserve(
                        Category::Hy2,
                        budget.limit(Category::Hy2) - used - 512 * KIB,
                    )
                    .unwrap();
                assert_eq!(windows.allowance(), 0);
            });
        }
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
