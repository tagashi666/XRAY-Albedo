//! Bound QUIC credit before authentication. An inactive node holds only
//! the opening windows. Bulk data on that connection can borrow a larger
//! pair once, even when many TCP streams share the same QUIC connection.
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
    users: usize,
    receive: usize,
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
            users: 0,
            receive: START,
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
        let wanted = START + streams.saturating_sub(1) * (BULK_THRESHOLD * 5 / 4);
        if !self.extend_receive(connection, wanted) {
            return Err(HysteriaError::SessionLimit);
        }
        self.offer(connection, streams);
        Ok(())
    }

    fn offer(&self, connection: &Connection, streams: usize) {
        let per_stream = ((self.receive * 4 / 5) / streams.max(1)).max(BULK_THRESHOLD);
        let window = (per_stream as u64).min(self.max_stream);
        connection.set_stream_receive_window(VarInt::from_u64(window).expect("bounded Hy2 window"));
    }

    pub(super) fn join(&mut self, connection: &Connection, streams: usize) {
        self.users += 1;
        if self.users != 1 || self.budget.under_pressure() {
            return;
        }
        let extra = if self.budget.is_low_memory() { 48 } else { 96 } * KIB;
        let free = self
            .budget
            .limit(Category::Hy2)
            .saturating_sub(self.budget.snapshot().by_category[Category::Hy2 as usize]);
        // Keep room for more ordinary streams even during a large upload.
        let extra = extra.min(free.saturating_sub(512 * KIB) / 2);
        if extra > 0 && self.charge.try_grow(extra) {
            self.send += extra;
            connection.set_send_window(self.send as u64);
            self.extend_receive(connection, START + extra);
        }
        self.offer(connection, streams);
    }

    pub(super) fn leave(&mut self, connection: &Connection) {
        self.users -= 1;
        if self.users == 0 {
            self.charge
                .shrink_to(self.charge.bytes() - (self.send - START));
            self.send = START;
            connection.set_send_window(START as u64);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
