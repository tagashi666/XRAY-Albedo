//! Bound QUIC credit before authentication. An inactive node holds only
//! the opening windows. Application progress earns per-stream receive
//! credit and a connection-wide send window, subject to the Core budget.
use super::HysteriaError;
use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::H3QuicConfig;
use quinn::{Connection, VarInt};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const KIB: usize = 1024;
const START: usize = 8 * KIB;
const OPENING: usize = 4 * KIB;
const ADMISSION_SPARE: usize = 512 * KIB;
pub(super) const DATAGRAM_QUEUE: usize = 8 * KIB;
const CONNECTION: usize = 8 * KIB + 2 * DATAGRAM_QUEUE + 2 * START;
pub(super) const BULK_THRESHOLD: usize = OPENING;
// In a fan-out, a small request/response on each of 150 nodes should not
// buy a lifetime bulk window on all of them. Recheck after four complete
// connection windows, even before the normal 64 KiB sample.
pub(super) const FANOUT_THRESHOLD: usize = 4 * START;

// MAX_DATA cannot be revoked when a download ends. Without independent
// ceilings a warmed-up ChromeParrot session (15 MiB maximum) spends the
// entire Core allowance on receive credit and future uploads stay at START.
// Limit fan-out growth to 5 MiB (2000 KiB on LowMemory). Ordinary admission
// can use the rest even while all the bulk permits are held. At 40 nodes,
// 324 streams cost at most 40 * 40 + (324 - 40) * 5 KiB on Mobile.
struct Growth {
    downloads: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    download_limit: usize,
    upload_limit: usize,
}

impl Growth {
    fn new(budget: &Budget) -> Arc<Self> {
        let unit = if budget.is_low_memory() { 400 } else { 1024 } * KIB;
        Self::with_limits(3 * unit, 2 * unit)
    }

    fn with_limits(download_limit: usize, upload_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            downloads: Arc::new(Semaphore::new(download_limit)),
            uploads: Arc::new(Semaphore::new(upload_limit)),
            download_limit,
            upload_limit,
        })
    }
}

/// Called once on a fresh Core budget when its configuration has exactly
/// one Hysteria outbound. A single live dial on a multi-node profile does
/// not qualify. Up to 128 openings need 640 KiB plus connection overhead.
/// Keep 1 MiB for those and replacement handshakes, and the same independent
/// 2 MiB upload pool. The total and category limits are unchanged.
#[doc(hidden)]
pub fn configure_single_outbound(budget: &Budget, max_streams: u32) {
    if budget.is_mobile() && !budget.is_low_memory() && max_streams <= 128 {
        budget.shared(|| Growth::with_limits(5 << 20, 2 << 20));
    }
}

// Applied after ChromeParrot fills in transport parameters. Keep a smaller
// explicit wire limit, and leave the desktop configuration unchanged.
pub(crate) fn mobile_quic_config(config: &mut H3QuicConfig) {
    if Budget::current().is_mobile() {
        config.initial_stream_receive_window =
            config.initial_stream_receive_window.min(OPENING as u64);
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
    growth: Arc<Growth>,
    download_permit: Option<OwnedSemaphorePermit>,
    upload_permit: Option<OwnedSemaphorePermit>,
    receive: usize,
    // Sum of live per-stream grants beyond the initial handshake credit.
    outstanding: usize,
    readers: usize,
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
            growth: budget.shared(|| Growth::new(&budget)),
            download_permit: None,
            upload_permit: None,
            budget,
            charge,
            receive: populated
                .initial_connection_receive_window
                .min(START as u64) as usize,
            outstanding: 0,
            readers: 0,
            send: START,
            max_stream: populated.initial_stream_receive_window,
            max_conn: populated.initial_connection_receive_window,
        }))
    }

    // MAX_DATA already sent cannot be taken back. Keep the high-water
    // receive grant charged until the connection closes, and reuse it
    // across streams rather than repeatedly shrinking and readvertising it.
    fn extend_receive(&mut self, connection: &Connection, wanted: usize, bulk: bool) -> bool {
        let before = self.receive;
        if !self.reserve_receive(wanted, bulk) {
            return false;
        }
        if self.receive > before {
            connection.set_receive_window(VarInt::from_u32(self.receive as u32));
        }
        true
    }

    fn reserve_receive(&mut self, wanted: usize, bulk: bool) -> bool {
        let wanted = wanted.min(usize::try_from(self.max_conn).unwrap_or(usize::MAX));
        if wanted <= self.receive {
            return true;
        }
        let delta = wanted - self.receive;
        let granted = if bulk {
            self.grow(delta, false)
        } else {
            self.charge.try_grow(delta)
        };
        if !granted {
            return false;
        }
        self.receive = wanted;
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
        if !self.extend_receive(connection, wanted, false) {
            return Err(HysteriaError::SessionLimit);
        }
        Ok(())
    }

    fn initial_stream(&self) -> usize {
        self.max_stream.min(OPENING as u64) as usize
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
        } else if self.growth.download_limit > 3 << 20 {
            (96 * KIB, 4 << 20)
        } else {
            (96 * KIB, 2048 * KIB)
        };
        bytes.saturating_mul(2).clamp(first, max)
    }

    fn allowance(&self, upload: bool) -> usize {
        let free = self
            .budget
            .limit(Category::Hy2)
            .saturating_sub(self.budget.snapshot().by_category[Category::Hy2 as usize])
            .saturating_sub(ADMISSION_SPARE);
        // One owner in Budget::shared and exactly one in each live Windows.
        // Size a new grant by the number of authenticated or dialing nodes,
        // not every node in the configuration. Permit acquisition below is
        // authoritative even if another node races this sizing hint.
        let nodes = Arc::strong_count(&self.growth).saturating_sub(1).max(1);
        let (pool, held, limit) = if upload {
            (
                &self.growth.uploads,
                &self.upload_permit,
                self.growth.upload_limit,
            )
        } else {
            (
                &self.growth.downloads,
                &self.download_permit,
                self.growth.download_limit,
            )
        };
        let used = held.as_ref().map_or(0, OwnedSemaphorePermit::num_permits);
        free.min(pool.available_permits())
            .min((limit / nodes).saturating_sub(used))
    }

    fn growing(&self, bytes: usize) -> bool {
        (bytes >= FANOUT_THRESHOLD || Arc::strong_count(&self.growth) <= 2)
            && !self.budget.under_pressure()
    }

    fn grow(&mut self, delta: usize, upload: bool) -> bool {
        let (pool, held) = if upload {
            (&self.growth.uploads, &mut self.upload_permit)
        } else {
            (&self.growth.downloads, &mut self.download_permit)
        };
        let Ok(grant) = Arc::clone(pool).try_acquire_many_owned(delta as u32) else {
            return false;
        };
        if !self.charge.try_grow_preserving(delta, ADMISSION_SPARE) {
            return false;
        }
        match held {
            Some(existing) => existing.merge(grant),
            None => *held = Some(grant),
        }
        true
    }

    // Independent QUIC controllers don't know that many nodes may share a
    // bottleneck. Don't enlarge an already congested path's send buffer.
    // New samples can resume growth as soon as the queue drains.
    fn queue_is_building(nodes: usize, rtt: std::time::Duration, min: std::time::Duration) -> bool {
        nodes >= 16
            && !min.is_zero()
            && rtt >= std::time::Duration::from_millis(100)
            && rtt > min + min / 4
    }

    pub(super) fn upload(&mut self, connection: &Connection, bytes: usize) {
        if !self.growing(bytes) {
            return;
        }
        // FIN does not discard unacknowledged writes. Keep the high-water
        // charge through retransmissions and reuse it for later uploads.
        let wanted = (START + self.target(bytes)).min(self.send + self.allowance(true));
        if wanted <= self.send {
            return;
        }
        let nodes = Arc::strong_count(&self.growth).saturating_sub(1);
        if nodes >= 16 {
            let path = connection.stats().path;
            if Self::queue_is_building(nodes, path.rtt, path.min_rtt) {
                return;
            }
        }
        if self.grow(wanted - self.send, true) {
            self.send = wanted;
            connection.set_send_window(wanted as u64);
        }
    }

    // Keep the handshake part of the high-water mark for future opens.
    // Otherwise after N -> 1 streams a single reader can absorb the old
    // opening credit, and 1 -> N buys it again outside the bulk pool.
    // MAX_DATA includes 5/4 headroom; stream grants use the inverse ratio.
    fn admission_credit(&self, streams: usize) -> usize {
        let bulk = self
            .download_permit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits);
        (streams * self.initial_stream()).max((self.receive - bulk) * 4 / 5)
    }

    // Work in terms of actual outstanding credit, including readers that
    // made progress earlier and are now parked. Never assume that their
    // advertised MAX_STREAM_DATA can be reduced when another slot opens.
    fn offer(&self, streams: usize, held: usize, bytes: usize, allowance: usize) -> usize {
        let initial = self.initial_stream();
        let other = self.outstanding - held + self.admission_credit(streams);
        let ceiling = usize::try_from(self.max_conn).unwrap_or(usize::MAX);
        let capacity = ceiling.min(self.receive + allowance) * 4 / 5;
        // Reserve headroom for 16 more handshake windows, scaled down
        // when an explicit MAX_DATA limit is unusually small.
        let spare = (16 * initial).min((ceiling / 5).max(initial));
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
            // Opening windows already cover silent sockets. Only readers
            // actually using extra credit should divide the bulk share.
            .min(usable / (self.readers + usize::from(held == 0)).max(1))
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
        if !self.growing(bytes) {
            return;
        }
        let mut offer = self.offer(streams, *held, bytes, self.allowance(false));
        if offer <= *held {
            return;
        }
        let total = self.admission_credit(streams) + self.outstanding + offer - *held;
        if !self.extend_receive(connection, (total * 5).div_ceil(4), true) {
            // Another category can exhaust the Core between snapshot and
            // reservation. Only reuse credit that is already paid for.
            offer = self.offer(streams, *held, bytes, 0);
        }
        if offer > *held
            && recv
                .set_receive_window(VarInt::from_u32((self.initial_stream() + offer) as u32))
                .is_ok()
        {
            self.readers += usize::from(*held == 0);
            self.outstanding += offer - *held;
            *held = offer;
        }
    }

    pub(super) fn release(&mut self, held: usize) {
        self.outstanding -= held;
        self.readers -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_rtt_alone_does_not_prevent_upload_growth() {
        let ms = std::time::Duration::from_millis;
        assert!(!Windows::queue_is_building(1, ms(300), ms(120)));
        assert!(!Windows::queue_is_building(40, ms(140), ms(120)));
        assert!(Windows::queue_is_building(40, ms(240), ms(120)));
        assert!(!Windows::queue_is_building(40, ms(120), ms(120)));
    }

    #[test]
    fn short_exchanges_do_not_fill_the_budget_during_large_fanout() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let mut nodes = Vec::new();
            for _ in 0..150 {
                let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                if node.growing(16 * KIB) {
                    // A first dial might finish before the others start.
                    assert!(nodes.is_empty());
                    assert!(node.reserve_receive(START + 120 * KIB, true));
                    assert!(node.grow(96 * KIB, true));
                }
                nodes.push(node);
            }
            assert!(nodes.iter().all(|node| node.growing(FANOUT_THRESHOLD)));
            assert_eq!(budget.snapshot().denied, 0);
            assert!(budget.snapshot().used < budget.limit(Category::Hy2) - ADMISSION_SPARE);
        });
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn bulk_in_both_directions_leaves_room_for_torrent_and_fresh_streams() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let config = H3QuicConfig {
                    chrome_parrot: true,
                    ..Default::default()
                };
                let mut nodes: Vec<_> = (0..40)
                    .map(|_| Windows::acquire(&config).unwrap().unwrap())
                    .collect();
                for upload in [false, true] {
                    for node in &mut nodes {
                        let grant = node.allowance(upload);
                        assert!(grant >= 12 * KIB);
                        if upload {
                            assert!(node.grow(grant, true));
                        } else {
                            assert!(node.reserve_receive(START + grant, true));
                        }
                        assert_eq!(node.allowance(upload), 0);
                    }
                }
                // 200 silent streams, 80 slow downloads, 24 uploads and
                // 20 probes. Include the admission high-water of all nodes.
                for (i, node) in nodes.iter_mut().enumerate() {
                    let streams = if i < 4 { 9 } else { 8 };
                    assert!(node.charge.try_grow(streams * OPENING * 5 / 4 - START));
                }
                assert_eq!(budget.snapshot().denied, 0);
                assert!(budget.snapshot().peak <= budget.limit(Category::Hy2));
                drop(nodes);
                assert_eq!(budget.snapshot().used, 0);
                let node = Windows::acquire(&config).unwrap().unwrap();
                assert_eq!(node.allowance(false), node.growth.download_limit);
                assert_eq!(node.allowance(true), node.growth.upload_limit);
            });
        }
    }

    #[test]
    fn dedicated_connection_keeps_every_opening_and_a_replacement_after_bulk() {
        for (budget, streams, limit) in [
            (Budget::mobile(), 128, 5 << 20),
            (Budget::mobile(), 129, 3 << 20),
            (Budget::low_memory(), 64, 1200 * KIB),
        ] {
            configure_single_outbound(&budget, streams);
            budget.sync_scope(|| {
                let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                assert_eq!(node.allowance(false), limit);
                assert!(node.grow(limit, false));
                let up = node.growth.upload_limit;
                assert_eq!(node.allowance(true), up);
                assert!(node.grow(up, true));
                assert!(node.charge.try_grow(streams as usize * OPENING * 5 / 4));
                let _replacement = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                assert_eq!(budget.snapshot().denied, 0);
            });
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn repeated_opening_waves_never_become_unmetered_bulk_credit() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let opening = 64 * OPENING;
                let bulk = 128 * KIB;
                assert!(node.reserve_receive(opening * 5 / 4, false));
                assert_eq!(node.offer(1, 0, 512 * KIB, 0), 0);
                assert_eq!(node.offer(1, 0, 512 * KIB, bulk * 5 / 4), bulk);
                let total = node.admission_credit(1) + bulk;
                assert!(node.reserve_receive(total * 5 / 4, true));
                let charged = budget.snapshot().used;
                for _ in 0..10 {
                    // The single reader owns all paid growth. Re-open
                    // 63 siblings before it releases the receive half.
                    let grant = node.offer(1, 0, 1024 * KIB, 0);
                    assert_eq!(grant, bulk);
                    node.outstanding = grant;
                    node.readers = 1;
                    assert!(node.reserve_receive((opening + grant) * 5 / 4, false));
                    assert_eq!(node.offer(64, 0, 512 * KIB, 0), 0);
                    node.release(grant);
                    assert_eq!(budget.snapshot().used, charged);
                }
            });
        }
    }

    #[test]
    fn one_bulk_allowance_cannot_be_re_advertised_on_every_stream_change() {
        let budget = Budget::low_memory();
        budget.sync_scope(|| {
            let mut windows = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let extra = windows.target(BULK_THRESHOLD);
            assert_eq!(extra, 48 * KIB);
            // Four parked readers own the full grant. Simulate refusal
            // of every subsequent connection-level growth request.
            assert!(windows.reserve_receive(4 * OPENING * 5 / 4, false));
            assert!(windows.reserve_receive(4 * (extra + OPENING) * 5 / 4, true));
            windows.outstanding = 4 * extra;
            windows.readers = 4;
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
                let next = windows.offer(1, 0, 256 * KIB, windows.allowance(false));
                assert!(next > first);
                assert_eq!(windows.offer(1, 0, 0, windows.allowance(false)), 0);
                windows.max_stream = (OPENING + 333) as u64;
                assert_eq!(
                    windows.offer(1, 0, 256 * KIB, windows.allowance(false)),
                    333
                );
                windows.max_conn = START as u64;
                assert_eq!(windows.offer(1, 0, 256 * KIB, windows.allowance(false)), 0);
                let used = budget.snapshot().used;
                let _busy = budget
                    .try_reserve(
                        Category::Hy2,
                        budget.limit(Category::Hy2) - used - 512 * KIB,
                    )
                    .unwrap();
                assert_eq!(windows.allowance(false), 0);
                assert_eq!(windows.allowance(true), 0);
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
                    assert_eq!(wire.initial_stream_receive_window, OPENING as u64);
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
