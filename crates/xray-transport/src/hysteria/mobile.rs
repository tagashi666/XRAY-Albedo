//! Bound QUIC credit before authentication. An inactive node holds only
//! the opening windows. Application progress earns per-stream receive
//! credit and a connection-wide send window, subject to the Core budget.
use super::HysteriaError;
use crate::mobile_budget::{Budget, Category, Reservation};
use crate::stream::H3QuicConfig;
use quinn::{Connection, VarInt};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const KIB: usize = 1024;
const START: usize = 8 * KIB;
const OPENING: usize = 4 * KIB;
const MOBILE_OPENING: usize = 6 * KIB;
const ADMISSION_SPARE: usize = 512 * KIB;
pub(super) const DATAGRAM_QUEUE: usize = 8 * KIB;
// Incoming datagrams can arrive before an application opens UDP. Quinn
// queues outgoing datagrams only after the first local send. Cover that
// queue separately before enabling the first UDP session on Mobile.
const CONNECTION: usize = 8 * KIB + DATAGRAM_QUEUE + 2 * START;
const FANOUT_DOWNLOAD: usize = 9 * 1024 * KIB + 512 * KIB;

fn opening_cost(budget: &Budget) -> usize {
    CONNECTION + usize::from(budget.is_low_memory()) * DATAGRAM_QUEUE
}
pub(super) const BULK_THRESHOLD: usize = OPENING;
// In a fan-out, a small request/response on each of 150 nodes should not
// buy a lifetime bulk window on all of them. Recheck after four complete
// connection windows, even before the normal 64 KiB sample.
pub(super) const FANOUT_THRESHOLD: usize = 4 * START;
pub(super) const DOWNLOAD_SAMPLE: usize = 4 * MOBILE_OPENING;
// One bounded step towards the next response window, after application
// progress. A small exchange is not evidence of sustained download demand.
pub(super) const SHORT_GRANT: usize = 8 * KIB;
// Give simultaneously starting senders a chance to use their separate
// pool before the first readers spend all the common headroom. Once the
// small step is funded it cannot be taken again under automatic pressure.
const FIRST_READ: usize = 32 * KIB;
const FIRST_WRITE: usize = 64 * KIB;

fn opening(budget: &Budget) -> usize {
    if budget.is_low_memory() {
        OPENING
    } else {
        MOBILE_OPENING
    }
}

// MAX_DATA cannot be revoked when a download ends. Without independent
// ceilings a warmed-up ChromeParrot session (15 MiB maximum) spends the
// entire Core allowance on receive credit and future uploads stay at START.
// Mobile allows 9.5 MiB for downloads and 2 MiB for uploads within 16 MiB.
// At 40 nodes, 324 stream openings need at most 40 * 32 + (324 - 40)
// * 7.5 KiB. Larger graphs reduce the download allowance before touching
// the upload or handshake reserves. LowMemory retains its 5 MiB ceiling.
struct Growth {
    downloads: Arc<Semaphore>,
    uploads: Arc<Semaphore>,
    download_limit: usize,
    upload_limit: usize,
    downloading: AtomicUsize,
    active_credit: AtomicUsize,
    paid_upload: Mutex<usize>,
    epoch: Instant,
    congested_until_ms: AtomicU64,
}

impl Growth {
    fn new(budget: &Budget) -> Arc<Self> {
        if budget.is_low_memory() {
            Self::with_limits(1200 * KIB, 800 * KIB)
        } else {
            Self::with_limits(FANOUT_DOWNLOAD, 2 << 20)
        }
    }

    fn with_limits(download_limit: usize, upload_limit: usize) -> Arc<Self> {
        Arc::new(Self {
            downloads: Arc::new(Semaphore::new(download_limit)),
            uploads: Arc::new(Semaphore::new(upload_limit)),
            download_limit,
            upload_limit,
            downloading: AtomicUsize::new(0),
            active_credit: AtomicUsize::new(0),
            paid_upload: Mutex::new(0),
            epoch: Instant::now(),
            congested_until_ms: AtomicU64::new(0),
        })
    }
}

/// Called once on a fresh Core budget when its configuration has exactly
/// one Hysteria outbound. A single live dial on a multi-node profile does
/// not qualify. A dedicated connection needs less aggregate credit than
/// many nodes, even on a fast path. Keep the same independent upload pool.
#[doc(hidden)]
pub fn configure_single_outbound(budget: &Budget, max_streams: u32) {
    if budget.is_mobile() && !budget.is_low_memory() && max_streams <= 128 {
        budget.shared(|| Growth::with_limits(6 << 20, 2 << 20));
    }
}

// Applied after ChromeParrot fills in transport parameters. Keep a smaller
// explicit wire limit, and leave the desktop configuration unchanged.
pub(crate) fn mobile_quic_config(config: &mut H3QuicConfig) {
    let budget = Budget::current();
    if budget.is_mobile() {
        config.initial_stream_receive_window = config
            .initial_stream_receive_window
            .min(opening(&budget) as u64);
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
    datagram_send: Option<Reservation>,
    growth: Arc<Growth>,
    download_permit: Option<OwnedSemaphorePermit>,
    upload_permit: Option<OwnedSemaphorePermit>,
    receive: usize,
    // Sum of live per-stream grants beyond the initial handshake credit.
    outstanding: usize,
    readers: usize,
    send: usize,
    // The local send limit can temporarily contract. Unacknowledged
    // bytes keep their high-water reservation through any such change.
    live_send: usize,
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
            .try_reserve(Category::Hy2, opening_cost(&budget))
            .ok_or(HysteriaError::SessionLimit)?;
        let populated = config.populated();
        Ok(Some(Self {
            growth: budget.shared(|| Growth::new(&budget)),
            download_permit: None,
            upload_permit: None,
            budget,
            charge,
            datagram_send: None,
            receive: populated
                .initial_connection_receive_window
                .min(START as u64) as usize,
            outstanding: 0,
            readers: 0,
            send: START,
            live_send: START,
            max_stream: populated.initial_stream_receive_window,
            max_conn: populated.initial_connection_receive_window,
        }))
    }

    pub(super) fn enable_udp(&mut self) -> Result<(), HysteriaError> {
        if !self.budget.is_low_memory() && self.datagram_send.is_none() {
            // Do not shrink the receive or send queues. Leave room for
            // reassembly, even if a large graph uses UDP on every node.
            let mut queue = self.budget.try_reserve(Category::Hy2Udp, 0).unwrap();
            if !queue.try_grow_preserving(DATAGRAM_QUEUE, 512 * KIB) {
                queue = self
                    .budget
                    .try_reserve(Category::Hy2, DATAGRAM_QUEUE)
                    .ok_or(HysteriaError::SessionLimit)?;
            }
            self.datagram_send = Some(queue);
        }
        Ok(())
    }

    // On a slow shared uplink a bulk stream can refill Quinn's local
    // send queue immediately after each ACK. Allow one short request to
    // use part of its precharged opening window before the next ACK.
    // Restoring the cap cannot release any outstanding data early.
    pub(super) fn control_room(&self) -> Option<(u64, u64)> {
        (self.live_send < self.send).then(|| {
            (
                (self.live_send + KIB).min(self.send) as u64,
                self.live_send as u64,
            )
        })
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
        if self.send == START {
            if let Some(cap) = self.path_limit(connection, 0) {
                self.set_send_limit(connection, cap.min(self.send));
            }
        }
        Ok(())
    }

    fn initial_stream(&self) -> usize {
        self.max_stream.min(opening(&self.budget) as u64) as usize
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
        } else if self.growth.download_limit == 6 << 20 {
            (96 * KIB, 5 << 20)
        } else {
            (96 * KIB, 4 << 20)
        };
        bytes.saturating_mul(2).clamp(first, max)
    }

    fn spare(&self, upload: bool, paid_upload: usize) -> usize {
        if upload || self.budget.is_low_memory() {
            return ADMISSION_SPARE;
        }
        // A 150-node graph already owns almost 5 MiB before the first
        // transfer. Protect the rest of the upload pool even when the
        // download pool would allow more. Count only *charged* uploads:
        // a racing request can hold a permit and still fail its charge.
        ADMISSION_SPARE + self.growth.upload_limit.saturating_sub(paid_upload)
    }

    fn allowance(&self, upload: bool) -> usize {
        self.allowance_for(upload, false)
    }

    fn allowance_for(&self, upload: bool, joining: bool) -> usize {
        let free = self
            .budget
            .limit(Category::Hy2)
            .saturating_sub(self.budget.snapshot().by_category[Category::Hy2 as usize])
            .saturating_sub(self.spare(
                upload,
                self.growth.upload_limit - self.growth.uploads.available_permits(),
            ));
        // One owner in Budget::shared and exactly one in each live Windows.
        // A first grant is shared by all authenticated or dialing nodes.
        // A progressing reader can use the unused share of idle nodes
        // after that first sample. Never borrow upload or opening credit.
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
        let available = pool.available_permits();
        let share = if !upload && (self.readers != 0 || joining) {
            // A node can have spent its initial share on quiet siblings
            // without a single bulk reader. Include this prospective
            // reader and its already-paid MAX_DATA in the same estimate.
            // Publish neither until Quinn accepts the larger grant.
            let active = self.growth.downloading.load(Ordering::Relaxed) + usize::from(joining);
            // Never promise another node credit that an idle connection
            // still owns. MAX_DATA survives EOF and cannot be reclaimed.
            let active_paid =
                self.growth.active_credit.load(Ordering::Relaxed) + if joining { used } else { 0 };
            let usable = active_paid.saturating_add(free.min(available)).min(limit);
            usable / active.clamp(nodes.min(24), nodes)
        } else {
            limit / nodes
        };
        free.min(available).min(share.saturating_sub(used))
    }

    fn growing(&self, bytes: usize, upload: bool) -> bool {
        let threshold = if upload || self.budget.is_low_memory() {
            FANOUT_THRESHOLD
        } else {
            DOWNLOAD_SAMPLE
        };
        (bytes >= threshold || Arc::strong_count(&self.growth) <= 2)
            && !self.budget.under_pressure()
    }

    fn grow(&mut self, delta: usize, upload: bool) -> bool {
        // Keep retiring uploads from releasing their budget between the
        // spare calculation and the charge. The allowance was only a hint.
        let mut paid = self
            .growth
            .paid_upload
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let spare = self.spare(upload, *paid);
        let (pool, held) = if upload {
            (&self.growth.uploads, &mut self.upload_permit)
        } else {
            (&self.growth.downloads, &mut self.download_permit)
        };
        let Ok(grant) = Arc::clone(pool).try_acquire_many_owned(delta as u32) else {
            return false;
        };
        let step = if upload {
            FIRST_WRITE
        } else {
            FIRST_READ * 5 / 4
        };
        if !self.charge.try_grow_guarded(delta, spare, Some(step)) {
            return false;
        }
        if upload {
            *paid += delta;
        } else if self.readers != 0 {
            self.growth
                .active_credit
                .fetch_add(delta, Ordering::Relaxed);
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
    fn queue_is_building(nodes: usize, rtt: Duration, min: Duration) -> bool {
        nodes >= 16 && !min.is_zero() && rtt >= Duration::from_millis(100) && rtt > min + min / 4
    }

    fn path_limit(&self, connection: &Connection, bytes: usize) -> Option<usize> {
        let nodes = Arc::strong_count(&self.growth).saturating_sub(1);
        if nodes < 16 {
            return None;
        }
        let path = connection.stats().path;
        self.fanout_limit(nodes, path.rtt, path.min_rtt, bytes)
    }

    fn fanout_limit(
        &self,
        nodes: usize,
        rtt: Duration,
        min: Duration,
        bytes: usize,
    ) -> Option<usize> {
        if nodes < 16 || min < Duration::from_millis(90) {
            return Self::queue_is_building(nodes, rtt, min).then_some(self.live_send);
        }
        // Many independently paced connections can fill the same uplink
        // before any single controller sees a loss. Start with a few MTUs,
        // then probe with at most a doubling after a quiet interval. One
        // queued path backs off its long-RTT siblings on this Core too.
        let now = self.growth.epoch.elapsed().as_millis() as u64;
        if Self::queue_is_building(nodes, rtt, min) {
            self.growth
                .congested_until_ms
                .fetch_max(now.saturating_add(1000), Ordering::Relaxed);
        }
        Some(
            if now < self.growth.congested_until_ms.load(Ordering::Relaxed) {
                3 * KIB
            } else if bytes < FANOUT_THRESHOLD {
                4 * KIB
            } else {
                self.live_send * 2
            },
        )
    }

    fn set_send_limit(&mut self, connection: &Connection, limit: usize) {
        if self.live_send != limit {
            self.live_send = limit;
            connection.set_send_window(limit as u64);
        }
    }

    fn upload_target(&self, bytes: usize) -> usize {
        if self.growing(bytes, true) {
            return START + self.target(bytes);
        }
        if self.growth.download_limit == FANOUT_DOWNLOAD
            && bytes >= FANOUT_THRESHOLD
            && self.send < START + FIRST_WRITE
            && self.budget.permits_small_opening()
        {
            return START + FIRST_WRITE;
        }
        self.send
    }

    pub(super) fn upload(&mut self, connection: &Connection, bytes: usize) -> bool {
        let cap = self.path_limit(connection, bytes).unwrap_or(usize::MAX);
        let mut wanted = self.send;
        if cap > self.send {
            let target = self.upload_target(bytes);
            if target > self.send {
                wanted = target.min(self.send + self.allowance(true)).min(cap);
            }
        }
        // FIN does not discard unacknowledged writes. Keep the high-water
        // charge through retransmissions and reuse it for later uploads.
        if wanted > self.send && self.grow(wanted - self.send, true) {
            self.send = wanted;
        }
        self.set_send_limit(connection, cap.min(self.send));
        cap != usize::MAX && self.live_send <= START
    }

    // Keep the handshake part of the high-water mark for future opens.
    // Otherwise after N -> 1 streams a single reader can absorb the old
    // opening credit, and 1 -> N buys it again outside the bulk pool.
    // MAX_DATA includes 5/4 headroom; stream grants use the inverse ratio.
    fn admission_credit(&self, streams: usize) -> usize {
        let bulk = self.paid_download();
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
        // Once a reader has consumed several opening windows, a slow
        // ramp leaves the peer flow-control blocked across multiple RTTs.
        // Advance faster on a fan-out, still within the same paid share.
        let target = if self.growth.download_limit == FANOUT_DOWNLOAD
            && Arc::strong_count(&self.growth) > 2
            && bytes >= DOWNLOAD_SAMPLE
        {
            bytes.saturating_mul(8).min(4 << 20)
        } else {
            self.target(bytes)
        };
        target
            .max(paid)
            .min(stream_cap.saturating_sub(initial))
            .min(usable.saturating_sub(other))
            // Opening windows already cover silent sockets. Only readers
            // actually using extra credit should divide the bulk share.
            .min(usable / (self.readers + usize::from(held <= SHORT_GRANT)).max(1))
            .max(held)
    }

    fn download_cap(&self, held: usize, bytes: usize) -> Option<usize> {
        if self.growth.download_limit == FANOUT_DOWNLOAD
            && Arc::strong_count(&self.growth) > 2
            && bytes < DOWNLOAD_SAMPLE
        {
            return (bytes >= BULK_THRESHOLD
                && held < SHORT_GRANT
                && !self.budget.under_pressure())
            .then_some(SHORT_GRANT);
        }
        if self.growing(bytes, false) {
            // Other streams already hold credit on this connection. Start
            // this reader with one moderate step, then re-evaluate at the
            // next 64 KiB sample. Do not penalize a solitary bulk reader.
            if self.growth.download_limit == FANOUT_DOWNLOAD
                && bytes < 2 * FANOUT_THRESHOLD
                && self.outstanding > held
            {
                return (held < FIRST_READ).then_some(FIRST_READ);
            }
            return Some(usize::MAX);
        }
        (self.growth.download_limit == FANOUT_DOWNLOAD
            && bytes >= DOWNLOAD_SAMPLE
            && held < FIRST_READ
            && self.budget.permits_small_opening())
        .then_some(FIRST_READ)
    }

    fn download_offer(&self, streams: usize, held: usize, bytes: usize, cap: usize) -> usize {
        let joining = self.readers == 0 && cap > SHORT_GRANT;
        self.offer(streams, held, bytes, self.allowance_for(false, joining))
            .min(cap)
    }

    pub(super) fn download(
        &mut self,
        connection: &Connection,
        streams: usize,
        recv: &mut quinn::RecvStream,
        held: &mut usize,
        bytes: usize,
    ) {
        let Some(cap) = self.download_cap(*held, bytes) else {
            return;
        };
        let mut offer = self.download_offer(streams, *held, bytes, cap);
        if offer <= *held {
            return;
        }
        let total = self.admission_credit(streams) + self.outstanding + offer - *held;
        if !self.extend_receive(connection, (total * 5).div_ceil(4), true) {
            // Another category can exhaust the Core between snapshot and
            // reservation. Only reuse credit that is already paid for.
            offer = self.offer(streams, *held, bytes, 0).min(cap);
        }
        if offer > *held
            && recv
                .set_receive_window(VarInt::from_u32((self.initial_stream() + offer) as u32))
                .is_ok()
        {
            if *held <= SHORT_GRANT && offer > SHORT_GRANT {
                self.start_reader();
            }
            self.outstanding += offer - *held;
            *held = offer;
        }
    }

    fn start_reader(&mut self) {
        if self.readers == 0 {
            self.growth.downloading.fetch_add(1, Ordering::Relaxed);
            self.growth
                .active_credit
                .fetch_add(self.paid_download(), Ordering::Relaxed);
        }
        self.readers += 1;
    }

    pub(super) fn release(&mut self, held: usize) {
        self.outstanding -= held;
        if held > SHORT_GRANT {
            self.stop_reader();
        }
    }

    fn paid_download(&self) -> usize {
        self.download_permit
            .as_ref()
            .map_or(0, OwnedSemaphorePermit::num_permits)
    }

    fn stop_reader(&mut self) {
        self.readers -= 1;
        if self.readers == 0 {
            self.growth
                .active_credit
                .fetch_sub(self.paid_download(), Ordering::Relaxed);
            self.growth.downloading.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl Drop for Windows {
    fn drop(&mut self) {
        if let Some(upload) = &self.upload_permit {
            *self
                .growth
                .paid_upload
                .lock()
                .unwrap_or_else(|e| e.into_inner()) -= upload.num_permits();
        }
        if self.readers != 0 {
            // A driver failure can retire a whole connection before its
            // application streams have been dropped.
            self.growth
                .active_credit
                .fetch_sub(self.paid_download(), Ordering::Relaxed);
            self.growth.downloading.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multiplexed_readers_share_the_first_step_while_uploads_start() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let _peer = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let quiet = 5 * SHORT_GRANT;
            node.outstanding = quiet;
            let cap = node.download_cap(0, DOWNLOAD_SAMPLE).unwrap();
            assert_eq!(node.download_offer(6, 0, DOWNLOAD_SAMPLE, cap), FIRST_READ);
            node.outstanding += FIRST_READ;
            assert_eq!(node.download_cap(FIRST_READ, FANOUT_THRESHOLD), None);
            assert_eq!(
                node.download_cap(FIRST_READ, 2 * FANOUT_THRESHOLD),
                Some(usize::MAX)
            );
            node.outstanding -= quiet;
            assert_eq!(
                node.download_cap(FIRST_READ, FANOUT_THRESHOLD),
                Some(usize::MAX)
            );
        });
    }

    #[test]
    fn automatic_pressure_allows_a_bounded_start_but_never_overrides_the_host() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let _peer = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let limit = budget.snapshot().limit;
                let _tcp = budget.try_reserve(Category::TunTcp, limit / 2).unwrap();
                let _h2 = budget.try_reserve(Category::H2, limit / 4).unwrap();
                assert!(budget.under_pressure());
                assert_eq!(node.upload_target(FANOUT_THRESHOLD - 1), START);
                if budget.is_low_memory() {
                    assert_eq!(node.upload_target(FANOUT_THRESHOLD), START);
                    assert_eq!(node.download_cap(0, FANOUT_THRESHOLD), None);
                    assert!(!node.grow(KIB, true));
                    return;
                }
                assert_eq!(node.upload_target(FANOUT_THRESHOLD), START + FIRST_WRITE);
                assert_eq!(
                    node.download_cap(SHORT_GRANT, DOWNLOAD_SAMPLE),
                    Some(FIRST_READ)
                );
                assert_eq!(node.download_cap(FIRST_READ, 1024 * KIB), None);
                let before = budget.snapshot().used;
                assert!(!node.grow(FIRST_WRITE + 1, true));
                budget.set_pressure(true);
                assert_eq!(node.upload_target(FANOUT_THRESHOLD), START);
                assert_eq!(node.download_cap(0, DOWNLOAD_SAMPLE), None);
                // Simulate a warning racing an already computed offer.
                assert!(!node.grow(FIRST_WRITE, true));
                assert_eq!(budget.snapshot().used, before);
                budget.set_pressure(false);
                assert!(node.grow(FIRST_WRITE, true));
                node.send += FIRST_WRITE;
                assert_eq!(node.upload_target(1024 * KIB), node.send);
                let headroom = limit - limit / 8 - budget.snapshot().used;
                let _h3 = budget.try_reserve(Category::H3, headroom - KIB).unwrap();
                assert!(!node.grow(2 * KIB, false));
                assert!(node.grow(KIB, false));
                assert_eq!(budget.snapshot().used, limit - limit / 8);
                assert_eq!(node.download_cap(0, DOWNLOAD_SAMPLE), None);
            });
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn first_bulk_reader_can_join_after_short_replies_spend_the_nodes_opening_share() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let mut nodes: Vec<_> = (0..150)
                .map(|_| Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap())
                .collect();
            let node = &mut nodes[0];
            let streams = 8;
            let base = streams * node.initial_stream();
            assert!(node.reserve_receive(base * 5 / 4, false));
            let mut quiet = Vec::new();
            for _ in 0..7 {
                let cap = node.download_cap(0, BULK_THRESHOLD).unwrap();
                let grant = node.download_offer(streams, 0, BULK_THRESHOLD, cap);
                assert!((1..=SHORT_GRANT).contains(&grant));
                node.outstanding += grant;
                assert!(node.reserve_receive(((base + node.outstanding) * 5).div_ceil(4), true));
                quiet.push(grant);
            }
            assert_eq!(node.allowance(false), 0);
            assert_eq!(
                node.download_offer(streams, 0, BULK_THRESHOLD, SHORT_GRANT),
                0
            );
            let cap = node.download_cap(0, DOWNLOAD_SAMPLE).unwrap();
            let grant = node.download_offer(streams, 0, DOWNLOAD_SAMPLE, cap);
            assert!(grant > SHORT_GRANT);
            assert_eq!(node.growth.downloading.load(Ordering::Relaxed), 0);
            assert_eq!(node.growth.active_credit.load(Ordering::Relaxed), 0);
            let total = base + node.outstanding + grant;
            assert!(node.reserve_receive((total * 5).div_ceil(4), true));
            node.start_reader();
            node.outstanding += grant;
            assert_eq!(node.growth.downloading.load(Ordering::Relaxed), 1);
            assert_eq!(
                node.growth.active_credit.load(Ordering::Relaxed),
                node.paid_download()
            );
            node.release(grant);
            for held in quiet {
                node.release(held);
            }
            assert_eq!(node.outstanding, 0);
            assert_eq!(node.growth.downloading.load(Ordering::Relaxed), 0);
            assert_eq!(node.growth.active_credit.load(Ordering::Relaxed), 0);
        });
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn quiet_fanout_does_not_count_as_active_or_lend_its_irrevocable_window_twice() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let mut nodes: Vec<_> = (0..150)
                .map(|_| Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap())
                .collect();
            for node in &mut nodes {
                assert_eq!(node.download_cap(0, BULK_THRESHOLD), Some(SHORT_GRANT));
                let grant = node
                    .offer(1, 0, BULK_THRESHOLD, node.allowance(false))
                    .min(SHORT_GRANT);
                assert_eq!(grant, SHORT_GRANT);
                assert!(node.reserve_receive(START + grant * 5 / 4, true));
                node.outstanding = grant;
                assert_eq!(node.download_cap(grant, 20 * KIB), None);
            }
            assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 0);
            assert_eq!(nodes[0].growth.active_credit.load(Ordering::Relaxed), 0);
            let available =
                budget.limit(Category::Hy2) - budget.snapshot().used - nodes[0].spare(false, 0);
            for node in &mut nodes[..24] {
                node.start_reader();
            }
            for node in &mut nodes[..24] {
                let share = node.allowance(false);
                assert_eq!(share, available / 24);
                assert!(node.reserve_receive(node.receive + share, true));
            }
            assert_eq!(budget.snapshot().denied, 0);
            for node in &mut nodes {
                node.release(SHORT_GRANT);
            }
            assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 24);
            nodes.drain(..24);
            assert_eq!(nodes[0].growth.active_credit.load(Ordering::Relaxed), 0);
            assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 0);
            budget.set_pressure(true);
            assert_eq!(nodes[0].download_cap(0, BULK_THRESHOLD), None);
            assert_eq!(nodes[0].download_cap(SHORT_GRANT, DOWNLOAD_SAMPLE), None);
        });
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn sustained_reader_steps_past_the_short_grant_within_its_paid_share() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let _peer = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let offer = node.offer(1, 0, DOWNLOAD_SAMPLE, node.allowance(false));
            assert_eq!(offer, 8 * DOWNLOAD_SAMPLE);
            let small = node.offer(1, 0, DOWNLOAD_SAMPLE, 48 * KIB);
            assert!(small <= 48 * KIB);
            assert_eq!(node.offer(1, 0, DOWNLOAD_SAMPLE, 0), 0);
        });
    }

    #[test]
    fn udp_send_queue_is_paid_once_and_survives_session_churn() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let idle = budget.snapshot().used;
                assert_eq!(idle, opening_cost(&budget));
                for _ in 0..10 {
                    node.enable_udp().unwrap();
                    assert_eq!(budget.snapshot().used, CONNECTION + DATAGRAM_QUEUE);
                }
                assert_eq!(node.control_room(), None);
                node.live_send = START / 2;
                assert_eq!(node.control_room(), Some((5120, 4096)));
            });
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn datagram_admission_leaves_reassembly_space_or_falls_back_to_hy2() {
        let budget = Budget::mobile();
        budget.sync_scope(|| {
            let mut node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            let _full = budget
                .try_reserve(Category::Hy2Udp, budget.limit(Category::Hy2Udp) - 512 * KIB)
                .unwrap();
            node.enable_udp().unwrap();
            let usage = budget.snapshot().by_category;
            assert_eq!(usage[Category::Hy2 as usize], CONNECTION + DATAGRAM_QUEUE);
            assert_eq!(
                usage[Category::Hy2Udp as usize],
                budget.limit(Category::Hy2Udp) - 512 * KIB
            );
        });
    }

    #[test]
    fn mobile_fanout_keeps_upload_capacity_and_new_probes_on_150_nodes() {
        let budget = Budget::mobile();
        assert_eq!(budget.snapshot().limit, 24 << 20);
        assert_eq!(budget.limit(Category::Hy2), 16 << 20);
        assert_eq!(Budget::low_memory().limit(Category::Hy2), 5 << 20);
        budget.sync_scope(|| {
            let mut nodes: Vec<_> = (0..150)
                .map(|_| Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap())
                .collect();
            for node in &mut nodes[..24] {
                let first = node.allowance(false);
                assert!(node.reserve_receive(START + first, true));
                node.start_reader();
            }
            for node in &mut nodes[..24] {
                let share = node.allowance(false);
                assert!(node.reserve_receive(node.receive + share, true));
            }
            let spare = budget.limit(Category::Hy2) - budget.snapshot().used;
            assert!(
                (ADMISSION_SPARE + (2 << 20)..ADMISSION_SPARE + (2 << 20) + 24).contains(&spare)
            );
            // Even a request sized before the other readers grew cannot
            // take upload credit. All simultaneous uploads have a share.
            assert!(!nodes[24].grow(24, false));
            for node in &mut nodes {
                let share = node.allowance(true);
                assert_eq!(share, (2 << 20) / 150);
                assert!(node.grow(share, true));
            }
            for node in &mut nodes[24..44] {
                assert!(node.reserve_receive(2 * MOBILE_OPENING * 5 / 4, false));
            }
            assert!(budget.snapshot().used <= budget.limit(Category::Hy2));
            drop(nodes);
            assert_eq!(budget.snapshot().used, 0);
            let node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
            assert_eq!(*node.growth.paid_upload.lock().unwrap(), 0);
            assert_eq!(node.allowance(false), FANOUT_DOWNLOAD);
        });
    }

    #[test]
    fn mobile_downloads_grow_after_short_exchanges_and_respect_pressure() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            budget.sync_scope(|| {
                let node = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                let _peer = Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
                assert!(!node.growing(20 * KIB, false));
                assert_eq!(
                    node.growing(DOWNLOAD_SAMPLE, false),
                    !budget.is_low_memory()
                );
                assert!(!node.growing(DOWNLOAD_SAMPLE, true));
                budget.set_pressure(true);
                for upload in [true, false] {
                    assert!(!node.growing(1024 * KIB, upload));
                }
                budget.set_pressure(false);
                assert!(node.growing(1024 * KIB, false));
            });
        }
    }

    #[test]
    fn fanout_downloads_reuse_idle_nodes_share_after_the_first_grant() {
        for count in [40, 150] {
            let budget = Budget::mobile();
            budget.sync_scope(|| {
                let mut nodes: Vec<_> = (0..count)
                    .map(|_| Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap())
                    .collect();
                let first = nodes[0].allowance(false);
                for node in &mut nodes[..24] {
                    assert!(node.reserve_receive(START + first, true));
                    node.start_reader();
                }
                assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 24);
                let extra = nodes[0].allowance(false);
                assert!(extra >= first / 2);
                for node in &mut nodes[..24] {
                    assert!(node.reserve_receive(START + first + extra, true));
                }
                assert!(budget.snapshot().used <= budget.limit(Category::Hy2) - ADMISSION_SPARE);
                nodes[0].start_reader();
                nodes[0].stop_reader();
                assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 24);
                nodes[0].stop_reader();
                nodes.truncate(1);
                assert_eq!(nodes[0].growth.downloading.load(Ordering::Relaxed), 0);
                assert!(nodes[0].allowance(true) > 0);
            });
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn congested_long_paths_back_off_only_their_own_mobile_fanout() {
        let ms = Duration::from_millis;
        let budget = Budget::mobile();
        let node = || Windows::acquire(&H3QuicConfig::default()).unwrap().unwrap();
        let a = budget.sync_scope(node);
        let b = budget.sync_scope(node);
        let other = Budget::mobile().sync_scope(node);
        assert_eq!(a.fanout_limit(40, ms(120), ms(120), 0), Some(4 * KIB));
        assert_eq!(a.fanout_limit(40, ms(180), ms(120), 0), Some(3 * KIB));
        assert_eq!(
            b.fanout_limit(40, ms(120), ms(120), FANOUT_THRESHOLD),
            Some(3 * KIB)
        );
        assert_eq!(
            other.fanout_limit(40, ms(120), ms(120), FANOUT_THRESHOLD),
            Some(2 * START)
        );
        assert_eq!(b.fanout_limit(1, ms(180), ms(120), 0), None);
        assert_eq!(b.fanout_limit(40, ms(40), ms(40), 0), None);
    }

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
                if node.growing(16 * KIB, false) {
                    // A first dial might finish before the others start.
                    assert!(nodes.is_empty());
                    assert!(node.reserve_receive(START + 120 * KIB, true));
                    assert!(node.grow(96 * KIB, true));
                }
                nodes.push(node);
            }
            assert!(nodes
                .iter()
                .all(|node| node.growing(FANOUT_THRESHOLD, true)));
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
                    assert!(node
                        .charge
                        .try_grow(streams * opening(&budget) * 5 / 4 - START));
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
            (Budget::mobile(), 128, 6 << 20),
            (Budget::mobile(), 129, FANOUT_DOWNLOAD),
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
                assert!(node
                    .charge
                    .try_grow(streams as usize * opening(&budget) * 5 / 4));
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
                let opening = 64 * node.initial_stream();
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
                    node.start_reader();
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
            for _ in 0..4 {
                windows.start_reader();
            }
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
                windows.max_stream = (opening(&budget) + 333) as u64;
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
                    assert_eq!(wire.initial_stream_receive_window, opening(&budget) as u64);
                    assert_eq!(mobile_send_window(), START as u64);
                    assert_eq!(budget.snapshot().used, 0);
                    let mut nodes: Vec<_> = (0..40)
                        .map(|_| Windows::acquire(&quic).unwrap().unwrap())
                        .collect();
                    assert_eq!(budget.snapshot().used, opening_cost(&budget) * 40);
                    nodes.truncate(1);
                    assert_eq!(budget.snapshot().used, opening_cost(&budget));
                    let _all = budget
                        .try_reserve(
                            Category::Hy2,
                            budget.limit(Category::Hy2) - opening_cost(&budget),
                        )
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
