//! Feedback for concurrent, high-latency packet uploads. A packet server
//! can buffer a whole POST before forwarding the first byte. Limit the
//! bodies before framing and pace their starts, never the HTTP connection:
//! its control frames, GETs and short requests must keep moving.
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::time::Instant;

use super::transport::XhttpHttpVersion;
use crate::mobile_budget::Budget;

const CONTROL: usize = 2048;
const LONG: Duration = Duration::from_millis(90);
const EXPIRE: Duration = Duration::from_secs(10);
const MIN_SAMPLES: usize = 8;
const START: usize = 128 << 10;
const MIN: usize = 48 << 10;
const MAX: usize = 4 << 20;
// A mobile flow can have at most four pending statuses on its own.
const PARALLEL: usize = 5;

#[derive(Default)]
struct Queues {
    h2: Arc<Lane>,
    h3: Arc<Lane>,
}

// Only routes which measured their own long turnaround share a
// protocol's slow lane. One congested proxy cannot reclassify another.
pub(super) struct Pacer {
    origin: Instant,
    slow_until: AtomicU64,
    fast_until: AtomicU64,
    lane: Arc<Lane>,
    quic: bool,
}

#[derive(Default)]
struct Lane {
    // Zero disables both pacing and the provisional body limit.
    window: AtomicUsize,
    outstanding: AtomicUsize,
    // Unlike outstanding, this excludes the FIFO and includes bodies
    // whose HTTP status has not arrived yet, even after the final DATA.
    submitted: AtomicUsize,
    returned: tokio::sync::Notify,
    state: Mutex<Feedback>,
    // FIFO waiters own no slot in advance. Cancelling one cannot leave
    // a virtual train of cancelled requests ahead of a live upload.
    next: tokio::sync::Mutex<Option<Instant>>,
}

#[derive(Default)]
struct Feedback {
    last: Option<Instant>,
    samples: usize,
    base: Option<Duration>,
    adjusted: Option<Instant>,
}

impl Pacer {
    pub(super) fn for_core(budget: &Budget, version: XhttpHttpVersion) -> Option<Arc<Self>> {
        if !budget.is_mobile() || version == XhttpHttpVersion::Http1 {
            return None;
        }
        let queues = budget.shared(|| Arc::new(Queues::default()));
        let lane = if version == XhttpHttpVersion::Http2 {
            queues.h2.clone()
        } else {
            queues.h3.clone()
        };
        Some(Arc::new(Self {
            origin: Instant::now(),
            slow_until: AtomicU64::new(0),
            fast_until: AtomicU64::new(0),
            lane,
            quic: version == XhttpHttpVersion::Http3,
        }))
    }

    fn long_path(&self) -> bool {
        let until = self.slow_until.load(Ordering::Relaxed);
        until != 0 && self.origin.elapsed().as_millis() < u128::from(until)
    }

    fn expire(&self, state: &mut Feedback, now: Instant) {
        if state
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= EXPIRE)
        {
            *state = Feedback::default();
            self.lane.window.store(0, Ordering::Relaxed);
        }
    }

    fn observe(&self, short: bool, elapsed: Duration) {
        let now = Instant::now();
        let mut state = self.lane.state.lock().unwrap_or_else(|e| e.into_inner());
        self.expire(&mut state, now);
        // Only a train of successful small requests can classify a path.
        // Handshake, admission and body queue time are excluded. A fast
        // reply clears the estimate immediately, including after a rebind.
        if short {
            let time = now.saturating_duration_since(self.origin).as_millis() as u64;
            let until = time.saturating_add(EXPIRE.as_millis() as u64);
            if elapsed < LONG {
                self.slow_until.store(0, Ordering::Relaxed);
                self.fast_until.store(until, Ordering::Relaxed);
                return;
            }
            if time < self.fast_until.load(Ordering::Relaxed) {
                return;
            }
            self.slow_until.store(until, Ordering::Relaxed);
            state.last = Some(now);
            state.samples = state.samples.saturating_add(1);
            let delay = elapsed.min(Duration::from_millis(300));
            state.base = Some(state.base.map_or(delay, |old| old.min(delay)));
            if state.samples >= MIN_SAMPLES && self.lane.window.load(Ordering::Relaxed) == 0 {
                state.adjusted = Some(now);
                self.lane.window.store(START, Ordering::Relaxed);
            }
            return;
        }

        let Some(base) = state.base else { return };
        if !self.long_path() {
            return;
        }
        // Long, continuous uploads need not have another control request.
        // Do not suddenly drop all pacing ten seconds into a slow transfer.
        // A fast control response still clears only its own route.
        if self.quic && elapsed >= LONG {
            state.last = Some(now);
            self.slow_until.store(
                (now.saturating_duration_since(self.origin).as_millis() as u64)
                    .saturating_add(EXPIRE.as_millis() as u64),
                Ordering::Relaxed,
            );
        }
        let old = self.lane.window.load(Ordering::Relaxed);
        if self.lane.outstanding.load(Ordering::Relaxed) < PARALLEL
            || old == 0
            || state
                .adjusted
                .is_some_and(|t| now.saturating_duration_since(t) < base * 2)
        {
            return;
        }
        // Probe spare bandwidth once per two round trips. Back off when
        // successful requests spend a further round trip in queues.
        // A single fast completion amid a queue of unacknowledged
        // uploads must not multiply the send rate on every sample.
        let backed_up = self.quic
            && self.lane.outstanding.load(Ordering::Relaxed) >= PARALLEL * 2
            && self.lane.submitted.load(Ordering::Relaxed) > old * 2;
        let new = if elapsed >= base * 2 || backed_up {
            old * 3 / 4
        } else if elapsed < base + base / 2 {
            old + old / 2
        } else {
            old
        };
        state.adjusted = Some(now);
        self.lane
            .window
            .store(new.clamp(MIN, MAX), Ordering::Relaxed);
    }

    // A VLESS header and one or two MSS can already exceed CONTROL.
    // The writer is free to fill the *next* body before the worker gets
    // its first ticket. With a cold queue that body could be a megabyte,
    // a size the pacer cannot take back or split after admission.
    pub(super) fn pipe_limit(&self, last: usize, opening_bytes: u16) -> usize {
        let opening = self.quic && opening_bytes < u16::MAX;
        let limit = self.body_limit(opening || last <= CONTROL);
        if opening && limit != usize::MAX {
            limit.min(START / 8)
        } else {
            limit
        }
    }

    fn body_limit(&self, first: bool) -> usize {
        let window = self.lane.window.load(Ordering::Relaxed);
        if window == 0
            || !self.long_path()
            || (!first && self.lane.outstanding.load(Ordering::Relaxed) < PARALLEL)
        {
            usize::MAX
        } else {
            (window / 8).clamp(8 << 10, 256 << 10)
        }
    }

    pub(super) async fn admit(self: &Arc<Self>, bytes: usize) -> Option<Receipt> {
        if bytes <= CONTROL {
            return Some(Receipt {
                pacer: self.clone(),
                short: true,
                submitted: 0,
            });
        }
        if self.lane.window.load(Ordering::Relaxed) == 0 || !self.long_path() {
            return None;
        }
        self.lane.outstanding.fetch_add(1, Ordering::Relaxed);
        let receipt = Receipt {
            pacer: self.clone(),
            short: false,
            submitted: 0,
        };
        // Include pending responses, but never block on a status. The
        // next ticket expires in bounded time even if a peer stalls.
        let mut next = self.lane.next.lock().await;
        let (spacing, base, window) = {
            let mut state = self.lane.state.lock().unwrap_or_else(|e| e.into_inner());
            self.expire(&mut state, Instant::now());
            let window = self.lane.window.load(Ordering::Relaxed);
            if window == 0 {
                *next = None;
                return None;
            }
            if !self.long_path() {
                return None;
            }
            if self.lane.outstanding.load(Ordering::Relaxed) < PARALLEL {
                *next = None;
                return Some(receipt.submit(bytes));
            }
            let delay = state.base.unwrap_or(LONG);
            let spacing = delay
                .mul_f64((bytes as f64 + 512.0) / window as f64)
                .min(delay / 2);
            (spacing, delay, window)
        };
        if let Some(at) = *next {
            if at > Instant::now() {
                tokio::time::sleep_until(at).await;
            }
        }
        // QUIC has independently paced connections. Even with paced
        // starts their pending bodies can add up to many flights across
        // a single mobile link. Only the FIFO head waits. A missing
        // status must never block all other connections, so allow a
        // probe on a bounded deadline even if no credit is returned.
        if self.quic && self.lane.outstanding.load(Ordering::Relaxed) >= PARALLEL * 2 {
            self.wait_for_flight(window, base).await;
        }
        *next = Some(Instant::now() + spacing);
        Some(receipt.submit(bytes))
    }

    async fn wait_for_flight(&self, window: usize, base: Duration) {
        let cap = window.saturating_add(window / 2).max(96 << 10);
        let deadline = Instant::now() + base / 4;
        loop {
            let returned = self.lane.returned.notified();
            if self.lane.submitted.load(Ordering::Acquire) < cap
                || Instant::now() >= deadline
                || tokio::time::timeout_at(deadline, returned).await.is_err()
            {
                return;
            }
        }
    }
}

pub(super) struct Receipt {
    pacer: Arc<Pacer>,
    short: bool,
    submitted: usize,
}

impl Receipt {
    fn submit(mut self, bytes: usize) -> Self {
        if self.pacer.quic {
            self.pacer
                .lane
                .submitted
                .fetch_add(bytes, Ordering::Relaxed);
            self.submitted = bytes;
        }
        self
    }

    pub(super) fn complete(self, elapsed: Duration) {
        self.pacer.observe(self.short, elapsed);
    }
}

impl Drop for Receipt {
    fn drop(&mut self) {
        if self.submitted != 0 {
            self.pacer
                .lane
                .submitted
                .fetch_sub(self.submitted, Ordering::Release);
            self.pacer.lane.returned.notify_one();
        }
        if !self.short {
            self.pacer.lane.outstanding.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::uplink_pipe::mobile_packet_pipe;
    use super::*;
    use futures_util::FutureExt;
    use tokio::io::AsyncWriteExt;

    fn train(pacer: &Pacer) {
        for _ in 0..MIN_SAMPLES {
            pacer.observe(true, Duration::from_millis(120));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn independent_protocols_need_a_train_of_slow_replies_and_recover_on_fast_service() {
        let budget = Budget::mobile();
        let h2 = Pacer::for_core(&budget, XhttpHttpVersion::Http2).unwrap();
        let h3 = Pacer::for_core(&budget, XhttpHttpVersion::Http3).unwrap();
        assert!(Pacer::for_core(&budget, XhttpHttpVersion::Http1).is_none());
        assert!(Pacer::for_core(&Budget::standard(), XhttpHttpVersion::Http2).is_none());
        for _ in 0..MIN_SAMPLES - 1 {
            h2.observe(true, LONG);
            assert_eq!(h2.body_limit(true), usize::MAX);
        }
        h2.observe(true, LONG);
        assert_eq!(h2.body_limit(true), START / 8);
        assert_eq!(h2.body_limit(false), usize::MAX);
        assert_eq!(h3.body_limit(true), usize::MAX);
        let other = Pacer::for_core(&budget, XhttpHttpVersion::Http2).unwrap();
        assert_eq!(other.body_limit(true), usize::MAX);
        train(&other);
        assert_eq!(other.body_limit(true), START / 8);
        assert_eq!(
            Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http2)
                .unwrap()
                .body_limit(true),
            usize::MAX
        );
        h2.observe(true, LONG / 2);
        assert_eq!(other.body_limit(true), START / 8);
        train(&h2);
        assert_eq!(h2.body_limit(true), usize::MAX);
        tokio::time::advance(EXPIRE).await;
        train(&h2);
        assert_eq!(h2.body_limit(true), START / 8);
        tokio::time::advance(EXPIRE).await;
        assert!(h2.admit(32 << 10).await.is_none());
        assert_eq!(h2.body_limit(true), usize::MAX);
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_pacing_never_waits_for_a_status_or_delays_control_and_cancel_returns_a_ticket() {
        let pacer = Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http3).unwrap();
        train(&pacer);
        let mut pending = Vec::new();
        for _ in 0..PARALLEL {
            pending.push(pacer.admit(16 << 10).now_or_never().unwrap().unwrap());
        }
        assert!(pacer.admit(16 << 10).now_or_never().is_none());
        assert_eq!(pacer.lane.outstanding.load(Ordering::Relaxed), PARALLEL);
        assert!(pacer.admit(128).now_or_never().unwrap().is_some());
        // No status has arrived. Cancelling one waiter did not consume
        // a second slot and the next body can start on time alone.
        tokio::time::advance(Duration::from_millis(20)).await;
        let next = pacer.admit(16 << 10).now_or_never().unwrap().unwrap();
        tokio::time::advance(Duration::from_millis(300)).await;
        next.complete(Duration::from_millis(300));
        assert_eq!(pacer.body_limit(false), START * 3 / 4 / 8);
        tokio::time::advance(Duration::from_millis(300)).await;
        pacer
            .admit(16 << 10)
            .await
            .unwrap()
            .complete(Duration::from_millis(120));
        assert!(pacer.body_limit(false) > START * 3 / 4 / 8);
        drop(pending);
        assert_eq!(pacer.lane.outstanding.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn submitted_flights_exclude_waiters_wake_on_abort_and_allow_timed_probes() {
        let pacer = Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http3).unwrap();
        train(&pacer);
        let mut pending = Vec::new();
        for _ in 0..10 {
            pending.push(pacer.admit(24 << 10).await.unwrap());
        }
        let held = || pacer.lane.submitted.load(Ordering::Relaxed);
        assert_eq!(held(), 240 << 10);
        tokio::time::advance(Duration::from_millis(40)).await;
        assert!(pacer.admit(16 << 10).now_or_never().is_none());
        assert_eq!(held(), 240 << 10);
        assert_eq!(pacer.lane.outstanding.load(Ordering::Relaxed), 10);
        let start = Instant::now();
        let probe = pacer.admit(16 << 10).await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_millis(30));
        assert_eq!(held(), 256 << 10);
        tokio::time::advance(Duration::from_millis(20)).await;
        let ticket = pacer.admit(16 << 10);
        tokio::pin!(ticket);
        assert!(futures_util::poll!(&mut ticket).is_pending());
        assert!(pacer.admit(CONTROL).now_or_never().unwrap().is_some());
        assert_eq!(held(), 256 << 10);
        pending.truncate(7);
        let next = ticket.now_or_never().unwrap().unwrap();
        assert_eq!(held(), 200 << 10);
        drop((pending, probe, next));
        assert_eq!(held(), 0);
        assert_eq!(pacer.lane.outstanding.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_bulk_progress_keeps_classification_but_cannot_reenable_after_a_fast_control() {
        let pacer = Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http3).unwrap();
        train(&pacer);
        tokio::time::advance(EXPIRE / 2).await;
        pacer.observe(false, LONG);
        tokio::time::advance(EXPIRE / 2).await;
        assert!(pacer.long_path());
        pacer.observe(true, LONG / 2);
        pacer.observe(false, LONG * 3);
        assert!(!pacer.long_path());
        tokio::time::advance(EXPIRE).await;
        assert!(pacer.admit(32 << 10).await.is_none());
    }

    #[tokio::test]
    async fn a_long_h3_start_cannot_prebuild_a_bulk_body_before_other_tickets_arrive() {
        for version in [XhttpHttpVersion::Http2, XhttpHttpVersion::Http3] {
            let budget = Budget::mobile();
            let pacer = Pacer::for_core(&budget, version).unwrap();
            let (mut writer, mut reader) = mobile_packet_pipe(1 << 20, budget.clone());
            writer.pacing = Some(pacer.clone());
            let bytes = vec![0x4a; 256 << 10];
            train(&pacer);
            writer.write_all(&bytes[..2927]).await.unwrap();
            assert_eq!(reader.take_reserved().await.unwrap().0, bytes[..2927]);
            if version == XhttpHttpVersion::Http3 {
                // Simulate the writer running before even the first admit().
                for _ in 0..4 {
                    assert_eq!(writer.write(&bytes).await.unwrap(), START / 8);
                    assert!(writer.write(b"x").now_or_never().is_none());
                    assert_eq!(reader.take_reserved().await.unwrap().0, bytes[..START / 8]);
                }
            }
            assert_eq!(writer.write(&bytes).await.unwrap(), bytes.len());
            assert_eq!(reader.take_reserved().await.unwrap().0, bytes);
            drop((writer, reader));
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[test]
    fn short_rtt_and_unclassified_h3_writers_keep_the_full_configured_post() {
        let p = Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http3).unwrap();
        assert_eq!(p.pipe_limit(4096, 4096), usize::MAX);
        train(&p);
        assert!(p.pipe_limit(4096, 4096) <= START / 8);
        p.observe(true, LONG / 2);
        assert_eq!(p.pipe_limit(4096, 4096), usize::MAX);
    }

    #[tokio::test]
    async fn shrinking_a_post_target_never_loses_a_buffered_prefix_or_alters_its_charge() {
        let budget = Budget::low_memory();
        let (mut writer, mut reader) = mobile_packet_pipe(1 << 20, budget.clone());
        let pacer = Pacer::for_core(&Budget::mobile(), XhttpHttpVersion::Http3).unwrap();
        writer.pacing = Some(pacer.clone());
        let first = vec![3; 64 << 10];
        writer.write_all(&first).await.unwrap();
        let charge = budget.snapshot().used;
        train(&pacer);
        assert!(writer.write(b"more").now_or_never().is_none());
        assert_eq!(budget.snapshot().used, charge);
        assert_eq!(reader.take_reserved().await.unwrap().0, first);
        assert_eq!(budget.snapshot().used, 0);
        let mut pending = Vec::new();
        for _ in 0..PARALLEL {
            pending.push(pacer.admit(16 << 10).await.unwrap());
        }
        assert_eq!(writer.write(&first).await.unwrap(), START / 8);
        assert_eq!(reader.take_reserved().await.unwrap().0, first[..START / 8]);
        assert_eq!(budget.snapshot().used, 0);
    }
}
