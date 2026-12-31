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
}

#[derive(Default)]
struct Lane {
    // Zero disables both pacing and the provisional body limit.
    window: AtomicUsize,
    outstanding: AtomicUsize,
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
        let new = if elapsed >= base * 2 {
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

    pub(super) fn body_limit(&self, first: bool) -> usize {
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
            });
        }
        if self.lane.window.load(Ordering::Relaxed) == 0 || !self.long_path() {
            return None;
        }
        self.lane.outstanding.fetch_add(1, Ordering::Relaxed);
        let receipt = Receipt {
            pacer: self.clone(),
            short: false,
        };
        // Include pending responses, but never block on a status. The
        // next ticket expires in bounded time even if a peer stalls.
        let mut next = self.lane.next.lock().await;
        let spacing = {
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
                return Some(receipt);
            }
            let delay = state.base.unwrap_or(LONG);
            delay
                .mul_f64((bytes as f64 + 512.0) / window as f64)
                .min(delay / 2)
        };
        if let Some(at) = *next {
            if at > Instant::now() {
                tokio::time::sleep_until(at).await;
            }
        }
        *next = Some(Instant::now() + spacing);
        Some(receipt)
    }
}

pub(super) struct Receipt {
    pacer: Arc<Pacer>,
    short: bool,
}

impl Receipt {
    pub(super) fn complete(self, elapsed: Duration) {
        self.pacer.observe(self.short, elapsed);
    }
}

impl Drop for Receipt {
    fn drop(&mut self) {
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
