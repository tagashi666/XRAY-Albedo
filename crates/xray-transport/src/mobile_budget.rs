//! Per-Core accounting for buffers which otherwise grow with the number
//! of outbounds. These are byte reservations, not an estimate of resident
//! memory. The host still needs headroom for its allocator, TLS and code.
use std::{
    any::{Any, TypeId},
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex, OnceLock},
};

use tokio::sync::Notify;

use crate::MemoryClass;

const MIB: usize = 1 << 20;
const COUNT: usize = Category::GrpcTx as usize + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Category {
    XhttpUpload,
    H2,
    H3,
    KcpTx,
    KcpRx,
    Hy2,
    Hy2Udp,
    Grpc,
    TunTcp,
    TunUdp,
    TunPacket,
    GrpcTx,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    Standard,
    Mobile,
    LowMemory,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub used: usize,
    pub peak: usize,
    pub limit: usize,
    pub pressure: bool,
    pub denied: u64,
    pub by_category: [usize; COUNT],
}

#[derive(Debug, Default)]
struct State {
    counters: Snapshot,
    warning: bool,
    #[cfg(any(target_os = "ios", test))]
    process: ProcessHeadroom,
    waiting: VecDeque<Request>,
}

// This signal covers the entire iOS process, including the host, TLS,
// stacks and allocator overhead outside our byte counters. Only keep
// a pressure *state*, never use a previous byte reading to grant credit.
#[cfg(any(target_os = "ios", test))]
#[derive(Debug, Default)]
struct ProcessHeadroom {
    sampled: Option<std::time::Instant>,
    activity: usize,
    supported: bool,
    low: bool,
}

#[cfg(any(target_os = "ios", test))]
impl ProcessHeadroom {
    fn sample(&mut self, now: std::time::Instant, bytes: usize, available: impl FnOnce() -> usize) {
        self.activity = self.activity.saturating_add(bytes);
        // No idle timer. Check again on an allocation burst or on the
        // next reservation after a pause, not for each packet.
        if self.activity < MIB
            && self.sampled.is_some_and(|then| {
                now.saturating_duration_since(then) < std::time::Duration::from_millis(100)
            })
        {
            return;
        }
        self.sampled = Some(now);
        self.activity = 0;
        let free = available();
        // Non-app hosts may always report zero. Once a usable reading
        // was seen, zero can mean the limit has already been reached.
        self.supported |= free != 0;
        self.low = self.supported
            && if self.low {
                free < 12 * MIB
            } else {
                free <= 8 * MIB
            };
    }
}

impl State {
    fn constrained(&self) -> bool {
        #[cfg(any(target_os = "ios", test))]
        if self.process.low {
            return true;
        }
        self.warning
    }

    #[cfg(target_os = "ios")]
    fn sample_headroom(&mut self, bytes: usize) {
        unsafe extern "C" {
            fn os_proc_available_memory() -> usize;
        }
        self.process.sample(std::time::Instant::now(), bytes, || {
            // SAFETY: os/proc.h declares a parameterless size_t function
            // available since iOS 13. The Apple SDK targets iOS 15+.
            unsafe { os_proc_available_memory() }
        });
    }

    fn update(&mut self) -> bool {
        let constrained = self.constrained();
        let c = &mut self.counters;
        let old = c.pressure;
        c.peak = c.peak.max(c.used);
        // Hysteresis keeps transport policies stable around the high mark.
        c.pressure = constrained
            || if c.pressure {
                c.used > c.limit / 2
            } else {
                c.used >= c.limit - c.limit / 4
            };
        !old && c.pressure
    }
}

#[derive(Debug)]
struct Inner {
    profile: Profile,
    state: Mutex<State>,
    pressure: Arc<Notify>,
    shared: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

#[derive(Clone, Debug)]
pub struct Budget(Arc<Inner>);

tokio::task_local! { static ACTIVE: Budget; }

pub(crate) fn scoped_class() -> Option<MemoryClass> {
    ACTIVE
        .try_with(|b| {
            if b.is_mobile() {
                MemoryClass::Constrained
            } else {
                MemoryClass::Standard
            }
        })
        .ok()
}

impl Budget {
    fn new(profile: Profile) -> Self {
        let limit = match profile {
            Profile::Mobile => 24 * MIB,
            Profile::LowMemory => 16 * MIB,
            Profile::Standard => usize::MAX,
        };
        Self(Arc::new(Inner {
            profile,
            state: Mutex::new(State {
                counters: Snapshot {
                    limit,
                    ..Default::default()
                },
                ..Default::default()
            }),
            pressure: Arc::new(Notify::new()),
            shared: Mutex::new(HashMap::new()),
        }))
    }

    pub fn mobile() -> Self {
        Self::new(Profile::Mobile)
    }
    pub fn low_memory() -> Self {
        Self::new(Profile::LowMemory)
    }
    pub fn standard() -> Self {
        Self::new(Profile::Standard)
    }

    /// Standalone transports use the host default. Core-created dialers
    /// override it without mutating another Core's policy.
    pub fn current() -> Self {
        ACTIVE.try_with(Clone::clone).unwrap_or_else(|_| {
            static STANDARD: OnceLock<Budget> = OnceLock::new();
            static MOBILE: OnceLock<Budget> = OnceLock::new();
            match crate::memory_class() {
                MemoryClass::Standard => STANDARD.get_or_init(Self::standard),
                MemoryClass::Constrained => MOBILE.get_or_init(Self::mobile),
            }
            .clone()
        })
    }

    /// Capture the handle before spawning child tasks. Tokio task locals
    /// deliberately do not follow a spawn onto a new task.
    pub fn scope<F: Future>(&self, f: F) -> impl Future<Output = F::Output> + use<F> {
        ACTIVE.scope(self.clone(), f)
    }

    pub fn sync_scope<T>(&self, f: impl FnOnce() -> T) -> T {
        ACTIVE.sync_scope(self.clone(), f)
    }

    /// One resource of each concrete type per budget. The resource must
    /// not hold a strong reference back to this budget.
    pub fn shared<T: Any + Send + Sync>(&self, init: impl FnOnce() -> Arc<T>) -> Arc<T> {
        let key = TypeId::of::<T>();
        let resources = &self.0.shared;
        if let Some(v) = resources.lock().unwrap().get(&key).cloned() {
            return v.downcast().expect("type keyed resource");
        }
        let candidate = init();
        resources
            .lock()
            .unwrap()
            .entry(key)
            .or_insert(candidate)
            .clone()
            .downcast()
            .expect("type keyed resource")
    }

    pub fn is_mobile(&self) -> bool {
        self.0.profile != Profile::Standard
    }
    pub fn is_low_memory(&self) -> bool {
        self.0.profile == Profile::LowMemory
    }
    pub fn under_pressure(&self) -> bool {
        self.is_mobile() && self.snapshot().pressure
    }
    /// Optional growth stops at the high mark, but a small opening on
    /// an existing connection can be cheaper than a replacement handshake.
    /// Host warnings and the LowMemory policy always take precedence.
    pub(crate) fn permits_small_opening(&self) -> bool {
        let state = self.0.state.lock().unwrap();
        let c = &state.counters;
        !state.constrained()
            && (!c.pressure || (!self.is_low_memory() && c.used < c.limit - c.limit / 8))
    }

    pub(crate) fn upload_snapshot(&self) -> (Snapshot, bool) {
        let state = self.0.state.lock().unwrap();
        (state.counters, state.constrained())
    }

    pub fn snapshot(&self) -> Snapshot {
        self.0.state.lock().unwrap().counters
    }

    pub fn set_pressure(&self, warning: bool) {
        if self.is_mobile() {
            let mut s = self.0.state.lock().unwrap();
            s.warning = warning;
            let changed = s.update();
            drop(s);
            if changed {
                self.0.pressure.notify_waiters();
            }
        }
    }

    /// Wake idle owners on a host warning or the high-water transition.
    /// Subscribe before sampling the state, including before the first poll.
    pub fn wait_for_pressure(&self) -> impl Future<Output = ()> + Send + 'static {
        let notified = self.0.pressure.clone().notified_owned();
        let now = self.under_pressure();
        async move {
            if !now {
                notified.await;
            }
        }
    }

    pub fn limit(&self, category: Category) -> usize {
        let (mobile, low) = match category {
            Category::XhttpUpload | Category::KcpTx => (4, 2),
            // Includes completion slots. Multiple H2 connections may
            // share the unused part, charged only as DATA arrives.
            Category::H2 => (9, 4),
            Category::H3 => (11, 5),
            Category::Hy2 => (16, 5),
            Category::KcpRx => (5, 3),
            Category::Hy2Udp | Category::TunPacket | Category::GrpcTx => (2, 1),
            // 6 MiB of shared DATA credit, one legal 4 MiB Hunk and
            // 512 KiB overhead. This is a ceiling inside the Core limit.
            Category::Grpc => {
                return match self.0.profile {
                    Profile::Standard => usize::MAX,
                    Profile::Mobile => 10 * MIB + MIB / 2,
                    Profile::LowMemory => 6 * MIB,
                };
            }
            Category::TunTcp => (12, 8),
            Category::TunUdp => (3, 2),
        };
        match self.0.profile {
            Profile::Standard => usize::MAX,
            Profile::Mobile => mobile * MIB,
            Profile::LowMemory => low * MIB,
        }
    }

    fn charge(
        &self,
        category: Category,
        bytes: usize,
        spare: usize,
        pressure_step: Option<usize>,
    ) -> bool {
        if !self.is_mobile() || bytes == 0 {
            return true;
        }
        let mut s = self.0.state.lock().unwrap();
        #[cfg(target_os = "ios")]
        s.sample_headroom(bytes);
        // Recheck the optional step while holding the accounting lock. A
        // host warning can arrive between sampling and taking the credit.
        if let Some(step) = pressure_step {
            let c = &s.counters;
            if s.constrained()
                || (c.pressure
                    && (self.is_low_memory()
                        || bytes > step
                        || c.used.saturating_add(bytes) > c.limit - c.limit / 8))
            {
                #[cfg(target_os = "ios")]
                if s.update() {
                    drop(s);
                    self.0.pressure.notify_waiters();
                }
                return false;
            }
        }
        // A snapshot used for sizing an optional increase may be stale
        // after another session grows. Test its floor under the same lock.
        let ok = self.claim(&mut s.counters, category, bytes, spare, true);
        if !ok {
            s.counters.denied = s.counters.denied.saturating_add(1);
        }
        let changed = s.update();
        drop(s);
        if changed {
            self.0.pressure.notify_waiters();
        }
        ok
    }

    fn claim(
        &self,
        c: &mut Snapshot,
        category: Category,
        bytes: usize,
        spare: usize,
        reserve: bool,
    ) -> bool {
        // Even when bulk data fills its share, the packets acknowledging it
        // and a DNS query must be able to make forward progress independently.
        let floor = if self.is_low_memory() {
            64 * 1024usize
        } else {
            128 * 1024usize
        };
        let protected: usize = [Category::TunUdp, Category::TunPacket]
            .into_iter()
            .filter(|other| *other != category)
            .map(|other| floor.saturating_sub(c.by_category[other as usize]))
            .sum();
        let part = &mut c.by_category[category as usize];
        if bytes > (c.limit - c.used).saturating_sub(protected)
            || bytes > (self.limit(category) - *part).saturating_sub(spare)
        {
            return false;
        }
        if reserve {
            *part += bytes;
            c.used += bytes;
        }
        true
    }

    pub fn try_reserve(&self, category: Category, bytes: usize) -> Option<Reservation> {
        self.charge(category, bytes, 0, None).then(|| Reservation {
            budget: self.clone(),
            category,
            bytes,
        })
    }

    /// Queue a blocked request once. A release transfers capacity to
    /// eligible waiters before unblocking them. Unrelated categories do
    /// not repoll, and retrying an allocation cannot inflate denied.
    pub fn reserve(
        &self,
        category: Category,
        bytes: usize,
    ) -> impl Future<Output = Option<Reservation>> + Send + 'static {
        let budget = self.clone();
        async move {
            if budget.acquire(category, bytes, 0, true).await {
                Some(Reservation {
                    budget,
                    category,
                    bytes,
                })
            } else {
                None
            }
        }
    }

    /// For poll-based writers whose caller can abandon a write without
    /// dropping the stream. Wake them without charging an unused grant.
    /// Always retry try_reserve after a positive hint.
    pub fn wait_available(
        &self,
        category: Category,
        bytes: usize,
    ) -> impl Future<Output = bool> + Send + 'static {
        self.wait_available_preserving(category, bytes, 0)
    }

    // Mirror try_grow_preserving at registration and on wake-up. The
    // spare belongs to the category, not to the total Core reservation.
    pub(crate) fn wait_available_preserving(
        &self,
        category: Category,
        bytes: usize,
        spare: usize,
    ) -> impl Future<Output = bool> + Send + 'static {
        let budget = self.clone();
        async move { budget.acquire(category, bytes, spare, false).await }
    }

    async fn acquire(&self, category: Category, bytes: usize, spare: usize, reserve: bool) -> bool {
        if bytes > self.limit(category).saturating_sub(spare) {
            return false;
        }
        if !self.is_mobile() || bytes == 0 {
            return true;
        }
        let (ready, pressure) = {
            let mut s = self.0.state.lock().unwrap();
            #[cfg(target_os = "ios")]
            s.sample_headroom(bytes);
            let fits = self.claim(&mut s.counters, category, bytes, spare, reserve);
            let pressure = (cfg!(target_os = "ios") || (fits && reserve)) && s.update();
            if fits {
                (None, pressure)
            } else {
                if reserve {
                    s.counters.denied = s.counters.denied.saturating_add(1);
                }
                let ready = Arc::new(Notify::new());
                s.waiting.push_back(Request {
                    category,
                    spare,
                    bytes,
                    reserve,
                    ready: ready.clone(),
                });
                (Some(ready), pressure)
            }
        };
        if pressure {
            self.0.pressure.notify_waiters();
        }
        if let Some(ready) = ready {
            let mut guard = CancelWait {
                budget: self,
                category,
                bytes: if reserve { bytes } else { 0 },
                ready: Some(&ready),
            };
            ready.notified().await;
            guard.ready = None;
        }
        true
    }

    fn release(&self, category: Category, bytes: usize) {
        let mut s = self.0.state.lock().unwrap();
        s.counters.used -= bytes;
        s.counters.by_category[category as usize] -= bytes;
        let State {
            counters, waiting, ..
        } = &mut *s;
        let mut ready = Vec::new();
        // FIFO among requests which fit. DNS and acks can progress even
        // while a large body is waiting for its own category's credit.
        waiting.retain(|req| {
            let fits = self.claim(counters, req.category, req.bytes, req.spare, req.reserve);
            if fits {
                ready.push(req.ready.clone());
                false
            } else {
                true
            }
        });
        let changed = s.update();
        drop(s);
        if changed {
            self.0.pressure.notify_waiters();
        }
        for signal in ready {
            signal.notify_one();
        }
    }
}

#[derive(Debug)]
struct Request {
    reserve: bool,
    spare: usize,
    category: Category,
    bytes: usize,
    ready: Arc<Notify>,
}

struct CancelWait<'a> {
    budget: &'a Budget,
    category: Category,
    bytes: usize,
    ready: Option<&'a Arc<Notify>>,
}

impl Drop for CancelWait<'_> {
    fn drop(&mut self) {
        let Some(ready) = self.ready else { return };
        let mut s = self.budget.0.state.lock().unwrap();
        if let Some(i) = s.waiting.iter().position(|r| Arc::ptr_eq(&r.ready, ready)) {
            s.waiting.remove(i);
        } else if self.bytes != 0 {
            // Granted but cancelled before the task could accept it.
            drop(s);
            self.budget.release(self.category, self.bytes);
        }
    }
}

/// Move this with the allocation. Wrapping the owner in Arc keeps the
/// charge until its last user goes away, including cancellation paths.
#[derive(Debug)]
pub struct Reservation {
    budget: Budget,
    category: Category,
    bytes: usize,
}

impl Reservation {
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Transfer an awaited grant without a gap between release and reacquisition.
    pub(crate) fn merge(&mut self, mut other: Self) {
        assert!(Arc::ptr_eq(&self.budget.0, &other.budget.0) && self.category == other.category);
        self.bytes += std::mem::take(&mut other.bytes);
    }

    pub fn try_grow(&mut self, extra: usize) -> bool {
        self.try_grow_preserving(extra, 0)
    }

    pub(crate) fn try_grow_preserving(&mut self, extra: usize, spare: usize) -> bool {
        self.try_grow_guarded(extra, spare, None)
    }

    /// Limit optional growth during automatic pressure. A host warning
    /// blocks it entirely, even if the request fits the individual pool.
    pub(crate) fn try_grow_guarded(
        &mut self,
        extra: usize,
        spare: usize,
        pressure_step: Option<usize>,
    ) -> bool {
        let Some(next) = self.bytes.checked_add(extra) else {
            return false;
        };
        if !self
            .budget
            .charge(self.category, extra, spare, pressure_step)
        {
            return false;
        }
        self.bytes = next;
        true
    }

    pub fn shrink_to(&mut self, bytes: usize) {
        if bytes >= self.bytes {
            return;
        }
        let returned = self.bytes - bytes;
        self.bytes = bytes;
        if self.budget.is_mobile() {
            self.budget.release(self.category, returned);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.shrink_to(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Category::*;

    #[test]
    fn concurrent_bulk_growth_preserves_admission_space() {
        let budget = Budget::low_memory();
        let spare = MIB / 2;
        let existing = budget
            .try_reserve(Hy2, budget.limit(Hy2) - spare - MIB)
            .unwrap();
        let start = std::sync::Barrier::new(4);
        let grants = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        let mut held = budget.try_reserve(Hy2, 0).unwrap();
                        start.wait();
                        held.try_grow_preserving(MIB / 2, spare);
                        held
                    })
                })
                .collect();
            workers
                .into_iter()
                .map(|w| w.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(grants.iter().map(Reservation::bytes).sum::<usize>(), MIB);
        let admission = budget.try_reserve(Hy2, spare).unwrap();
        drop((admission, grants, existing));
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn process_headroom_handles_unknown_zero_bursts_and_hysteresis() {
        let mut p = ProcessHeadroom::default();
        let now = std::time::Instant::now();
        p.sample(now, 1, || 0);
        assert!(!p.low);
        p.sample(now, MIB - 1, || panic!("duplicate probe"));
        p.sample(now, 1, || 8 * MIB);
        assert!(p.low);
        p.sample(now, MIB, || 10 * MIB);
        assert!(p.low);
        p.sample(now + std::time::Duration::from_millis(101), 1, || 12 * MIB);
        assert!(!p.low);
        p.sample(now + std::time::Duration::from_secs(2), 1, || 0);
        assert!(p.low);
    }

    #[tokio::test]
    async fn process_headroom_and_explicit_warnings_cannot_clear_each_other() {
        let budget = Budget::mobile();
        let mut held = budget.try_reserve(H3, 4096).unwrap();
        let set_process = |free| {
            let mut state = budget.0.state.lock().unwrap();
            state
                .process
                .sample(std::time::Instant::now(), MIB, || free);
            state.update();
        };
        set_process(6 * MIB);
        budget.set_pressure(false);
        assert!(budget.under_pressure());
        assert!(!budget.permits_small_opening());
        assert!(!held.try_grow_guarded(4096, 0, Some(8192)));
        assert!(budget.reserve(TunPacket, 1500).await.is_some());
        budget.set_pressure(true);
        set_process(14 * MIB);
        assert!(budget.under_pressure());
        budget.set_pressure(false);
        assert!(!budget.under_pressure());
        assert!(held.try_grow_guarded(4096, 0, Some(8192)));
        drop(held);
        assert_eq!(budget.snapshot().used, 0);
    }

    #[tokio::test]
    async fn concurrent_categories_obey_both_caps_and_release_on_cancel() {
        let b = Budget::mobile();
        let mut handles = Vec::new();
        for n in 0..40 {
            let b = b.clone();
            handles.push(tokio::spawn(async move {
                b.try_reserve([TunTcp, H3, Grpc, KcpRx][n % 4], MIB)
            }));
        }
        let mut owned = Vec::new();
        for h in handles {
            owned.extend(h.await.unwrap());
        }
        let full = b.snapshot();
        assert_eq!(full.used, full.limit - MIB);
        let tail = b.try_reserve(XhttpUpload, 768 * 1024).unwrap();
        assert!(b.try_reserve(XhttpUpload, 1).is_none());
        let ack = b.try_reserve(TunPacket, 128 * 1024).unwrap();
        let dns = b.try_reserve(TunUdp, 128 * 1024).unwrap();
        assert_eq!(b.snapshot().used, full.limit);
        drop((ack, dns));
        assert!(full.pressure);
        assert_eq!(full.denied, 17);
        assert!(!owned[0].try_grow(usize::MAX));
        let waiting = tokio::spawn(b.reserve(XhttpUpload, 128));
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        waiting.abort();
        assert!(waiting.await.is_err());
        let next = tokio::spawn(b.reserve(XhttpUpload, 128));
        tokio::task::yield_now().await;
        owned[0].shrink_to(MIB - 128);
        let last = Arc::new(
            tokio::time::timeout(std::time::Duration::from_secs(2), next)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
        );
        drop((owned, tail));
        assert!(!b.under_pressure());
        drop(last.clone());
        assert_eq!(b.snapshot().used, 128);
        drop(last);
        assert_eq!(b.snapshot().used, 0);
        assert!(b.reserve(TunPacket, usize::MAX).await.is_none());
        assert!(b.0.state.lock().unwrap().waiting.is_empty());
    }

    #[tokio::test]
    async fn blocked_requests_do_not_spin_and_cancelled_grants_pass_to_the_next_waiter() {
        let b = Budget::mobile();
        let held = b.try_reserve(Grpc, b.limit(Grpc)).unwrap();
        let mut first = Box::pin(b.reserve(Grpc, b.limit(Grpc)));
        let mut second = Box::pin(b.reserve(Grpc, b.limit(Grpc)));
        assert!(futures_util::poll!(&mut first).is_pending());
        assert!(futures_util::poll!(&mut second).is_pending());
        for _ in 0..128 {
            drop(b.try_reserve(TunPacket, 1500).unwrap());
            assert!(futures_util::poll!(&mut second).is_pending());
        }
        assert_eq!(b.snapshot().denied, 2);
        drop(held);
        assert!(futures_util::poll!(&mut second).is_pending());
        assert_eq!(b.snapshot().used, b.limit(Grpc));
        drop(first);
        let grant = second.await.unwrap();
        assert_eq!(grant.bytes(), b.limit(Grpc));
        drop(grant);
        assert_eq!(b.snapshot().used, 0);
    }

    #[tokio::test]
    async fn an_abandoned_write_hint_holds_no_grant() {
        let b = Budget::low_memory();
        let held = b.try_reserve(KcpTx, b.limit(KcpTx)).unwrap();
        let mut hint = Box::pin(b.wait_available(KcpTx, 64));
        assert!(futures_util::poll!(&mut hint).is_pending());
        drop(held);
        assert_eq!(b.snapshot().used, 0);
        let all = b.try_reserve(KcpTx, b.limit(KcpTx)).unwrap();
        drop(hint);
        assert_eq!(b.snapshot().used, all.bytes());
        drop(all);
        assert!(b.wait_available(KcpTx, 64).await);
        assert_eq!(b.snapshot().used, 0);
        assert!(!b.wait_available(KcpTx, usize::MAX).await);
    }

    #[tokio::test]
    async fn pressure_edges_survive_the_interval_before_first_poll() {
        let b = Budget::low_memory();
        let mut host = Box::pin(b.wait_for_pressure());
        b.set_pressure(true);
        b.set_pressure(false);
        assert!(futures_util::poll!(&mut host).is_ready());
        let mut auto = Box::pin(b.wait_for_pressure());
        assert!(futures_util::poll!(&mut auto).is_pending());
        let tcp = b.try_reserve(TunTcp, 8 * MIB).unwrap();
        let other = b.try_reserve(H2, 4 * MIB).unwrap();
        assert!(futures_util::poll!(&mut auto).is_ready());
        assert!(futures_util::poll!(Box::pin(b.wait_for_pressure())).is_ready());
        drop((tcp, other));
        assert!(!b.under_pressure());
    }

    #[tokio::test]
    async fn profiles_and_shared_resources_are_isolated_across_awaits() {
        let a = Budget::low_memory();
        let b = Budget::standard();
        let held = a.try_reserve(TunPacket, MIB).unwrap();
        assert!(a.try_reserve(TunPacket, 1).is_none());
        let (x, y) = tokio::join!(
            a.scope(async {
                tokio::task::yield_now().await;
                assert_eq!(crate::memory_class(), MemoryClass::Constrained);
                Budget::current()
            }),
            b.scope(async {
                tokio::task::yield_now().await;
                assert_eq!(crate::memory_class(), MemoryClass::Standard);
                Budget::current()
            })
        );
        assert_eq!(x.snapshot().used, MIB);
        assert_eq!(y.snapshot().used, 0);
        a.set_pressure(true);
        assert!(x.under_pressure());
        assert!(!y.under_pressure());
        drop(held);
        assert!(x.under_pressure());
        a.set_pressure(false);
        assert!(!x.under_pressure());
        let first = a.shared(|| Arc::new(1usize));
        assert!(Arc::ptr_eq(&first, &x.shared(|| Arc::new(2usize))));
        assert!(!Arc::ptr_eq(&first, &y.shared(|| Arc::new(3usize))));
    }
}
