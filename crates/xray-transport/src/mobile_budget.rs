//! Per-Core accounting for buffers which otherwise grow with the number
//! of outbounds. These are byte reservations, not an estimate of resident
//! memory. The host still needs headroom for its allocator, TLS and code.
use std::{
    any::{Any, TypeId},
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, OnceLock},
};

use tokio::sync::Notify;

use crate::MemoryClass;

const MIB: usize = 1 << 20;
const COUNT: usize = 11;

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
    waiting: usize,
}

impl State {
    fn update(&mut self) {
        let c = &mut self.counters;
        c.peak = c.peak.max(c.used);
        // Hysteresis keeps transport policies stable around the high mark.
        c.pressure = self.warning
            || if c.pressure {
                c.used > c.limit / 2
            } else {
                c.used >= c.limit - c.limit / 4
            };
    }
}

#[derive(Debug)]
struct Inner {
    profile: Profile,
    state: Mutex<State>,
    available: Notify,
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
            available: Notify::new(),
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
    pub fn snapshot(&self) -> Snapshot {
        self.0.state.lock().unwrap().counters
    }

    pub fn set_pressure(&self, warning: bool) {
        if self.is_mobile() {
            let mut s = self.0.state.lock().unwrap();
            s.warning = warning;
            s.update();
        }
    }

    pub fn limit(&self, category: Category) -> usize {
        let mib = match self.0.profile {
            Profile::Standard => return usize::MAX,
            Profile::Mobile => [4, 6, 8, 4, 5, 8, 2, 8, 12, 3, 2],
            Profile::LowMemory => [2, 4, 5, 2, 3, 5, 1, 6, 8, 2, 1],
        };
        mib[category as usize] * MIB
    }

    fn charge(&self, category: Category, bytes: usize) -> bool {
        if !self.is_mobile() || bytes == 0 {
            return true;
        }
        let mut s = self.0.state.lock().unwrap();
        let c = &mut s.counters;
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
            || bytes > self.limit(category) - *part
        {
            c.denied = c.denied.saturating_add(1);
            return false;
        }
        *part += bytes;
        c.used += bytes;
        s.update();
        true
    }

    pub fn try_reserve(&self, category: Category, bytes: usize) -> Option<Reservation> {
        self.charge(category, bytes).then(|| Reservation {
            budget: self.clone(),
            category,
            bytes,
        })
    }

    /// A cancelled waiter owns no bytes. Subscribe before checking capacity
    /// so a release between the failed check and first poll cannot be lost.
    pub fn reserve(
        &self,
        category: Category,
        bytes: usize,
    ) -> impl Future<Output = Option<Reservation>> + Send + 'static {
        let budget = self.clone();
        async move {
            if bytes > budget.limit(category) {
                return None;
            }
            if let Some(slot) = budget.try_reserve(category, bytes) {
                return Some(slot);
            }
            struct Waiter<'a>(&'a Inner);
            impl Drop for Waiter<'_> {
                fn drop(&mut self) {
                    self.0.state.lock().unwrap().waiting -= 1;
                }
            }
            budget.0.state.lock().unwrap().waiting += 1;
            let _waiting = Waiter(&budget.0);
            loop {
                let ready = budget.0.available.notified();
                if let Some(slot) = budget.try_reserve(category, bytes) {
                    return Some(slot);
                }
                ready.await;
            }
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
        let Some(next) = self.bytes.checked_add(extra) else {
            return false;
        };
        if !self.budget.charge(self.category, extra) {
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
            let mut s = self.budget.0.state.lock().unwrap();
            s.counters.used -= returned;
            s.counters.by_category[self.category as usize] -= returned;
            s.update();
            let wake = s.waiting != 0;
            drop(s);
            if wake {
                self.budget.0.available.notify_waiters();
            }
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
        assert_eq!(b.0.state.lock().unwrap().waiting, 0);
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
