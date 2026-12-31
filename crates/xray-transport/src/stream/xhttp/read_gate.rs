//! A strict bound on the response DATA that HTTP/2 connections hold unread,
//! kept by pausing their socket reads, and the stream windows that keep
//! them from reaching it.
//!
//! A byte the server sends becomes process memory only when a connection
//! reads it off its socket; until then it waits in the kernel and TCP pushes
//! back. So connections that share a [`ReadGate`] stop reading while the DATA
//! they have read and their readers have not yet taken reaches the gate's
//! limit, and read again once readers bring it back under: under seven
//! eighths of it, or under half the room above what streams whose readers
//! stopped hold, whichever is higher.
//!
//! Paused reads stop everything on a connection: a small exchange and the
//! control frames wait behind a full socket with the rest, and the TCP
//! window shuts. So the gate is a backstop. On a connection made with
//! [`ConnectionStreams::with_stream_windows`] each stream's window follows
//! its reader instead, so that queues stay short and the gate stays open:
//!
//! - Every stream opens with the protocol's window, [`PROTOCOL_WINDOW`],
//!   which the connection's SETTINGS carry, and is granted a share of
//!   [`OPEN_BUDGET`] on top once its response headers arrive: what streams
//!   that have not earned their windows left of it, over the streams
//!   waiting for theirs, between [`OPEN_LEAST`] and [`OPEN_MOST`]. A lone
//!   download opens with the most, each of a dozen that open together with
//!   about a third of a MiB, each of a hundred with the least. The share
//!   goes back to the budget as the stream's reader takes its bytes, and
//!   what is left of it once the stream's window first grows, once its
//!   connection finds it, after a whole evaluation interval, holding less
//!   than [`OPEN_LEAST`] unread, or when it goes away. A new stream
//!   evaluates its connection before it takes its share, so that streams
//!   gone quiet since give theirs back first. A stream whose response is a status only, an upload's
//!   ([`ConnectionStreams::register_status_only`]), takes no share and does
//!   not count as waiting: its response may not come before the upload
//!   ends.
//! - A window grows by grants, which raise one stream's window and leave
//!   the connection's alone (h2's `FlowControl::grant_capacity`). A reader
//!   that ran dry and took a whole window since the window last grew keeps
//!   up, and its window doubles, up to the most a stream may have, while the
//!   gate stayed open meanwhile and the stream was not behind within
//!   [`BEHIND_FOR`].
//! - A stream whose queue stood above its cap over an evaluation interval
//!   ([`EVAL_EVERY`]) is behind: it withholds the excess over half its cap
//!   from what its reader returns, credit h2 is not given back, so that its
//!   window shrinks to what keeps its reader fed. Once its reader runs dry
//!   and takes a whole window again it gets withheld credit back, in steps
//!   of a cap or a quarter of its window.
//! - All windows share the room under the gate's limit, so that readers that
//!   kept up and then stop, as an app's downloads do when it pauses a video,
//!   do not fill it. What a stream would come to hold if its reader stopped
//!   ([`StreamState::load`]) is what it holds, and for a stream in use its
//!   window. The room ([`ReadGate::room`]) is what all of them leave under
//!   the limit. A window grows only as far as the room it leaves, and only
//!   when its reader took all of it within [`GROW_WITHIN`]; one that came to
//!   be more than a quarter larger than the room withholds credit until it
//!   is not. So a lone download's window reaches half the limit, each of `n`
//!   the limit over `n + 1`, and one more share stays free. Of what stopped
//!   readers leave, the others make do with the same shares.
//! - The caps are shares of one process-wide budget for standing queues,
//!   [`STANDING_BUDGET`]: each stream behind lately may keep the budget over
//!   their number, between [`STREAM_FLOOR`] and [`STREAM_HIGH`].
//! - The connection window is not shared out: the peer may always send the
//!   connection's fixed window on top of what its streams hold unread and
//!   withhold, so that nothing one stream holds uses up what the others may
//!   be sent. It bounds only what is on the way, as on a standard host.
//!
//! A burst of new streams may still reach the gate's limit before their
//! windows settle, and the gate closes a few times while they start. With
//! readers at a steady pace, past that start-up, it does not close.
//!
//! Accounting is exact and needs nothing from h2. Each connection's reads
//! pass through a [`FrameCounter`] that follows the frame headers in the
//! stream: the payload of a DATA frame counts, as it is read, against the
//! stream it belongs to if that stream has a reader registered
//! ([`ConnectionStreams::register`]), and goes back as the reader takes its
//! bytes or when the reader goes away. Frames of any other type, padding,
//! and DATA for streams without a reader (one reset or never opened) count
//! nothing, so traffic that is not response data never closes the gate.
//!
//! The gate is strict: every stream's unread DATA counts, whether its reader
//! reads or not. A connection reads the frame it has begun to its end, since
//! h2 hands no part of a DATA frame to its reader before all of it, so each
//! connection may carry the gate past its limit by one frame.
//!
//! Readers that stopped could hold the gate closed for everybody. A stream
//! is stalled when it holds unread DATA and its reader has taken nothing for
//! [`STALL_AFTER`]. Stalled streams are left alone while the others have
//! room. When they crowd the others out, [`STALLED_STREAMS`] decides: reset
//! them, or hold them and keep everybody waiting until they read. They do
//! when they hold more than seven eighths of the limit as it closes or as
//! their connection is evaluated: then those that stalled first are reset,
//! until the rest cannot come to hold more than half of it. And they do when
//! the gate stays closed for [`STALL_AFTER`]: then all of them are.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::task::{Context, Waker};

use tokio::sync::Notify;
use tokio::time::{Duration, Instant};

use crate::mobile_budget::{Budget, Reservation};

/// What the connections of a constrained host may hold unread together.
pub(crate) const CONSTRAINED_UNREAD_LIMIT: usize = 8 * 1024 * 1024;

/// How long a stream's reader may take nothing, while the stream holds
/// unread DATA, before the stream counts as stalled.
pub(crate) const STALL_AFTER: Duration = Duration::from_secs(5);

/// The least time between two checks for stalled streams crowding the
/// others out, made when the gate closes.
const CHECK_EVERY: Duration = Duration::from_secs(1);

/// What a gate does with stalled streams that crowd the others out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StalledStreams {
    /// Reset every stalled stream (RST_STREAM CANCEL): its reader sees an
    /// error and the bytes it held go.
    Reset,
    /// Keep them: the others wait until the stalled readers read.
    Hold,
}

/// The least time between two evaluations of one connection's streams.
pub(crate) const EVAL_EVERY: Duration = Duration::from_millis(100);

/// A stream whose reader took nothing for this long, while others read,
/// counts as stopped for the gate's reopen mark. Shorter than
/// [`STALL_AFTER`], which still decides about resets.
pub(crate) const PARK_AFTER: Duration = Duration::from_millis(300);

/// What the streams of a constrained host that are behind may keep standing
/// together, shared out evenly: each may keep its share
/// ([`ReadGate::stream_cap`]) between [`STREAM_FLOOR`] and
/// [`STREAM_HIGH`].
pub(crate) const STANDING_BUDGET: usize = 2 * 1024 * 1024;

/// The most a stream may keep standing: what 16 streams behind each keep.
pub(crate) const STREAM_HIGH: usize = 128 * 1024;

/// The least a stream may keep standing, about one DATA frame; a stream
/// whose queue stood above it over an interval is behind.
pub(crate) const STREAM_FLOOR: usize = 16 * 1024;

/// A stream that was behind within this long does not double its window:
/// its reader, not its window, holds it back.
pub(crate) const BEHIND_FOR: Duration = Duration::from_secs(1);

/// The window HTTP/2 gives every stream before anything is granted
/// (RFC 9113 6.5.2): what a regulated connection's SETTINGS keep.
pub(crate) const PROTOCOL_WINDOW: usize = 65_535;

/// What the streams of a constrained host may hold of windows they did not
/// earn. A stream opens with a share of what is left of it
/// ([`ReadGate::opening_window`]): what is left over the streams waiting
/// for theirs, between [`OPEN_LEAST`] and [`OPEN_MOST`]. The stream gives
/// its share back as its reader takes its bytes; what is left of it goes
/// back once its window first grows, once its connection finds its queue
/// short after a whole interval, or when it goes away.
pub(crate) const OPEN_BUDGET: usize = 4 * 1024 * 1024;

/// The least window a stream opens with.
pub(crate) const OPEN_LEAST: usize = 64 * 1024;

/// The most window a stream opens with: what a lone download opens with.
pub(crate) const OPEN_MOST: usize = 1024 * 1024;

/// A window grows only when its reader took all of it within this: one that
/// takes longer is not what holds the stream back on any path with a shorter
/// round trip. It is also the step in which a stream's reading is
/// remembered ([`StreamState::load`]).
pub(crate) const GROW_WITHIN: Duration = Duration::from_secs(1);

/// The least window the room under the limit shrinks a stream to: about what
/// it opens with next to many others.
pub(crate) const ROOM_LEAST: usize = STREAM_HIGH;

/// Why stalled streams are looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Check {
    /// The gate closed, or a connection found stalled streams: at most once
    /// per [`CHECK_EVERY`].
    Closed,
    /// Streams came to count as stalled while the gate stayed closed.
    Due,
    /// The gate has stayed closed for [`STALL_AFTER`].
    Frozen,
}

/// What this build does with stalled streams that crowd the others out.
pub(crate) const STALLED_STREAMS: StalledStreams = StalledStreams::Reset;

const FRAME_HEADER_LEN: usize = 9;
const DATA_FRAME: u8 = 0x0;
const PADDED: u8 = 0x8;
// Match h2's DEFAULT_DATA_FRAME_OVERHEAD_THRESHOLD. Small frames can
// exhaust connection-level metadata long before the unread byte limit.
pub(crate) const SMALL_DATA: usize = 256;
const COMPACT_AFTER_FRAMES: usize = 64;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What ends a stream for its gate: called once, with no lock held, with
/// the credit the stream withheld from h2, to be released with it.
pub(crate) type ResetStream = Box<dyn FnOnce(usize) + Send>;

/// Unread response DATA of the connections that share it, and whether they
/// may read.
pub struct ReadGate {
    // DATA that has not arrived yet cannot be measured by the read gate.
    // Limit the additional credit advertised on *all* mobile connections,
    // even when an active stream becomes a stopped reader after growing.
    growth: Option<MobileGrowth>,
    limit: usize,
    /// The gate opens again once counted DATA falls to this, so that it does
    /// not close and open for every frame.
    reopen: usize,
    counted: AtomicUsize,
    /// What streams whose readers stopped hold, as their connections last
    /// found it: the gate reopens with room left above it, not only below
    /// `reopen`.
    parked: AtomicUsize,
    /// Changes only under `waiting`'s lock. `counted` and `closed` are
    /// written and read in sequentially consistent order, and a closing
    /// thread checks `counted` again after it stores `closed`, so a reader
    /// that drains the gate as it closes is never missed.
    closed: AtomicBool,
    waiting: Mutex<Vec<Waker>>,
    /// Counts the times the gate closed.
    closures: AtomicU64,
    /// Streams behind (whose queue stood), as their connections last found
    /// them: they share [`STANDING_BUDGET`].
    behind: AtomicUsize,
    /// What streams opened with and have not earned yet.
    opening: AtomicUsize,
    /// Streams whose request is out and whose opening window is not yet
    /// granted.
    awaiting: AtomicUsize,
    /// What the streams would come to hold if their readers stopped
    /// ([`StreamState::load`]), as last summed, and what windows grew by
    /// since.
    load: AtomicUsize,
    /// The clock `load_due` counts from.
    epoch: Instant,
    /// Nanoseconds after `epoch` when `load` is summed again.
    load_due: AtomicU64,
    /// The most streams behind lately, and when that was.
    behind_peak: Mutex<(usize, Instant)>,
    /// A task watches for stalled streams once the gate first closed.
    watching: AtomicBool,
    last_check: Mutex<Option<Instant>>,
    on_close: Notify,
    connections: Mutex<Vec<Weak<ConnectionStreams>>>,
    policy: StalledStreams,
    resets: AtomicU64,
}

impl std::fmt::Debug for ReadGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadGate")
            .field("limit", &self.limit)
            .field("counted", &self.counted)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

struct MobileGrowth {
    initial: usize,
    extra: usize,
    available: AtomicUsize,
    bulk: Arc<AtomicUsize>,
}

impl MobileGrowth {
    fn speculative(&self) -> usize {
        // HEADERS alone cannot distinguish a download from a long-lived
        // control call. Reserve most of the pool for proven DATA demand.
        self.extra.min((self.extra / 16).max(PROTOCOL_WINDOW))
    }
}

impl ReadGate {
    /// A gate that closes at `limit` bytes unread and opens again at seven
    /// eighths of it, with this build's [`STALLED_STREAMS`].
    pub fn new(limit: usize) -> Arc<Self> {
        Self::with_policy(limit, STALLED_STREAMS)
    }

    pub(crate) fn mobile(limit: usize, initial: usize, extra: usize) -> Arc<Self> {
        debug_assert!(initial > 0 && initial + extra < limit);
        Self::build(
            limit,
            STALLED_STREAMS,
            Some(MobileGrowth {
                initial,
                extra,
                available: AtomicUsize::new(extra),
                bulk: Arc::new(AtomicUsize::new(0)),
            }),
        )
    }

    fn grant(&self, wanted: usize) -> usize {
        let Some(growth) = &self.growth else {
            return wanted;
        };
        // Never block a reader waiting for growth. Returning normal stream
        // credit must still make progress when the extra pool is empty.
        growth
            .available
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                (left > 0).then(|| left.saturating_sub(wanted))
            })
            .map_or(0, |left| left.min(wanted))
    }

    /// [`Self::new`] that holds stalled streams rather than resetting them.
    pub fn holding_stalled_streams(limit: usize) -> Arc<Self> {
        Self::with_policy(limit, StalledStreams::Hold)
    }

    fn with_policy(limit: usize, policy: StalledStreams) -> Arc<Self> {
        Self::build(limit, policy, None)
    }

    fn build(limit: usize, policy: StalledStreams, growth: Option<MobileGrowth>) -> Arc<Self> {
        Arc::new(Self {
            growth,
            limit,
            reopen: limit - limit / 8,
            counted: AtomicUsize::new(0),
            parked: AtomicUsize::new(0),
            behind: AtomicUsize::new(0),
            opening: AtomicUsize::new(0),
            awaiting: AtomicUsize::new(0),
            load: AtomicUsize::new(0),
            epoch: Instant::now(),
            load_due: AtomicU64::new(0),
            behind_peak: Mutex::new((0, Instant::now())),
            closed: AtomicBool::new(false),
            waiting: Mutex::new(Vec::new()),
            closures: AtomicU64::new(0),
            watching: AtomicBool::new(false),
            last_check: Mutex::new(None),
            on_close: Notify::new(),
            connections: Mutex::new(Vec::new()),
            policy,
            resets: AtomicU64::new(0),
        })
    }

    /// The gate a constrained host's connections share.
    pub(crate) fn constrained() -> Arc<Self> {
        static GATE: OnceLock<Arc<ReadGate>> = OnceLock::new();
        Arc::clone(GATE.get_or_init(|| Self::new(CONSTRAINED_UNREAD_LIMIT)))
    }

    /// Response DATA read and not yet taken by its readers.
    pub fn unread(&self) -> usize {
        self.counted.load(Ordering::SeqCst)
    }

    /// Whether the gate is closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Streams this gate reset because their readers stalled.
    pub fn resets(&self) -> u64 {
        self.resets.load(Ordering::Relaxed)
    }

    /// The times this gate closed.
    pub fn closures(&self) -> u64 {
        self.closures.load(Ordering::SeqCst)
    }

    /// Whether a connection may read now. A closed gate wakes `cx` when it
    /// opens.
    pub(crate) fn poll_open(self: &Arc<Self>, cx: &Context<'_>) -> bool {
        if !self.closed.load(Ordering::SeqCst) {
            return true;
        }
        let mut waiting = lock(&self.waiting);
        if !self.closed.load(Ordering::SeqCst) {
            return true;
        }
        // Closed with too little counted to stay closed cannot happen; if it
        // did, opening here is what keeps the connections alive.
        if self.counted.load(Ordering::SeqCst) <= self.reopen_mark() {
            self.closed.store(false, Ordering::SeqCst);
            let others = std::mem::take(&mut *waiting);
            drop(waiting);
            for waker in others {
                waker.wake();
            }
            return true;
        }
        if !waiting.iter().any(|waker| waker.will_wake(cx.waker())) {
            waiting.push(cx.waker().clone());
        }
        drop(waiting);
        // A connection that waits here is who the stall watch serves. If the
        // watch went with another runtime, this one starts it again.
        self.ensure_watch();
        false
    }

    fn add(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let now = self.counted.fetch_add(bytes, Ordering::SeqCst) + bytes;
        if now < self.limit || self.closed.load(Ordering::SeqCst) {
            return;
        }
        let mut waiting = lock(&self.waiting);
        if self.closed.load(Ordering::SeqCst) || self.counted.load(Ordering::SeqCst) < self.limit {
            return;
        }
        self.closed.store(true, Ordering::SeqCst);
        // A `release` that drained the gate before it saw `closed` leaves
        // this to us.
        if self.counted.load(Ordering::SeqCst) <= self.reopen_mark() {
            self.closed.store(false, Ordering::SeqCst);
            let others = std::mem::take(&mut *waiting);
            drop(waiting);
            for waker in others {
                waker.wake();
            }
            return;
        }
        self.closures.fetch_add(1, Ordering::SeqCst);
        drop(waiting);
        self.on_close.notify_waiters();
    }

    /// Where a closed gate opens again: at seven eighths of the limit, or
    /// once half the room above what stopped readers hold is free, so that
    /// streams nobody reads do not keep the others waiting with room left
    /// under the limit. Always below the limit, which does not move.
    fn reopen_mark(&self) -> usize {
        let parked = self.parked.load(Ordering::SeqCst).min(self.limit);
        let room = parked + (self.limit - parked) / 2;
        self.reopen.max(room).min(self.limit - self.limit / 64)
    }

    /// What each stream behind may keep standing: an even share of
    /// [`STANDING_BUDGET`], between [`STREAM_FLOOR`] and [`STREAM_HIGH`].
    pub(crate) fn stream_cap(&self) -> usize {
        (STANDING_BUDGET / self.behind_lately().max(1)).clamp(STREAM_FLOOR, STREAM_HIGH)
    }

    /// The most streams behind within [`BEHIND_FOR`]: the cap follows a
    /// rise at once and a fall only after that, so that streams that just
    /// caught up do not all regrow at the same moment.
    fn behind_lately(&self) -> usize {
        let now = self.behind.load(Ordering::Relaxed);
        let mut peak = lock(&self.behind_peak);
        let at = Instant::now();
        if now >= peak.0 || at.saturating_duration_since(peak.1) >= BEHIND_FOR {
            *peak = (now, at);
        }
        peak.0
    }

    /// The room under the limit: what is left of it next to all the streams
    /// would come to hold if their readers stopped now. Call with no lock
    /// held.
    pub(crate) fn room(&self, now: Instant) -> usize {
        let at = nanos(now.saturating_duration_since(self.epoch));
        let due = self.load_due.load(Ordering::Relaxed);
        if at >= due
            && self
                .load_due
                .compare_exchange(
                    due,
                    at + nanos(EVAL_EVERY),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            let mut load = 0;
            for connection in self.connections() {
                for stream in lock(&connection.streams).values() {
                    load += lock(stream).load(now);
                }
            }
            self.load.store(load, Ordering::Relaxed);
        }
        self.limit.saturating_sub(self.load.load(Ordering::Relaxed))
    }

    /// The window a stream opens with: what streams that have not earned
    /// their windows left of [`OPEN_BUDGET`], shared among the streams
    /// awaiting theirs, and at most half of `room` ([`Self::room`]), between
    /// [`OPEN_LEAST`] and [`OPEN_MOST`]. Taken from the budget until the
    /// stream gives it back ([`Self::earned`]).
    pub(crate) fn opening_window(&self, room: usize) -> usize {
        let left = OPEN_BUDGET.saturating_sub(self.opening.load(Ordering::Relaxed));
        // Shared among the streams waiting for theirs, this one included.
        let awaiting = self.awaiting.load(Ordering::Relaxed).max(1);
        let window = (left / awaiting).min(room / 2).clamp(OPEN_LEAST, OPEN_MOST);
        self.opening.fetch_add(window, Ordering::Relaxed);
        self.load.fetch_add(window, Ordering::Relaxed);
        window
    }

    /// A stream gives back `window` of what it opened with: its reader took
    /// that much, its window grew, or it went away.
    pub(crate) fn earned(&self, window: usize) {
        self.opening.fetch_sub(window, Ordering::Relaxed);
    }

    /// The streams behind on one connection changed from `before` to `now`.
    pub(crate) fn behind_changed(&self, before: usize, now: usize) {
        if now > before {
            self.behind.fetch_add(now - before, Ordering::Relaxed);
        } else {
            self.behind.fetch_sub(before - now, Ordering::Relaxed);
        }
    }

    /// What streams whose readers stopped hold on one connection changed
    /// from `before` to `now`.
    pub(crate) fn parked_changed(&self, before: usize, now: usize) {
        if now == before {
            return;
        }
        if now > before {
            self.parked.fetch_add(now - before, Ordering::SeqCst);
            self.release(0);
        } else {
            self.parked.fetch_sub(before - now, Ordering::SeqCst);
        }
    }

    fn release(&self, bytes: usize) {
        let now = self
            .counted
            .fetch_sub(bytes, Ordering::SeqCst)
            .saturating_sub(bytes);
        if !self.closed.load(Ordering::SeqCst) || now > self.reopen_mark() {
            return;
        }
        let waiting = {
            let mut waiting = lock(&self.waiting);
            if !self.closed.load(Ordering::SeqCst)
                || self.counted.load(Ordering::SeqCst) > self.reopen_mark()
            {
                return;
            }
            self.closed.store(false, Ordering::SeqCst);
            std::mem::take(&mut *waiting)
        };
        for waker in waiting {
            waker.wake();
        }
    }

    fn connections(&self) -> Vec<Arc<ConnectionStreams>> {
        let mut connections = lock(&self.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        connections.iter().filter_map(Weak::upgrade).collect()
    }

    /// Unread DATA of each stream, summed.
    pub fn held(&self) -> usize {
        self.connections()
            .iter()
            .flat_map(|connection| {
                lock(&connection.streams)
                    .values()
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .map(|stream| lock(&stream).unread)
            .sum()
    }

    /// Starts the stall watch, once per gate, from a task of the runtime
    /// the connections run on.
    fn ensure_watch(self: &Arc<Self>) {
        if self.watching.swap(true, Ordering::SeqCst) {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                // Moved into the task, so that it goes with the task even if
                // the runtime stops before the task first runs.
                let watching = Watching(Arc::clone(self));
                runtime.spawn(Arc::clone(self).watch(watching));
            }
            Err(_) => self.watching.store(false, Ordering::SeqCst),
        }
    }

    /// While the gate is closed: checks whether stalled streams crowd the
    /// others out when it closes, and again [`STALL_AFTER`] later if it
    /// stayed closed all along. While it is open it waits for the next
    /// closure, with no timer.
    async fn watch(self: Arc<Self>, _watching: Watching) {
        loop {
            let closed = self.on_close.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            if !self.is_closed() {
                // A Core can be stopped and restarted on one host runtime.
                // Its last connection wakes this watch for teardown.
                if self.connections().is_empty() {
                    return;
                }
                closed.await;
                if !self.is_closed() {
                    continue;
                }
            }
            let closure = self.closures.load(Ordering::SeqCst);
            let closed_at = Instant::now();
            self.check(closed_at, Check::Closed);
            // Streams that come to count as stalled while the gate stays
            // closed are looked at when they do, not only once it has
            // stayed closed for the stall time. And as nothing arrives and
            // readers that ran dry take nothing, no connection would find
            // that readers stopped: this does, so that the gate opens again
            // with the room above what those hold.
            loop {
                let frozen_at = closed_at + STALL_AFTER;
                let now = Instant::now();
                let next = self
                    .next_stall(now)
                    .map_or(frozen_at, |stall| stall.min(frozen_at))
                    .min(now + PARK_AFTER);
                tokio::time::sleep_until(next).await;
                self.look_for_stopped_readers(Instant::now());
                if !self.is_closed() || self.closures.load(Ordering::SeqCst) != closure {
                    break;
                }
                let now = Instant::now();
                if now >= frozen_at {
                    self.check(now, Check::Frozen);
                    break;
                }
                self.check(now, Check::Due);
            }
        }
    }

    /// Evaluates every connection, for the gate's reopen mark: a reader that
    /// waits on one connection waits for the readers that stopped on all.
    fn look_for_stopped_readers(&self, now: Instant) {
        let connections = self.connections();
        let others_read = connections.iter().any(|connection| {
            lock(&connection.streams)
                .values()
                .any(|stream| lock(stream).unread == 0)
        });
        for connection in connections {
            connection.evaluate_with(now, others_read);
        }
    }

    /// The earliest time after `now` at which a stream that holds unread
    /// DATA and is not stalled yet comes to count as stalled.
    fn next_stall(&self, now: Instant) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        for connection in self.connections() {
            for stream in lock(&connection.streams).values() {
                let state = lock(stream);
                let at = state.last_progress + STALL_AFTER;
                if state.unread > 0 && at > now {
                    next = Some(next.map_or(at, |next| next.min(at)));
                }
            }
        }
        next
    }

    /// Resets (or holds) stalled streams if they crowd the others out. Once
    /// the gate has been closed for [`STALL_AFTER`] ([`Check::Frozen`]) all
    /// of them go. When they hold more than [`Self::reopen`], which leaves
    /// the others less than an eighth of the limit, those that stalled first
    /// go, until the rest cannot come to hold more than half the limit.
    /// Checks made because the gate closed ([`Check::Closed`]) come at most
    /// once per [`CHECK_EVERY`].
    pub(crate) fn check(&self, now: Instant, why: Check) -> usize {
        let frozen = why == Check::Frozen;
        if why == Check::Closed {
            let mut last = lock(&self.last_check);
            if last.is_some_and(|last| now.saturating_duration_since(last) < CHECK_EVERY) {
                return 0;
            }
            *last = Some(now);
        }
        let mut stalled = Vec::new();
        for connection in self.connections() {
            for (&id, stream) in lock(&connection.streams).iter() {
                let state = lock(stream);
                if state.unread > 0
                    && now.saturating_duration_since(state.last_progress) >= STALL_AFTER
                {
                    stalled.push(Stalled {
                        connection: Arc::clone(&connection),
                        id,
                        stream: Arc::clone(stream),
                        since: state.last_progress,
                        unread: state.unread,
                        most: state.effective().max(state.unread),
                    });
                }
            }
        }
        let held: usize = stalled.iter().map(|stalled| stalled.unread).sum();
        if held == 0 || (!frozen && held <= self.reopen) {
            return 0;
        }
        if self.policy == StalledStreams::Hold {
            return 0;
        }
        // What is left counts with its whole window: a stalled stream still
        // fills it, and would otherwise crowd the others out again at the
        // next check.
        let mut left: usize = stalled.iter().map(|stalled| stalled.most).sum();
        stalled.sort_by_key(|stalled| stalled.since);
        let mut reset = 0;
        for Stalled {
            connection,
            id,
            stream,
            since,
            most,
            ..
        } in stalled
        {
            if !frozen && left <= self.limit / 2 {
                break;
            }
            left -= most;
            let (left, withheld, handle) = {
                let mut state = lock(&stream);
                // A concurrent reader or another connection's check may have
                // made this snapshot obsolete while we sorted the candidates.
                if state.was_reset || state.unread == 0 || state.last_progress != since {
                    continue;
                }
                state.was_reset = true;
                state.end_opening(self);
                let withheld = state.take_withheld();
                state.return_growth(self);
                (
                    std::mem::take(&mut state.unread),
                    withheld,
                    state.reset.take(),
                )
            };
            lock(&connection.streams).remove(&id);
            connection.release(left);
            connection.unwithhold(withheld);
            if let Some(handle) = handle {
                handle(withheld);
            }
            self.resets.fetch_add(1, Ordering::Relaxed);
            reset += left;
        }
        reset
    }
}

/// A stream [`ReadGate::check`] found stalled.
struct Stalled {
    connection: Arc<ConnectionStreams>,
    id: u32,
    stream: Arc<Mutex<StreamState>>,
    /// When its reader last took something.
    since: Instant,
    unread: usize,
    /// The most it may come to hold: its window, or what it holds.
    most: usize,
}

/// Held by the stall watch: a runtime that stops drops the watch with it,
/// and the next closure, on whatever runtime, starts another. Connections
/// that already wait on a closed gate are woken, so that one of another
/// runtime starts the watch there instead of waiting unwatched.
struct Watching(Arc<ReadGate>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.watching.store(false, Ordering::SeqCst);
        let waiting = std::mem::take(&mut *lock(&self.0.waiting));
        for waker in waiting {
            waker.wake();
        }
    }
}

struct StreamState {
    readers: Option<Arc<AtomicUsize>>,
    /// DATA received and not yet taken by the reader.
    unread: usize,
    /// When the reader last took something, or the stream was registered.
    last_progress: Instant,
    /// Ends the stream when its reader stalled; `None` once used.
    reset: Option<ResetStream>,
    // A mobile XHTTP reader starts in its caller. Move a standing queue
    // into compact blocks only when it would pin the HTTP parser's pages.
    compact: Option<Box<dyn FnOnce() + Send>>,
    // Number of small DATA entries not yet extracted from h2. Independent
    // of byte credit, which still belongs to the reader until delivery.
    small_frames: Option<usize>,
    /// The gate reset the stream: DATA still arriving counts nothing.
    was_reset: bool,
    /// The least `unread` since the connection's last evaluation.
    least: usize,
    /// What the reader took since the connection's last evaluation.
    taken: usize,
    /// Credit the reader returned that was not released to h2: the stream's
    /// window, less this, is what its peer may send it.
    withheld: usize,
    /// What is still to be withheld from the reader's next returns.
    owed: usize,
    /// The queue the stream may keep standing, as of the last evaluation.
    cap: usize,
    /// The stream's window: the protocol's, and what was granted on top.
    window: usize,
    /// The reader found nothing to read since the window last grew.
    ran_dry: bool,
    /// What the reader took since the window last grew, or since it last
    /// took longer than [`GROW_WITHIN`] over a window.
    taken_since_growth: usize,
    /// When `taken_since_growth` began.
    growth_from: Instant,
    /// What the reader took in this step of [`GROW_WITHIN`] and in the one
    /// before, and when this one began.
    recent: (usize, usize),
    recent_from: Instant,
    /// What is still to be withheld from the reader's next returns because
    /// the window outgrew the room under the gate's limit.
    excess: usize,
    /// Credit was withheld since the window last grew: it grows back in
    /// cap-sized steps, not by doubling.
    trimmed: bool,
    /// What the stream holds of the opening budget: what it was granted,
    /// less what its reader took, until its window first grows.
    opening: usize,
    /// The stream counts among the gate's streams awaiting their opening
    /// window.
    awaiting: bool,
    /// The gate's closures when the window last grew: a window grows only
    /// while the gate has stayed open since.
    closures: u64,
    /// When the stream was last behind (its queue stood): within
    /// [`BEHIND_FOR`] of that its window does not double.
    behind_at: Option<Instant>,
    /// The stream has been through a whole evaluation interval, so that
    /// `least` says something.
    measured: bool,
}

impl StreamState {
    fn extracted(&mut self, count: usize) {
        if count != 0 {
            if let Some(pending) = &mut self.small_frames {
                *pending = pending.saturating_sub(count);
            }
        }
    }

    fn compact_backlog(&mut self, stalled: bool) {
        if self.was_reset || self.compact.is_none() {
            return;
        }
        // A short burst normally drains on the next reader poll. Bound
        // large bursts immediately, and compact smaller standing queues
        // during the normal evaluation pass, without another timer.
        if self
            .small_frames
            .is_some_and(|count| count >= COMPACT_AFTER_FRAMES)
            || self.unread >= STREAM_HIGH * 2
            || (stalled && self.unread >= STREAM_FLOOR)
        {
            if let Some(start) = self.compact.take() {
                self.small_frames = None;
                start();
            }
        }
    }

    fn return_growth(&mut self, gate: &ReadGate) {
        if let Some(readers) = self.readers.take() {
            readers.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(growth) = &gate.growth {
            let extra = std::mem::replace(&mut self.window, growth.initial) - growth.initial;
            if extra != 0 {
                growth.available.fetch_add(extra, Ordering::Relaxed);
            }
        }
    }

    fn end_opening(&mut self, gate: &ReadGate) {
        if std::mem::take(&mut self.awaiting) {
            gate.awaiting.fetch_sub(1, Ordering::Relaxed);
        }
        if self.opening != 0 {
            gate.earned(std::mem::take(&mut self.opening));
        }
    }

    /// What the peer may send the stream beyond what its reader took.
    fn effective(&self) -> usize {
        self.window - self.withheld
    }

    /// The reader took `bytes`.
    fn took(&mut self, bytes: usize, now: Instant) {
        let (this, before) = self.recently(now);
        if now.saturating_duration_since(self.recent_from) >= GROW_WITHIN {
            self.recent_from = now;
        }
        self.recent = (this + bytes, before);
    }

    fn account_growth(&mut self, gate: &ReadGate, bytes: usize, now: Instant) {
        if now.saturating_duration_since(self.growth_from) > GROW_WITHIN {
            self.restart_growth(now);
        }
        self.taken_since_growth += bytes;
        // A closed gate means memory was limiting progress. Do not earn
        // further credit for bytes read during that interval.
        let closures = gate.closures();
        if closures != self.closures || gate.is_closed() {
            self.closures = closures;
            self.ran_dry = false;
            self.restart_growth(now);
        }
    }

    fn grow_toward(
        &mut self,
        connection: &ConnectionStreams,
        estimate: usize,
        now: Instant,
    ) -> Option<usize> {
        // A first short response can precede a large, synchronous write.
        // Further BDP growth requires consuming a full window.
        let target = if self.taken_since_growth >= self.effective() {
            estimate
        } else {
            estimate.min(128 << 10)
        };
        if target <= self.window
            || self.taken_since_growth == 0
            || self.was_reset
            || connection.under_pressure()
        {
            return None;
        }
        let grant = connection.gate.grant(target - self.window);
        self.window += grant;
        self.restart_growth(now);
        Some(grant)
    }

    /// Counts what the reader takes towards the next growth from now on.
    fn restart_growth(&mut self, now: Instant) {
        self.taken_since_growth = 0;
        self.growth_from = now;
    }

    /// What the reader took in the current step of [`GROW_WITHIN`] and in
    /// the one before it.
    fn recently(&self, now: Instant) -> (usize, usize) {
        let past = now.saturating_duration_since(self.recent_from);
        if past < GROW_WITHIN {
            self.recent
        } else if past < GROW_WITHIN * 2 {
            (0, self.recent.0)
        } else {
            (0, 0)
        }
    }

    /// What the stream would come to hold if its reader stopped: what it
    /// holds, and for a stream in use its window, as far as its peer has
    /// lately shown that it fills it. A window nobody uses counts nothing,
    /// so that connections kept open do not hold the others' down.
    fn load(&self, now: Instant) -> usize {
        let (this, before) = self.recently(now);
        self.effective()
            .min(this + before + self.opening)
            .max(self.unread)
    }

    /// Takes all withheld credit, and anything still owed.
    fn take_withheld(&mut self) -> usize {
        self.owed = 0;
        self.excess = 0;
        std::mem::take(&mut self.withheld)
    }
}

/// The streams of one connection whose DATA counts against its gate.
pub(crate) struct ConnectionStreams {
    // XHTTP mobile charges DATA before polling the socket. Other users
    // of this frame parser may manage their own window reservations.
    pub(crate) charged: OnceLock<(Budget, Mutex<Reservation>)>,
    gate: Arc<ReadGate>,
    registering: Mutex<()>,
    streams: Mutex<HashMap<u32, Arc<Mutex<StreamState>>>>,
    /// The stream level and the connection window that goes with it, on a
    /// connection whose streams regulate their own windows.
    windows: Option<StreamWindows>,
}

impl std::fmt::Debug for ConnectionStreams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectionStreams").finish_non_exhaustive()
    }
}

impl Drop for ConnectionStreams {
    fn drop(&mut self) {
        if let Some(windows) = &mut self.windows {
            self.gate.parked_changed(*windows.stopped.get_mut(), 0);
            self.gate.behind_changed(*windows.behind.get_mut(), 0);
        }
        if self.gate.watching.load(Ordering::SeqCst)
            && lock(&self.gate.connections)
                .iter()
                .all(|member| member.strong_count() == 0)
        {
            self.gate.on_close.notify_waiters();
        }
    }
}

/// What a connection keeps for its streams' windows: kept on the paths DATA
/// arrives and leaves by with an atomic or two each; a lock is taken only
/// when an evaluation is due.
struct StreamWindows {
    /// The clock `due` counts from.
    epoch: Instant,
    /// The connection's unread DATA, counted as the gate counts it.
    unread: AtomicUsize,
    /// Credit the connection's streams withheld from h2: in h2's in-flight
    /// count, yet not memory.
    withheld: AtomicUsize,
    /// Nanoseconds after `epoch` when the next evaluation is due.
    due: AtomicU64,
    /// Held while the connection is evaluated.
    evaluating: Mutex<()>,
    /// The connection window the peer may fill whatever the streams hold.
    window: usize,
    /// The connection window target last handed to the driver.
    target: AtomicUsize,
    /// A target the driver has not applied yet, or zero.
    pending: AtomicU32,
    /// What streams whose readers stopped held at the last evaluation, as
    /// reported to the gate.
    stopped: AtomicUsize,
    /// The streams behind (whose queue stood) at the last evaluation, as
    /// reported to the gate.
    behind: AtomicUsize,
    /// The most window a stream may grow to.
    stream_max: usize,
    /// The gate's closures at the last evaluation.
    closures: AtomicU64,
    driver: Mutex<Option<Waker>>,
}

impl StreamWindows {
    /// What the peer may send in all: the connection window on top of what
    /// the streams hold unread and withhold, so that neither uses up what the
    /// others may be sent.
    fn wanted(&self) -> usize {
        self.window + self.unread.load(Ordering::Relaxed) + self.withheld.load(Ordering::Relaxed)
    }

    /// Hands the driver a new target if it moved, or (`drift`) if it moved
    /// up by an eighth of the window.
    fn offer(&self, drift: bool) {
        let wanted = self.wanted();
        let applied = self.target.load(Ordering::Relaxed);
        let due = if drift {
            wanted >= applied + self.window / 8
        } else {
            wanted != applied
        };
        if due {
            self.target.store(wanted, Ordering::Relaxed);
            if self.pending.swap(window(wanted), Ordering::AcqRel) == 0 {
                let driver = lock(&self.driver).clone();
                if let Some(driver) = driver {
                    driver.wake();
                }
            }
        }
    }
}

impl ConnectionStreams {
    pub(crate) fn new(gate: Arc<ReadGate>) -> Arc<Self> {
        Self::build(gate, None)
    }

    /// [`Self::new`] for a connection whose streams regulate their own
    /// windows, opened with `window` as its connection window and the
    /// protocol's 65,535 bytes as every stream's, which each grows by grants
    /// up to `stream_max`.
    pub(crate) fn with_stream_windows(
        gate: Arc<ReadGate>,
        window: usize,
        stream_max: u32,
    ) -> Arc<Self> {
        let now = Instant::now();
        Self::build(
            gate,
            Some(StreamWindows {
                epoch: now,
                unread: AtomicUsize::new(0),
                withheld: AtomicUsize::new(0),
                due: AtomicU64::new(nanos(EVAL_EVERY)),
                evaluating: Mutex::new(()),
                window,
                target: AtomicUsize::new(window),
                pending: AtomicU32::new(0),
                stopped: AtomicUsize::new(0),
                behind: AtomicUsize::new(0),
                stream_max: stream_max as usize,
                closures: AtomicU64::new(0),
                driver: Mutex::new(None),
            }),
        )
    }

    fn build(gate: Arc<ReadGate>, windows: Option<StreamWindows>) -> Arc<Self> {
        let connection = Arc::new(Self {
            charged: OnceLock::new(),
            gate: Arc::clone(&gate),
            registering: Mutex::new(()),
            streams: Mutex::new(HashMap::new()),
            windows,
        });
        let mut connections = lock(&gate.connections);
        connections.retain(|connection| connection.strong_count() > 0);
        connections.push(Arc::downgrade(&connection));
        connection
    }

    pub(crate) fn gate(&self) -> &Arc<ReadGate> {
        &self.gate
    }

    /// Whether the connection's streams regulate their own windows.
    pub(crate) fn regulates(&self) -> bool {
        self.windows.is_some()
    }

    /// The most window a stream may grow to; 0 without regulation.
    fn stream_max(&self) -> usize {
        self.windows
            .as_ref()
            .map_or(0, |windows| windows.stream_max)
    }

    /// Registration and applying an update are rare. The same driver polls
    /// repeatedly between updates and needs only a load on that path.
    pub(crate) fn take_target(&self, waker: &Waker, registered: &mut Option<Waker>) -> Option<u32> {
        let windows = self.windows.as_ref()?;
        if registered.as_ref().is_none_or(|old| !old.will_wake(waker)) {
            *lock(&windows.driver) = Some(waker.clone());
            *registered = Some(waker.clone());
        }
        if windows.pending.load(Ordering::Acquire) == 0 {
            return None;
        }
        match windows.pending.swap(0, Ordering::AcqRel) {
            0 => None,
            target => Some(target),
        }
    }

    /// Counts what its streams newly withheld from h2 and got back.
    fn withhold(&self, held: usize, granted: usize) {
        if let Some(windows) = &self.windows {
            if held > granted {
                windows
                    .withheld
                    .fetch_add(held - granted, Ordering::Relaxed);
                windows.offer(true);
            } else if granted > held {
                windows
                    .withheld
                    .fetch_sub(granted - held, Ordering::Relaxed);
            }
        }
    }

    /// Withheld credit that left the connection's sum.
    fn unwithhold(&self, bytes: usize) {
        self.withhold(0, bytes);
    }

    fn add(&self, bytes: usize) {
        self.gate.add(bytes);
        if let Some(windows) = &self.windows {
            windows.unread.fetch_add(bytes, Ordering::Relaxed);
            windows.offer(true);
        }
    }

    fn under_pressure(&self) -> bool {
        self.charged
            .get()
            .is_some_and(|(budget, _)| budget.under_pressure())
    }

    pub(crate) fn refund_read(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        if let Some((_, charge)) = self.charged.get() {
            let mut held = lock(charge);
            let remaining = held.bytes().checked_sub(bytes).expect("reserved DATA");
            held.shrink_to(remaining);
        }
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.refund_read(bytes);
        self.gate.release(bytes);
        if let Some(windows) = &self.windows {
            windows.unread.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    /// Evaluates the streams if an evaluation is due. Call with no lock
    /// held.
    pub(crate) fn evaluate(&self) {
        if self.windows.is_some() {
            self.evaluate_at(Instant::now());
        }
    }

    /// [`Self::evaluate`] at `now`.
    fn evaluate_at(&self, now: Instant) {
        self.evaluate_with(now, false);
    }

    /// [`Self::evaluate_at`], told whether a reader waits on another
    /// connection.
    fn evaluate_with(&self, now: Instant, others_wait: bool) {
        let Some(windows) = &self.windows else {
            return;
        };
        let at = nanos(now.saturating_duration_since(windows.epoch));
        if at < windows.due.load(Ordering::Relaxed) {
            return;
        }
        let Ok(_evaluating) = windows.evaluating.try_lock() else {
            return;
        };
        if at < windows.due.load(Ordering::Relaxed) {
            return;
        }
        windows.due.store(at + nanos(EVAL_EVERY), Ordering::Relaxed);
        let streams: Vec<_> = lock(&self.streams).values().cloned().collect();
        // Streams whose readers stopped, for the gate's reopen mark: only
        // while others read (one took something, or one holds nothing, its
        // reader waiting).
        let others_read = others_wait
            || streams.iter().any(|stream| {
                let stream = lock(stream);
                stream.taken > 0 || stream.unread == 0
            });
        let room = self.gate.room(now);
        let cap = self.gate.stream_cap();
        // While the gate holds the connection's reads, queues drain without
        // anything arriving: a stream that holds unread DATA is behind then
        // even if its queue did not stand the whole interval.
        let closures = self.gate.closures();
        let gated =
            self.gate.is_closed() || windows.closures.swap(closures, Ordering::Relaxed) != closures;
        let (mut stalled, mut stopped, mut behind) = (0, 0, 0);
        let mut gave_back = false;
        for stream in &streams {
            let mut stream = lock(stream);
            let idle = now.saturating_duration_since(stream.last_progress);
            let standing = stream.measured && stream.least >= STREAM_FLOOR;
            stream.compact_backlog(standing && idle >= EVAL_EVERY);
            if stream.unread > 0 && idle >= STALL_AFTER {
                stalled += stream.unread;
            }
            if stream.unread > 0 && (idle >= STALL_AFTER || (others_read && idle >= PARK_AFTER)) {
                stopped += stream.unread;
            }
            // A stream whose reader keeps its queue short (a light one, or
            // one that took what arrived, or one gone quiet) gives back what
            // is left of its opening share after its first interval: the
            // budget is for streams whose windows fill without being read.
            if stream.opening > 0 && stream.measured && stream.unread < OPEN_LEAST {
                self.gate.earned(std::mem::take(&mut stream.opening));
                gave_back = true;
            }
            // A mobile gate already caps aggregate advertised growth.
            // The recent activity of quiet calls should not shrink a
            // fast reader whose DATA queue is currently short.
            stream.excess = if self.gate.growth.is_some() && !gated && stream.unread < cap {
                0
            } else {
                excess(stream.effective(), room)
            };
            if regulate(&mut stream, cap, gated) {
                stream.behind_at = Some(now);
                behind += 1;
            }
        }

        if gave_back {
            // The room under the limit grew by it: sum it again when next
            // asked.
            self.gate.load_due.store(0, Ordering::Relaxed);
        }
        let before = windows.stopped.swap(stopped, Ordering::Relaxed);
        self.gate.parked_changed(before, stopped);
        let before = windows.behind.swap(behind, Ordering::Relaxed);
        self.gate.behind_changed(before, behind);
        windows.offer(false);
        drop(_evaluating);
        // Mobile already limits all advertised growth across connections.
        // Crossing the reopen mark alone must not reset paused downloads
        // while the gate is open and a sibling can still make progress.
        if stalled > 0 && (self.gate.growth.is_none() || self.gate.is_closed()) {
            // Stalled streams that crowd the others out go, by the gate's
            // own rule; it limits how often it looks.
            self.gate.check(now, Check::Closed);
        }
    }

    /// Hold from h2's synchronous send_request until register. The driver
    /// can already be on another thread reading the peer's first DATA while
    /// the caller is still finding the stream ID. Never hold across await.
    pub(crate) fn registration_guard(&self) -> MutexGuard<'_, ()> {
        lock(&self.registering)
    }

    /// Counts the DATA of stream `id` from now until the returned reader
    /// goes away. Register a stream before its response can arrive.
    pub(crate) fn register(self: &Arc<Self>, id: u32) -> StreamUnread {
        self.register_as(id, true)
    }

    /// [`Self::register`] for a stream whose response is a status only, an
    /// upload's: its DATA still counts, but it never waits for an opening
    /// window and takes none.
    pub(crate) fn register_status_only(self: &Arc<Self>, id: u32) -> StreamUnread {
        self.register_as(id, false)
    }

    fn register_as(self: &Arc<Self>, id: u32, opens: bool) -> StreamUnread {
        let awaiting = opens && self.windows.is_some();
        let now = Instant::now();
        let state = Arc::new(Mutex::new(StreamState {
            readers: None,
            unread: 0,
            last_progress: now,
            reset: None,
            compact: None,
            small_frames: (self.regulates() && self.gate.growth.is_some()).then_some(0),
            was_reset: false,
            least: 0,
            taken: 0,
            withheld: 0,
            owed: 0,
            cap: STREAM_HIGH,
            window: self
                .gate
                .growth
                .as_ref()
                .map_or(PROTOCOL_WINDOW, |g| g.initial),
            ran_dry: false,
            taken_since_growth: 0,
            growth_from: now,
            recent: (0, 0),
            recent_from: now,
            excess: 0,
            trimmed: false,
            opening: 0,
            awaiting,
            closures: self.gate.closures(),
            behind_at: None,
            measured: false,
        }));
        if awaiting {
            self.gate.awaiting.fetch_add(1, Ordering::Relaxed);
        }
        lock(&self.streams).insert(id, Arc::clone(&state));
        StreamUnread {
            connection: Arc::clone(self),
            id,
            state,
        }
    }

    #[cfg(test)]
    fn received(&self, id: u32, bytes: usize) -> usize {
        self.received_batch(id, bytes, 0, None)
    }

    /// DATA arrived for stream `id`: `bytes` count until its reader takes
    /// them. Nothing counts for a stream without a reader.
    fn received_batch(
        &self,
        id: u32,
        bytes: usize,
        small_frames: usize,
        mut hint: Option<&mut LastStream>,
    ) -> usize {
        let record = |stream: &Mutex<StreamState>| {
            let mut state = lock(stream);
            if state.was_reset {
                return false;
            }
            if bytes > 0 {
                state.unread += bytes;
                self.add(bytes);
            }
            if small_frames != 0 {
                if let Some(pending) = &mut state.small_frames {
                    *pending = pending.saturating_add(small_frames);
                }
            }
            state.compact_backlog(false);
            true
        };
        // A single busy response commonly spans dozens of socket reads.
        // The socket reader owns this weak hint. No map lock is needed on
        // a hit, and a released stream cannot pin a body or regain credit.
        let hit = hint.as_ref().is_some_and(|last| {
            last.id == id && last.state.upgrade().is_some_and(|stream| record(&stream))
        });
        if !hit {
            let mut lookup = || {
                let streams = lock(&self.streams);
                let stream = streams.get(&id)?;
                if let Some(last) = &mut hint {
                    last.id = id;
                    last.state = Arc::downgrade(stream);
                }
                Some(record(stream))
            };
            // A miss may race registration of a newly opened stream.
            if !lookup().unwrap_or_else(|| {
                let _registration = self.registration_guard();
                lookup().unwrap_or(false)
            }) {
                return 0;
            }
        }
        if self.gate.is_closed() {
            self.gate.ensure_watch();
        }
        self.evaluate();
        bytes
    }
}

fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// A window h2 takes: at most 2^31 - 1 (RFC 9113 6.9.1).
fn window(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(u32::MAX).min((1 << 31) - 1)
}

/// One stream's unread DATA. Dropping it releases what is left and stops
/// counting the stream.
pub(crate) struct StreamUnread {
    connection: Arc<ConnectionStreams>,
    id: u32,
    state: Arc<Mutex<StreamState>>,
}

impl std::fmt::Debug for StreamUnread {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamUnread")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl StreamUnread {
    /// h2 has released the frame descriptors. A partial application read
    /// leaves the rest of the payload charged normally.
    pub(crate) fn waiting_after(&self, count: usize) {
        let mut state = lock(&self.state);
        state.extracted(count);
        state.ran_dry = true;
    }

    /// Only regulated XHTTP connections can detect a standing queue.
    /// The callback may schedule a task, but cannot take the body or h2
    /// locks from inside the socket reader.
    pub(crate) fn compact_when_behind(&self, start: Box<dyn FnOnce() + Send>) {
        if self.connection.gate.growth.is_none() || !self.connection.regulates() {
            start();
            return;
        }
        let mut state = lock(&self.state);
        if !state.was_reset {
            state.compact = Some(start);
            state.compact_backlog(false);
        }
    }

    /// Count a bulk gRPC reader until reset or Drop. The stream may still
    /// be owned by the application long after the gate resets its body.
    pub(crate) fn track_reader(&self, readers: &Arc<AtomicUsize>) -> bool {
        let mut state = lock(&self.state);
        if state.was_reset {
            return false;
        }
        if state.readers.is_none() {
            readers.fetch_add(1, Ordering::Relaxed);
            state.readers = Some(Arc::clone(readers));
        }
        true
    }

    /// What ends the stream if its reader stalls and the gate resets it.
    pub(crate) fn on_reset(&self, reset: ResetStream) {
        let mut state = lock(&self.state);
        if state.was_reset {
            // The gate can reset a response before its owner polls HEADERS
            // or while it is installing the body. Deliver the missed reset.
            drop(state);
            reset(0);
        } else {
            state.reset = Some(reset);
        }
    }

    /// The window the stream opens with: returns what to grant it on top of
    /// the protocol's.
    pub(crate) fn opening_grant(&self) -> usize {
        let max = self.connection.stream_max();
        if max == 0 {
            return 0;
        }
        // Streams that have gone quiet since the connection was last
        // evaluated give back their shares before this one takes its own:
        // after a pause, nothing else would evaluate the connection until
        // this stream's data arrives.
        let now = Instant::now();
        self.connection.evaluate_at(now);
        let room = self.connection.gate.room(now);
        let mut state = lock(&self.state);
        if state.was_reset || !std::mem::take(&mut state.awaiting) {
            return 0;
        }
        let gate = &self.connection.gate;
        if let Some(growth) = &gate.growth {
            // Reserve a share at response HEADERS. Sending the first
            // WINDOW_UPDATE here avoids waiting for an entire DATA round
            // trip on an already busy connection. Status-only POSTs have
            // no opening, and all later growth uses this same pool.
            let awaiting = gate.awaiting.fetch_sub(1, Ordering::Relaxed).max(1);
            if self.connection.under_pressure() {
                return 0;
            }
            let reserve = growth.extra - growth.speculative();
            let remaining = growth
                .available
                .load(Ordering::Relaxed)
                .saturating_sub(reserve);
            let desired = (remaining / awaiting)
                .min(max.min(OPEN_MOST).saturating_sub(state.window))
                .min(room / 2);
            let grant = growth
                .available
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    (left > reserve && desired != 0)
                        .then(|| left.saturating_sub(desired).max(reserve))
                })
                .map_or(0, |left| desired.min(left - reserve));
            state.window += grant;
            gate.load.fetch_add(grant, Ordering::Relaxed);
            return grant;
        }
        let opening = gate.opening_window(room);
        self.connection
            .gate
            .awaiting
            .fetch_sub(1, Ordering::Relaxed);
        let window = opening.min(max);
        let grant = window.saturating_sub(state.window);
        state.window += grant;
        state.opening = opening;
        grant
    }

    /// The reader found nothing to read.
    #[cfg(test)]
    fn ran_dry(&self) {
        self.waiting_after(0);
    }

    /// The reader took `bytes`: returns the credit to release to h2 now,
    /// which is `bytes` less what the stream withholds, or more when it gets
    /// withheld credit back, and what to grant the stream on top.
    #[cfg(test)]
    pub(crate) fn consumed(&self, bytes: usize) -> (usize, usize) {
        self.consumed_with_estimate(bytes, 0)
    }

    pub(crate) fn consumed_batch(&self, bytes: usize, extracted: usize) -> (usize, usize) {
        self.account_read(bytes, 0, extracted)
    }

    /// gRPC refunds the connection on arrival. Apply its BDP estimate
    /// individually to readers, without raising SETTINGS on idle calls.
    pub(crate) fn consumed_with_estimate(&self, bytes: usize, estimate: usize) -> (usize, usize) {
        self.account_read(bytes, estimate, 0)
    }

    fn account_read(&self, bytes: usize, estimate: usize, extracted: usize) -> (usize, usize) {
        let now = Instant::now();
        let max = self.connection.stream_max();
        let room = if max > 0 {
            self.connection.gate.room(now)
        } else {
            0
        };
        let (taken, release, grant) = {
            let mut state = lock(&self.state);
            state.extracted(extracted);
            let taken = state.unread.min(bytes);
            state.unread -= taken;
            state.last_progress = now;
            state.account_growth(&self.connection.gate, bytes, now);
            if max == 0 && estimate != 0 {
                // gRPC and fixed windows have no XHTTP standing-queue
                // policy. They always return the bytes taken, with just
                // the optional per-call grant on top.
                let extra = state
                    .grow_toward(&self.connection, estimate, now)
                    .unwrap_or(0);
                drop(state);
                self.connection.release(taken);
                return (bytes, extra);
            }
            state.least = state.least.min(state.unread);
            state.taken += bytes;
            state.took(bytes, now);
            // A healthy mobile stream at the first growth threshold or
            // above cannot earn any more credit until it has consumed a
            // full window. Do not recalculate its fair share on every
            // partial read. The first bulk read must still register it.
            if max != 0
                && self.connection.gate.growth.is_some()
                && state.readers.is_some()
                && state.window >= 128 << 10
                && state.taken_since_growth < state.window
                && state.owed == 0
                && state.excess == 0
                && state.withheld == 0
            {
                drop(state);
                self.connection.release(taken);
                self.connection.evaluate_at(now);
                return (bytes, 0);
            }
            // The opening share goes back as the stream's own bytes are
            // taken: what was read of it is no longer credit nobody earned.
            let earned = state.opening.min(bytes);
            if earned > 0 {
                state.opening -= earned;
                self.connection.gate.earned(earned);
            }
            // Withheld only while the reader still has half its cap queued,
            // and never below its cap of window: a reader that empties its
            // queue in a burst is not held back, and the peer can always
            // send the stream something, so its reader always reads again.
            let held = state
                .owed
                .min(bytes)
                .min(state.unread.saturating_sub(state.cap / 2))
                .min(
                    state
                        .window
                        .saturating_sub(state.withheld)
                        .saturating_sub(state.cap),
                );
            state.owed -= held;
            state.withheld += held;
            // A window that outgrew the room gives back half of what its
            // reader takes, whatever its queue: it shrinks over the time its
            // reader takes a window or two, and the peer sends on meanwhile.
            let over = state
                .excess
                .min((bytes - held) / 2)
                .min(state.effective().saturating_sub(ROOM_LEAST));
            state.excess -= over;
            state.withheld += over;
            let held = held + over;
            if held > 0 {
                state.trimmed = true;
            }
            // A reader that ran dry and took a whole window since the window
            // last grew keeps up: its window grows, by doubling, or in
            // cap-sized steps for a stream that was trimmed, and never past
            // the room it leaves under the gate's limit.
            let (mut back, mut grant) = (0, 0);
            let effective = state.effective();
            let growth = room.saturating_sub(effective) / 2;
            let mobile_xhttp = self.connection.gate.growth.as_ref().filter(|_| max > 0);
            let mut awaiting_drain = false;
            let estimate = if let Some(pool) = mobile_xhttp {
                // Only readers that consume more than a short response
                // compete for the bulk allowance. Count them until reset
                // or Drop, just like the irrevocable wire credit itself.
                if state.taken_since_growth >= 24 << 10 && !state.was_reset && !state.trimmed {
                    let readers = state.readers.get_or_insert_with(|| {
                        pool.bulk.fetch_add(1, Ordering::Relaxed);
                        Arc::clone(&pool.bulk)
                    });
                    let bulk = (pool.extra - pool.speculative())
                        .max(pool.initial)
                        .min(pool.extra);
                    let active = readers.load(Ordering::Relaxed).max(1);
                    let share = bulk / active;
                    // At 900 Mbit/s and a 40 ms RTT a single transfer
                    // needs about 4.3 MiB in flight. Earn the last step
                    // only after draining a full shared window. A queued
                    // reader, an opening, or another bulk flow keeps the
                    // ordinary ceiling. No credit bypasses gate.grant().
                    const SHARED: usize = 3 << 20;
                    let long_path = active == 1
                        && effective >= SHARED
                        && effective < max.min(pool.initial + share)
                        && state.ran_dry
                        && state.withheld == 0;
                    // A read can cross the full-window mark a few bytes
                    // before the queue drains. Keep its progress until
                    // an actual drain within this growth interval, rather
                    // than requiring the two boundaries to coincide.
                    awaiting_drain = long_path && state.unread != 0;
                    let ceiling = if long_path && !awaiting_drain {
                        max
                    } else {
                        max.min(SHARED)
                    };
                    // Let the rest of the batch register before the first
                    // reader can spend a full MiB on its own.
                    let ramp = if effective < 128 << 10 {
                        effective * 2
                    } else {
                        OPEN_MOST.max(effective * 2)
                    };
                    ceiling.min(pool.initial + share).min(ramp)
                } else {
                    0
                }
            } else {
                estimate
            };
            if let Some(extra) = state.grow_toward(&self.connection, estimate, now) {
                grant = extra;
                if mobile_xhttp.is_some() && grant != 0 {
                    self.connection
                        .gate
                        .load
                        .fetch_add(grant, Ordering::Relaxed);
                }
            } else if !awaiting_drain
                && state.ran_dry
                && state.taken_since_growth >= effective
                && now.saturating_duration_since(state.growth_from) <= GROW_WITHIN
            {
                let lately_behind = state
                    .behind_at
                    .is_some_and(|at| now.saturating_duration_since(at) < BEHIND_FOR);
                if state.trimmed || state.withheld > 0 {
                    // In steps of a cap, or a quarter of its window once that
                    // is more: a whole doubling at once would make the queue
                    // jump by half the window.
                    back = state.withheld.min(state.cap.max(effective / 4)).min(growth);
                    state.withheld -= back;
                    if state.withheld == 0 {
                        state.trimmed = false;
                    }
                } else if mobile_xhttp.is_none()
                    && max > state.window
                    && !lately_behind
                    && !state.was_reset
                {
                    // A stream whose queue stood lately is held back by its
                    // reader, not its window: it does not double.
                    grant = self
                        .connection
                        .gate
                        .grant(effective.min(max - state.window).min(growth));
                    state.window += grant;
                }
                if back + grant > 0 {
                    self.connection
                        .gate
                        .load
                        .fetch_add(back + grant, Ordering::Relaxed);
                }
                state.ran_dry = false;
                state.restart_growth(now);
                let opening = std::mem::take(&mut state.opening);
                if opening > 0 {
                    self.connection.gate.earned(opening);
                }
            }
            self.connection.withhold(held, back);
            (taken, bytes - held + back, grant)
        };
        self.connection.release(taken);
        self.connection.evaluate_at(now);
        (release, grant)
    }

    /// Takes the credit the stream withheld from h2, for the caller to
    /// release as the stream ends.
    pub(crate) fn take_withheld(&self) -> usize {
        let withheld = lock(&self.state).take_withheld();
        self.connection.unwithhold(withheld);
        withheld
    }
}

impl Drop for StreamUnread {
    fn drop(&mut self) {
        lock(&self.connection.streams).remove(&self.id);
        let (left, withheld) = {
            let mut state = lock(&self.state);
            // A frame counter may have upgraded its weak hint just before
            // the map removal. Under this same lock it either counted the
            // bytes already (released below) or must now ignore the stream.
            state.was_reset = true;
            state.end_opening(&self.connection.gate);
            state.return_growth(&self.connection.gate);
            (std::mem::take(&mut state.unread), state.take_withheld())
        };
        self.connection.release(left);
        // Credit not taken back by its body leaves the connection's sum: h2
        // releases a closed stream's unreleased credit itself.
        self.connection.unwithhold(withheld);
    }
}

/// What a window of `effective` bytes has to shrink by next to `room` under
/// the gate's limit: nothing while it is within a quarter more than the
/// room, else halfway to the room, or to [`ROOM_LEAST`] if that is more. So
/// streams that keep up come to hold about the same, and leave as much free.
fn excess(effective: usize, room: usize) -> usize {
    let room = room.max(ROOM_LEAST);
    if effective <= room + room / 4 {
        return 0;
    }
    (effective - room) / 2
}

/// The stream level, at the connection's evaluation: a stream whose queue
/// stood above `cap` for the whole interval (or, while the gate held the
/// connection's reads, that holds more than `cap`) withholds the excess over
/// half the cap from what its reader returns next, so that its window
/// shrinks to what keeps its reader fed. Returns whether the stream is
/// behind: its queue stood, or it holds unread DATA under the gate.
fn regulate(stream: &mut StreamState, cap: usize, gated: bool) -> bool {
    stream.cap = cap;
    if !std::mem::replace(&mut stream.measured, true) {
        stream.least = stream.unread;
        stream.taken = 0;
        return false;
    }
    let queue = if gated {
        stream.least.max(stream.unread)
    } else {
        stream.least
    };
    let behind = queue > STREAM_FLOOR;
    if stream.owed == 0 && queue > cap {
        stream.owed = queue - cap / 2;
    }
    stream.least = stream.unread;
    stream.taken = 0;
    behind
}

#[derive(Debug, Default)]
struct LastStream {
    owner: Weak<ConnectionStreams>,
    state: Weak<Mutex<StreamState>>,
    id: u32,
}

/// Follows the HTTP/2 frames in a connection's read stream (RFC 9113
/// section 4.1) and counts DATA payloads against their streams as the bytes
/// pass.
#[derive(Debug, Default)]
pub(crate) struct FrameCounter {
    last: LastStream,
    header: [u8; FRAME_HEADER_LEN],
    have: usize,
    /// Payload bytes of the current frame not yet seen.
    payload_left: usize,
    /// The stream the current frame's data belongs to, for a DATA frame.
    data_of: Option<u32>,
    /// A padded DATA frame whose pad length byte comes next.
    pad_next: bool,
    /// Padding at the end of the current frame, which counts nothing.
    pad_left: usize,
    /// Yield between dense batches so the newly scheduled compactor can
    /// return frame metadata before another network read.
    small_since_yield: usize,
}

impl FrameCounter {
    pub(crate) fn yield_for_compaction(&mut self) -> bool {
        if self.small_since_yield < COMPACT_AFTER_FRAMES {
            return false;
        }
        self.small_since_yield = 0;
        true
    }

    /// Payload bytes of the frame being read that have not arrived yet. A
    /// connection always reads its current frame to its end: h2 hands a
    /// reader no part of a DATA frame before all of it.
    pub(crate) fn frame_left(&self) -> usize {
        self.payload_left
    }

    /// Only a frame whose payload has actually started needs reserved tail
    /// room. A peer can send just the header and go quiet indefinitely.
    pub(crate) fn partial_data(&self) -> bool {
        self.payload_left > 0 && self.data_of.is_some() && self.payload_left < self.frame_length()
    }

    fn frame_length(&self) -> usize {
        let h = &self.header;
        usize::from(h[0]) << 16 | usize::from(h[1]) << 8 | usize::from(h[2])
    }

    /// Headers and control payloads can still advance under budget pressure.
    pub(crate) fn control_span(&self) -> usize {
        if self.payload_left == 0 {
            FRAME_HEADER_LEN - self.have
        } else if self.data_of.is_none() {
            self.payload_left
        } else {
            0
        }
    }

    /// Bytes the connection just read. Returns only registered DATA.
    pub(crate) fn observe(&mut self, connection: &Arc<ConnectionStreams>, bytes: &[u8]) -> usize {
        self.observe_with(connection, bytes, |_| {})
    }

    /// gRPC samples a frame when its header arrives, including padding.
    /// Its mobile path already parses these same headers for accounting.
    pub(crate) fn observe_with(
        &mut self,
        connection: &Arc<ConnectionStreams>,
        mut bytes: &[u8],
        mut on_data: impl FnMut(usize),
    ) -> usize {
        let mut charged = 0;
        let mut last_id = 0;
        let mut pending = 0;
        let mut small_frames = 0;
        let track_frames = connection.regulates() && connection.gate.growth.is_some();
        if track_frames && self.last.owner.as_ptr() != Arc::as_ptr(connection) {
            self.last = LastStream {
                owner: Arc::downgrade(connection),
                ..LastStream::default()
            };
        }
        while !bytes.is_empty() {
            if self.payload_left > 0 {
                if self.pad_next {
                    self.pad_next = false;
                    self.pad_left = usize::from(bytes[0]);
                    self.payload_left -= 1;
                    if track_frames && self.payload_left.saturating_sub(self.pad_left) < SMALL_DATA
                    {
                        last_id = self.data_of.expect("padded DATA");
                        small_frames += 1;
                        self.small_since_yield += 1;
                    }
                    bytes = &bytes[1..];
                    continue;
                }
                let take = self.payload_left.min(bytes.len());
                if let Some(id) = self.data_of {
                    let data = take.min(self.payload_left.saturating_sub(self.pad_left));
                    // This slice cannot be handed to h2 until the entire
                    // read is counted. Consecutive DATA frames for the
                    // same call need only one lookup and one pair of locks.
                    last_id = id;
                    pending += data;
                }
                self.payload_left -= take;
                bytes = &bytes[take..];
                continue;
            }
            let take = (FRAME_HEADER_LEN - self.have).min(bytes.len());
            self.header[self.have..self.have + take].copy_from_slice(&bytes[..take]);
            self.have += take;
            bytes = &bytes[take..];
            if self.have < FRAME_HEADER_LEN {
                continue;
            }
            self.have = 0;
            let h = self.header;
            let length = self.frame_length();
            let id = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
            self.payload_left = length;
            self.pad_left = 0;
            let data = h[3] == DATA_FRAME && length > 0;
            self.data_of = data.then_some(id);
            self.pad_next = data && h[4] & PADDED != 0;
            if h[3] == DATA_FRAME {
                on_data(length);
                if id != last_id && (pending != 0 || small_frames != 0) {
                    charged += connection.received_batch(
                        last_id,
                        pending,
                        small_frames,
                        track_frames.then_some(&mut self.last),
                    );
                    pending = 0;
                    small_frames = 0;
                }
                last_id = id;
                // A zero length frame has no subsequent payload callback.
                // Padded frames are classified after the pad length byte.
                if track_frames && !self.pad_next && length < SMALL_DATA {
                    small_frames += 1;
                    self.small_since_yield += 1;
                }
            }
        }
        if pending != 0 || small_frames != 0 {
            charged += connection.received_batch(
                last_id,
                pending,
                small_frames,
                track_frames.then_some(&mut self.last),
            );
        }
        charged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn driver_coalesces_window_updates_and_tracks_a_new_waker() {
        #[derive(Default)]
        struct Count(AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let gate = ReadGate::new(1 << 20);
        let conn = ConnectionStreams::with_stream_windows(gate, 64 << 10, 1 << 20);
        let _stream = conn.register(1);
        let first = Arc::new(Count::default());
        let second = Arc::new(Count::default());
        let mut registered = None;
        let waker = Waker::from(first.clone());
        assert_eq!(conn.take_target(&waker, &mut registered), None);
        conn.received(1, 8 << 10);
        conn.received(1, 8 << 10);
        assert_eq!(first.0.load(Ordering::Relaxed), 1);
        let waker = Waker::from(second.clone());
        assert_eq!(conn.take_target(&waker, &mut registered), Some(80 << 10));
        assert_eq!(conn.take_target(&waker, &mut registered), None);
        conn.received(1, 8 << 10);
        assert_eq!(first.0.load(Ordering::Relaxed), 1);
        assert_eq!(second.0.load(Ordering::Relaxed), 1);
        assert_eq!(conn.take_target(&waker, &mut registered), Some(88 << 10));
    }

    #[test]
    fn last_stream_hint_cannot_charge_a_detached_body_or_another_connection() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let a = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let b = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let first = a.register(1);
        let other = b.register(1);
        let data = frame(DATA_FRAME, 0, 1, &[7; 128]);
        let mut counter = FrameCounter::default();
        assert_eq!(counter.observe(&a, &data), 128);
        assert_eq!(counter.observe(&a, &data), 128);
        let stale = first.state.clone();
        drop(first);
        assert_eq!(gate.unread(), 0);
        assert_eq!(counter.observe(&a, &data), 0);
        let next = a.register(1);
        assert_eq!(counter.observe(&a, &data), 128);
        assert_eq!(counter.observe(&b, &data), 128);
        assert_eq!(lock(&stale).unread, 0);
        assert_eq!(lock(&next.state).unread, 128);
        assert_eq!(lock(&other.state).unread, 128);
        drop((next, other));
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn mobile_fast_path_grows_only_after_the_rest_of_the_window_is_consumed() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let conn = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let stream = conn.register(1);
        let window = PROTOCOL_WINDOW + stream.opening_grant();
        assert!(window >= 128 << 10);
        stream.ran_dry();
        conn.received(1, window);
        assert_eq!(stream.consumed_batch(24 << 10, 0), (24 << 10, 0));
        assert_eq!(
            gate.growth.as_ref().unwrap().bulk.load(Ordering::Relaxed),
            1
        );
        let rest = window - (24 << 10) - 1;
        assert_eq!(stream.consumed_batch(rest, 0), (rest, 0));
        let (release, growth) = stream.consumed_batch(1, 0);
        assert_eq!(release, 1);
        assert!(growth > 0);
        assert_eq!(gate.unread(), 0);
    }

    fn frame(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![
            (payload.len() >> 16) as u8,
            (payload.len() >> 8) as u8,
            payload.len() as u8,
            kind,
            flags,
        ];
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn arrival_samples_count_wire_frames_while_unread_counts_only_registered_data() {
        let gate = ReadGate::new(1 << 20);
        let conn = ConnectionStreams::new(gate.clone());
        let first = conn.register(1);
        let second = conn.register(3);
        let wire = [
            frame(DATA_FRAME, PADDED, 1, &[2, 1, 2, 0, 0]),
            frame(6, 0, 0, &[0; 8]),
            frame(DATA_FRAME, 0, 1, &[3; 5]),
            frame(DATA_FRAME, 0, 3, &[]),
            frame(DATA_FRAME, 0, 3, &[4; 17]),
            frame(DATA_FRAME, 0, 5, &[5; 7]),
        ]
        .concat();
        for part in 1..=wire.len() {
            let mut counter = FrameCounter::default();
            let mut samples = Vec::new();
            let mut counted = 0;
            for block in wire.chunks(part) {
                counted += counter.observe_with(&conn, block, |len| samples.push(len));
            }
            assert_eq!(samples, [5, 5, 0, 17, 7]);
            assert_eq!(counted, 24);
            assert_eq!(gate.unread(), 24);
            first.consumed(7);
            assert_eq!(gate.unread(), 17);
            second.consumed(17);
            assert_eq!(gate.unread(), 0);
        }
    }

    #[test]
    fn counts_data_of_registered_streams_only() {
        let gate = ReadGate::new(1 << 20);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let one = connection.register(1);
        let mut counter = FrameCounter::default();
        let mut wire = Vec::new();
        wire.extend(frame(0x4, 0, 0, &[0; 12])); // SETTINGS
        wire.extend(frame(DATA_FRAME, 0, 1, &[7; 1000]));
        wire.extend(frame(0x8, 0, 0, &[0, 0, 1, 0])); // WINDOW_UPDATE
        wire.extend(frame(0x6, 0, 0, &[0; 8])); // PING
        wire.extend(frame(DATA_FRAME, 0, 3, &[7; 500])); // no reader
        wire.extend(frame(
            DATA_FRAME,
            PADDED,
            1,
            &[[9].as_slice(), &[7; 100], &[0; 9]].concat(),
        ));
        // Fed a byte at a time, as reads may split anything.
        for byte in &wire {
            counter.observe(&connection, std::slice::from_ref(byte));
        }
        assert_eq!(gate.unread(), 1100);
        one.consumed(600);
        assert_eq!(gate.unread(), 500);
        drop(one);
        assert_eq!(gate.unread(), 0);
        // After its reader went away the stream counts nothing.
        counter.observe(&connection, &frame(DATA_FRAME, 0, 1, &[7; 100]));
        assert_eq!(gate.unread(), 0);
    }

    fn regulated() -> (Arc<ReadGate>, Arc<ConnectionStreams>) {
        let gate = ReadGate::new(8 << 20);
        let connection =
            ConnectionStreams::with_stream_windows(Arc::clone(&gate), 16 << 20, 4 << 20);
        (gate, connection)
    }

    #[test]
    fn warmed_mobile_grpc_windows_are_earned_and_bounded_across_connections() {
        for (limit, initial, estimate) in [
            (2 << 20, 48 << 10, 768 << 10),
            (1 << 20, 24 << 10, 384 << 10),
        ] {
            let extra = limit * 3 / 8;
            let gate = ReadGate::mobile(limit, initial, extra);
            let mut paused = Vec::new();
            let mut granted = 0;
            for _ in 0..25 {
                let conn = ConnectionStreams::new(Arc::clone(&gate));
                let stream = conn.register(1);
                conn.received(1, initial);
                assert_eq!(stream.consumed_with_estimate(0, estimate), (0, 0));
                let (returned, grant) = stream.consumed_with_estimate(initial, estimate);
                assert_eq!(returned, initial);
                granted += grant;
                conn.received(1, initial + grant);
                paused.push(stream);
            }
            assert_eq!(granted, extra);
            assert_eq!(gate.unread(), 25 * initial + extra);
            assert!(!gate.is_closed());
            drop(paused);
            assert_eq!(gate.unread(), 0);
            let conn = ConnectionStreams::new(gate);
            let reader = conn.register(1);
            conn.received(1, initial);
            assert_eq!(
                reader.consumed_with_estimate(initial, estimate),
                (initial, estimate - initial)
            );
        }
    }

    #[test]
    fn small_frame_backlog_uses_data_length_and_is_repaid_on_extraction() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let conn = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let stream = conn.register(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        stream.compact_when_behind(Box::new(move || {
            observed.fetch_add(1, Ordering::Relaxed);
        }));
        let mut counter = FrameCounter::default();
        let tiny = frame(DATA_FRAME, 0, 1, &[7]);
        let empty = frame(DATA_FRAME, 0, 1, &[]);
        assert_eq!(counter.observe(&conn, &tiny.repeat(40)), 40);
        stream.waiting_after(40);
        assert_eq!(gate.unread(), 40, "extraction alone returns no wire credit");
        assert_eq!(counter.observe(&conn, &empty.repeat(32)), 0);
        assert_eq!(counter.observe(&conn, &tiny.repeat(31)), 31);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        let mut padded = vec![255, 9];
        padded.extend_from_slice(&[0; 255]);
        // The pad length arrives separately. Its payload is one byte,
        // even though its declared frame length exceeds 256.
        let wire = frame(DATA_FRAME, PADDED, 1, &padded);
        for byte in wire.chunks(1) {
            counter.observe(&conn, byte);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(gate.unread(), 72);
        assert!(counter.yield_for_compaction());
        assert!(!counter.yield_for_compaction());
        assert_eq!(stream.consumed(72).0, 72);
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn grpc_frame_sampling_never_schedules_xhttp_compaction() {
        let gate = ReadGate::mobile(6 << 20, 48 << 10, 4 << 20);
        let conn = ConnectionStreams::new(gate.clone());
        let stream = conn.register(1);
        let mut counter = FrameCounter::default();
        let wire = frame(DATA_FRAME, 0, 1, &[5]).repeat(96);
        let mut samples = 0;
        assert_eq!(counter.observe_with(&conn, &wire, |_| samples += 1), 96);
        assert_eq!(samples, 96);
        assert!(!counter.yield_for_compaction());
        assert!(lock(&stream.state).small_frames.is_none());
        assert_eq!(stream.consumed_with_estimate(96, 0), (96, 0));
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn a_bulk_queue_received_before_headers_are_polled_compacts_only_once() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let connection = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let stream = connection.register(1);
        connection.received(1, STREAM_HIGH * 2);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        stream.compact_when_behind(Box::new(move || {
            observed.fetch_add(1, Ordering::Relaxed);
        }));
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        connection.received(1, 1024);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(gate.unread(), STREAM_HIGH * 2 + 1024);
        drop(stream);
        assert_eq!(gate.unread(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn small_mobile_queue_compacts_only_after_a_standing_interval() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let connection = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
        let stream = connection.register(1);
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        stream.compact_when_behind(Box::new(move || {
            observed.fetch_add(1, Ordering::Relaxed);
        }));
        connection.received(1, STREAM_FLOOR);
        tokio::time::advance(EVAL_EVERY).await;
        connection.evaluate();
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        tokio::time::advance(EVAL_EVERY).await;
        connection.evaluate();
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(stream.consumed(STREAM_FLOOR).0, STREAM_FLOOR);
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn mobile_pressure_pauses_growth_but_keeps_returning_regular_credit() {
        use crate::mobile_budget::Category;
        for category in [Category::Grpc, Category::H2] {
            let budget = Budget::mobile();
            let initial = PROTOCOL_WINDOW;
            let gate = ReadGate::mobile(5 << 20, initial, 3 << 20);
            let conn = if category == Category::Grpc {
                ConnectionStreams::new(gate.clone())
            } else {
                ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20)
            };
            let paid = budget.try_reserve(category, 2 * initial).unwrap();
            conn.charged
                .set((budget.clone(), Mutex::new(paid)))
                .unwrap();
            budget.set_pressure(true);
            let stream = conn.register(1);
            assert_eq!(stream.opening_grant(), 0);
            conn.received(1, initial);
            assert_eq!(
                stream.consumed_with_estimate(initial, 2 * initial),
                (initial, 0)
            );
            assert_eq!(budget.snapshot().used, initial);
            budget.set_pressure(false);
            conn.received(1, initial);
            assert_eq!(
                stream.consumed_with_estimate(initial, 2 * initial),
                (initial, initial)
            );
            assert_eq!(budget.snapshot().used, 0);
            assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn mobile_xhttp_response_headers_share_credit_across_eight_readers() {
        let limit = 4 << 20;
        let gate = ReadGate::mobile(limit, PROTOCOL_WINDOW, limit / 2);
        let conn = ConnectionStreams::with_stream_windows(gate.clone(), limit, 1 << 20);
        let status = conn.register_status_only(17);
        let readers: Vec<_> = (1..=15).step_by(2).map(|id| conn.register(id)).collect();
        assert_eq!(status.opening_grant(), 0);
        let speculative = (limit / 2) / 16;
        for reader in &readers {
            assert_eq!(reader.opening_grant(), speculative / 8);
            assert_eq!(reader.opening_grant(), 0);
            conn.received(reader.id, PROTOCOL_WINDOW + speculative / 8);
        }
        assert_eq!(gate.unread(), 8 * PROTOCOL_WINDOW + speculative);
        assert_eq!(
            gate.growth
                .as_ref()
                .unwrap()
                .available
                .load(Ordering::Relaxed),
            limit / 2 - speculative
        );
        assert!(!gate.is_closed());
        drop(readers);
        assert_eq!(gate.unread(), 0);
    }

    #[test]
    fn only_a_lone_draining_xhttp_reader_can_earn_the_long_path_step() {
        for cap in [2 << 20, 3 << 20, 4608 << 10] {
            let limit = 9 << 20;
            let extra = (limit - limit / 8) - 28 * (1 << 16);
            let gate = ReadGate::mobile(limit - limit / 8, PROTOCOL_WINDOW, extra);
            let conn = ConnectionStreams::with_stream_windows(gate.clone(), limit, cap);
            let first = conn.register(1);
            let mut window = PROTOCOL_WINDOW + first.opening_grant();
            for _ in 0..5 {
                conn.received(1, window);
                window += first.consumed(window).1;
            }
            assert_eq!(window, (cap as usize).min(3 << 20));
            let other = conn.register(3);
            other.opening_grant();
            conn.received(3, PROTOCOL_WINDOW);
            other.consumed(PROTOCOL_WINDOW);
            first.ran_dry();
            conn.received(1, window);
            assert_eq!(first.consumed(window).1, 0);
            drop(other);
            first.ran_dry();
            conn.received(1, window);
            window += first.consumed(window).1;
            assert_eq!(window, cap as usize);
            let pool = gate.growth.as_ref().unwrap();
            assert_eq!(
                pool.available.load(Ordering::Relaxed),
                extra - (window - PROTOCOL_WINDOW)
            );
            drop(first);
            assert_eq!(pool.available.load(Ordering::Relaxed), extra);
        }
    }

    #[test]
    fn lone_xhttp_reader_can_drain_after_crossing_the_shared_window() {
        let limit = 9 << 20;
        let extra = (limit - limit / 8) - 28 * (1 << 16);
        let gate = ReadGate::mobile(limit - limit / 8, PROTOCOL_WINDOW, extra);
        let max = 4 << 20;
        let conn = ConnectionStreams::with_stream_windows(gate.clone(), limit, max);
        let stream = conn.register(1);
        let mut window = PROTOCOL_WINDOW + stream.opening_grant();
        while window < 3 << 20 {
            conn.received(1, window);
            let grant = stream.consumed(window).1;
            assert_ne!(grant, 0);
            window += grant;
        }
        assert_eq!(window, 3 << 20);
        stream.ran_dry();
        conn.received(1, window);
        assert_eq!(stream.consumed(window - 1), (window - 1, 0));
        conn.received(1, 1);
        assert_eq!(stream.consumed(1), (1, 0), "the queue still holds a byte");
        assert_eq!(stream.consumed(1), (1, max as usize - window));
        assert_eq!(gate.unread(), 0);
        let pool = gate.growth.as_ref().unwrap();
        assert_eq!(
            pool.available.load(Ordering::Relaxed),
            extra - (max as usize - PROTOCOL_WINDOW)
        );
        drop(stream);
        assert_eq!(pool.available.load(Ordering::Relaxed), extra);
    }

    #[test]
    fn held_xhttp_responses_leave_bulk_credit_across_nodes() {
        let gate = ReadGate::mobile(5 << 20, PROTOCOL_WINDOW, 3 << 20);
        let mut held = Vec::new();
        for _ in 0..100 {
            let conn = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
            let reader = conn.register(1);
            reader.opening_grant();
            conn.received(1, 16384);
            assert_eq!(reader.consumed(16384), (16384, 0));
            held.push(reader);
        }
        let pool = gate.growth.as_ref().unwrap();
        assert_eq!(pool.bulk.load(Ordering::Relaxed), 0);
        assert_eq!(pool.available.load(Ordering::Relaxed), (3 << 20) * 15 / 16);
        for _ in 0..24 {
            let conn = ConnectionStreams::with_stream_windows(gate.clone(), 5 << 20, 2 << 20);
            let reader = conn.register(1);
            assert_eq!(reader.opening_grant(), 0);
            reader.ran_dry();
            conn.received(1, PROTOCOL_WINDOW);
            assert_eq!(
                reader.consumed(PROTOCOL_WINDOW),
                (PROTOCOL_WINDOW, PROTOCOL_WINDOW)
            );
            held.push(reader);
        }
        assert_eq!(pool.bulk.load(Ordering::Relaxed), 24);
        for reader in &held[100..] {
            let bytes = 2 * PROTOCOL_WINDOW;
            reader.connection.received(reader.id, bytes);
            let (returned, grant) = reader.consumed(bytes);
            assert_eq!(returned, bytes);
            assert_eq!(grant, (3 << 20) * 15 / 16 / 24 - PROTOCOL_WINDOW);
            reader.connection.received(reader.id, bytes + grant);
        }
        assert!(!gate.is_closed());
        assert_eq!(pool.available.load(Ordering::Relaxed), 0);
        drop(held);
        assert_eq!(pool.bulk.load(Ordering::Relaxed), 0);
        assert_eq!(
            gate.growth
                .as_ref()
                .unwrap()
                .available
                .load(Ordering::Relaxed),
            3 << 20
        );
    }

    #[test]
    fn mobile_xhttp_windows_share_credit_until_the_reader_is_dropped() {
        let gate = ReadGate::mobile(4 << 20, PROTOCOL_WINDOW, PROTOCOL_WINDOW);
        let conn = ConnectionStreams::with_stream_windows(gate, 4 << 20, 1 << 20);
        let first = conn.register(1);
        assert_eq!(first.opening_grant(), PROTOCOL_WINDOW);
        let second = conn.register(3);
        assert_eq!(second.opening_grant(), 0);
        let consume = |id, reader: &StreamUnread| {
            reader.ran_dry();
            conn.received(id, PROTOCOL_WINDOW);
            reader.consumed(PROTOCOL_WINDOW)
        };
        assert_eq!(consume(1, &first), (PROTOCOL_WINDOW, 0));
        assert_eq!(consume(3, &second), (PROTOCOL_WINDOW, 0));
        drop(first);
        assert_eq!(consume(3, &second), (PROTOCOL_WINDOW, PROTOCOL_WINDOW));
    }

    /// A lone stream opens with the most.
    #[test]
    fn a_lone_stream_opens_with_the_most() {
        let (_gate, connection) = regulated();
        let lone = connection.register(1);
        assert_eq!(lone.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(
            lone.opening_grant(),
            0,
            "a stream is granted its opening once"
        );
    }

    /// Twelve requests out together share the budget evenly, a twelfth of
    /// it each. 110 get the least each, and none gets the most.
    #[test]
    fn streams_awaiting_their_windows_share_the_budget() {
        let (_gate, connection) = regulated();
        let twelve: Vec<_> = (0..12).map(|i| connection.register(1 + 2 * i)).collect();
        let windows: Vec<usize> = twelve
            .iter()
            .map(|stream| stream.opening_grant() + PROTOCOL_WINDOW)
            .collect();
        assert!(
            windows.iter().all(|w| (349_525..=349_530).contains(w)),
            "{windows:?}"
        );
        drop(twelve);
        let (_gate, connection) = regulated();
        let many: Vec<_> = (0..110).map(|i| connection.register(1 + 2 * i)).collect();
        for stream in &many {
            assert_eq!(stream.opening_grant(), OPEN_LEAST - PROTOCOL_WINDOW);
        }
    }

    /// A stream whose response is a status only neither counts as waiting
    /// nor draws from the budget: downloads next to it get their shares.
    #[test]
    fn status_only_streams_neither_wait_nor_draw() {
        let (gate, connection) = regulated();
        let upload = connection.register_status_only(1);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        let lone = connection.register(3);
        assert_eq!(upload.opening_grant(), 0);
        assert_eq!(lone.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(gate.opening.load(Ordering::Relaxed), OPEN_MOST);
        drop(upload);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
    }

    /// Streams that opened, read a little and went quiet for longer than an
    /// interval give their shares back when the next batch opens, though
    /// nothing else evaluated their connection meanwhile: twelve opening
    /// after the pause get their full even shares.
    #[tokio::test(start_paused = true)]
    async fn shares_of_streams_gone_quiet_go_back_before_the_next_batch() {
        let (gate, connection) = regulated();
        let quiet: Vec<_> = (0..4).map(|i| connection.register(1 + 2 * i)).collect();
        for stream in &quiet {
            stream.opening_grant();
            stream.consumed(1024);
        }
        // They read for a while: an interval passes and they take a little
        // more, then they go quiet.
        tokio::time::advance(EVAL_EVERY * 2).await;
        for stream in &quiet {
            stream.consumed(1024);
        }
        assert!(gate.opening.load(Ordering::Relaxed) > 3 * OPEN_MOST);
        tokio::time::advance(EVAL_EVERY * 20).await;
        let batch: Vec<_> = (0..12).map(|i| connection.register(101 + 2 * i)).collect();
        for stream in &batch {
            let window = stream.opening_grant() + PROTOCOL_WINDOW;
            assert!((349_525..=349_530).contains(&window), "{window}");
        }
        drop(quiet);
    }

    /// A stream that goes away before its grant no longer counts as waiting.
    #[test]
    fn a_stream_dropped_while_waiting_leaves_the_count() {
        let (gate, connection) = regulated();
        let gone = connection.register(1);
        let kept = connection.register(3);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 2);
        drop(gone);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 1);
        assert_eq!(kept.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        drop(kept);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
    }

    /// A stream gives its opening share back as its reader takes its bytes,
    /// and nothing more once the share is back.
    #[test]
    fn the_opening_share_goes_back_as_it_is_read() {
        let (gate, connection) = regulated();
        let first = connection.register(1);
        assert_eq!(first.opening_grant(), OPEN_MOST - PROTOCOL_WINDOW);
        first.consumed(300 * 1024);
        assert_eq!(gate.opening.load(Ordering::Relaxed), OPEN_MOST - 300 * 1024);
        first.consumed(OPEN_MOST);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
        first.consumed(OPEN_MOST);
        drop(first);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn closes_at_its_limit_and_opens_below_its_reopen_mark() {
        let gate = ReadGate::new(8 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stream = connection.register(1);
        let mut counter = FrameCounter::default();
        let cx = Context::from_waker(Waker::noop());
        assert!(gate.poll_open(&cx));
        counter.observe(&connection, &frame(DATA_FRAME, 0, 1, &[1; 8 * 1024]));
        assert!(!gate.poll_open(&cx));
        stream.consumed(512);
        assert!(!gate.poll_open(&cx), "hysteresis keeps it closed");
        stream.consumed(512);
        assert!(gate.poll_open(&cx));
    }

    /// Threads add and release around the limit at once; whenever they are
    /// done, the gate is open. A gate left closed with nothing counted would
    /// stop every connection for good.
    #[test]
    fn closing_and_draining_at_once_never_leaves_the_gate_closed() {
        for round in 0..200 {
            let gate = ReadGate::new(64 * 1024);
            let connection = ConnectionStreams::new(Arc::clone(&gate));
            let threads: Vec<_> = (0..4u32)
                .map(|thread| {
                    let connection = Arc::clone(&connection);
                    std::thread::spawn(move || {
                        let stream = connection.register(thread + 1);
                        for step in 0..2_000usize {
                            let size = 1 + (step * 7919 + round) % (24 * 1024);
                            connection.received(thread + 1, size);
                            stream.consumed(size);
                        }
                    })
                })
                .collect();
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(gate.unread(), 0);
            assert!(
                !gate.is_closed(),
                "round {round}: closed with nothing counted"
            );
        }
    }

    /// The watch runs on the runtime of the connection that first closed
    /// the gate. Once that runtime is gone, the next closure on another
    /// starts a new one, and stalled streams are reset there.
    #[test]
    fn the_stall_watch_starts_again_on_a_later_runtime() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap()
        };
        {
            let first = paused();
            first.block_on(async {
                let stream = connection.register(1);
                connection.received(1, 64 * 1024);
                assert!(gate.is_closed());
                drop(stream);
                assert!(!gate.is_closed());
            });
        }
        let second = paused();
        let reset = Arc::new(AtomicBool::new(false));
        second.block_on(async {
            let stream = connection.register(3);
            let flag = Arc::clone(&reset);
            stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
            connection.received(3, 64 * 1024);
            assert!(gate.is_closed());
            tokio::time::sleep(STALL_AFTER * 3).await;
            assert!(reset.load(Ordering::SeqCst), "the stalled stream was reset");
            assert!(!gate.is_closed());
            assert_eq!(gate.unread(), 0);
            // DATA still arriving for it counts nothing.
            connection.received(3, 1024);
            assert_eq!(gate.unread(), 0);
            drop(stream);
        });
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_readers_above_reopen_can_resume_until_the_gate_really_closes() {
        let gate = ReadGate::mobile(1 << 20, PROTOCOL_WINDOW, 0);
        let conn = ConnectionStreams::with_stream_windows(gate.clone(), 1 << 20, 1 << 18);
        let readers: Vec<_> = (0..15)
            .map(|i| {
                let id = 2 * i + 1;
                let reader = conn.register(id);
                assert_eq!(reader.opening_grant(), 0);
                conn.received(id, PROTOCOL_WINDOW);
                reader
            })
            .collect();
        assert!(gate.unread() > gate.reopen && !gate.is_closed());
        tokio::time::advance(STALL_AFTER).await;
        let control = conn.register(31);
        conn.received(31, 32);
        assert_eq!(control.consumed(32), (32, 0));
        assert_eq!(gate.resets(), 0);
        assert_eq!(gate.unread(), 15 * PROTOCOL_WINDOW);
        // Actual pressure still activates stalled-reader recovery.
        let another = conn.register(33);
        conn.received(33, PROTOCOL_WINDOW);
        conn.received(31, 32);
        assert!(gate.is_closed());
        assert!(gate.check(Instant::now(), Check::Due) > 0);
        assert!(!gate.is_closed());
        drop((readers, control, another));
        assert_eq!(gate.unread(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reset_returns_growth_once_even_if_the_call_is_retained() {
        let gate = ReadGate::mobile(1 << 20, PROTOCOL_WINDOW, PROTOCOL_WINDOW);
        let connection = ConnectionStreams::new(gate.clone());
        let grow = |id, reader: &StreamUnread| {
            connection.received(id, PROTOCOL_WINDOW);
            reader
                .consumed_with_estimate(PROTOCOL_WINDOW, PROTOCOL_WINDOW * 2)
                .1
        };
        let paused = connection.register(1);
        let readers = Arc::new(AtomicUsize::new(0));
        assert!(paused.track_reader(&readers));
        assert!(paused.track_reader(&readers));
        assert_eq!(readers.load(Ordering::Relaxed), 1);
        assert_eq!(grow(1, &paused), PROTOCOL_WINDOW);
        connection.received(1, 16);
        tokio::time::advance(STALL_AFTER).await;
        assert_eq!(gate.check(Instant::now(), Check::Frozen), 16);
        let second = connection.register(3);
        assert_eq!(readers.load(Ordering::Relaxed), 0);
        assert!(!paused.track_reader(&readers));
        assert!(second.track_reader(&readers));
        assert_eq!(grow(3, &second), PROTOCOL_WINDOW);
        drop(paused);
        let third = connection.register(5);
        assert_eq!(grow(5, &third), 0);
        drop(second);
        assert_eq!(readers.load(Ordering::Relaxed), 0);
        assert_eq!(grow(5, &third), PROTOCOL_WINDOW);
    }

    #[tokio::test(start_paused = true)]
    async fn reset_while_headers_are_pending_refunds_opening_and_reaches_late_handler() {
        let gate = ReadGate::new(4 << 20);
        let connection = ConnectionStreams::with_stream_windows(gate.clone(), 1 << 20, 2 << 20);
        let opened = connection.register(1);
        let pending = connection.register(3);
        assert!(opened.opening_grant() > 0);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 1);
        connection.received(1, 16);
        connection.received(3, 32);
        tokio::time::advance(STALL_AFTER).await;
        assert_eq!(gate.check(Instant::now(), Check::Frozen), 48);
        assert_eq!(pending.opening_grant(), 0);
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
        let called = Arc::new(AtomicBool::new(false));
        let flag = called.clone();
        pending.on_reset(Box::new(move |_| flag.store(true, Ordering::Release)));
        assert!(called.load(Ordering::Acquire));
        drop((opened, pending));
        assert_eq!(gate.awaiting.load(Ordering::Relaxed), 0);
        assert_eq!(gate.opening.load(Ordering::Relaxed), 0);
        assert_eq!(gate.unread(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn mobile_stall_watch_leaves_after_the_last_socket() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(gate.clone());
        let stream = connection.register(1);
        connection.received(1, 64 * 1024);
        tokio::task::yield_now().await;
        drop(stream);
        tokio::time::advance(STALL_AFTER).await;
        tokio::task::yield_now().await;
        assert!(gate.watching.load(Ordering::SeqCst));
        drop(connection);
        tokio::task::yield_now().await;
        assert!(!gate.watching.load(Ordering::SeqCst));
    }

    /// The runtime that hosts the watch stops while a connection of another
    /// runtime waits on the closed gate. That connection is woken, starts
    /// the watch on its own runtime, and the stalled stream is reset there.
    #[test]
    fn the_stall_watch_moves_to_a_runtime_that_still_waits() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let paused = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap()
        };
        // The stalled stream outlives the first runtime.
        let stream = connection.register(1);
        let reset = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&reset);
        stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
        let first = paused();
        first.block_on(async {
            connection.received(1, 64 * 1024);
            assert!(gate.is_closed());
            tokio::task::yield_now().await;
        });
        assert!(gate.watching.load(Ordering::SeqCst));

        let second = paused();
        let waiter = second.spawn({
            let gate = Arc::clone(&gate);
            std::future::poll_fn(move |cx| {
                if gate.poll_open(cx) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            })
        });
        // The waiter parks on the closed gate; the watch is the first's.
        second.block_on(tokio::task::yield_now());
        assert!(!waiter.is_finished());
        drop(first);
        assert!(!gate.watching.load(Ordering::SeqCst));
        second.block_on(async {
            tokio::time::timeout(STALL_AFTER * 4, waiter)
                .await
                .expect("the gate opened on the second runtime")
                .unwrap();
        });
        assert!(reset.load(Ordering::SeqCst), "the stalled stream was reset");
        assert_eq!(gate.unread(), 0);
        drop(stream);
    }

    /// Streams whose readers stopped keep the gate shut no longer than they
    /// must: it opens once half the room above what they hold is free, not
    /// only at seven eighths of the limit. It still closes at the limit.
    #[test]
    fn stopped_readers_leave_the_room_above_them_to_the_others() {
        let gate = ReadGate::new(1024 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stopped = connection.register(1);
        let live = connection.register(3);
        connection.received(1, 900 * 1024);
        connection.received(3, 124 * 1024);
        assert!(gate.is_closed());
        gate.parked_changed(0, 900 * 1024);
        assert!(gate.is_closed(), "less than half the room is free");
        live.consumed(70 * 1024);
        assert!(
            !gate.is_closed(),
            "half the room above the stopped one is free"
        );
        connection.received(3, 70 * 1024);
        assert!(gate.is_closed(), "the limit does not move");
        gate.parked_changed(900 * 1024, 0);
        live.consumed(70 * 1024);
        assert!(gate.is_closed(), "back at seven eighths");
        drop((stopped, live));
    }

    /// A stream that comes to count as stalled just after the gate closed
    /// is looked at then, not once the gate has stayed closed for another
    /// stall time.
    #[test]
    fn stalled_streams_are_looked_at_when_they_come_due() {
        let gate = ReadGate::new(64 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        let reset = Arc::new(AtomicBool::new(false));
        runtime.block_on(async {
            let started = Instant::now();
            let stream = connection.register(1);
            let flag = Arc::clone(&reset);
            stream.on_reset(Box::new(move |_| flag.store(true, Ordering::SeqCst)));
            tokio::time::sleep(STALL_AFTER - Duration::from_millis(100)).await;
            // The gate closes 100 ms before the stream counts as stalled.
            connection.received(1, 64 * 1024);
            assert!(gate.is_closed());
            tokio::task::yield_now().await;
            assert!(!reset.load(Ordering::SeqCst));
            tokio::time::sleep_until(started + STALL_AFTER + Duration::from_millis(50)).await;
            assert!(reset.load(Ordering::SeqCst), "reset when it came due");
            assert!(!gate.is_closed());
            drop(stream);
        });
    }

    #[test]
    fn a_stream_that_goes_away_or_is_reset_releases_what_it_held() {
        let gate = ReadGate::new(8 * 1024);
        let connection = ConnectionStreams::new(Arc::clone(&gate));
        let stream = connection.register(1);
        connection.received(1, 8 * 1024);
        assert!(gate.is_closed());
        drop(stream);
        assert!(!gate.is_closed());
        assert_eq!(gate.unread(), 0);
    }

    /// DATA for `stream` arrives and its reader takes it all, in reads of
    /// 16 KiB, running dry after each `step` bytes.
    fn read_through(
        connection: &ConnectionStreams,
        stream: &StreamUnread,
        bytes: usize,
        step: usize,
    ) {
        let mut left = bytes;
        while left > 0 {
            let burst = left.min(step);
            connection.received(stream.id, burst);
            let mut unread = burst;
            while unread > 0 {
                let take = unread.min(16 * 1024);
                stream.consumed(take);
                unread -= take;
            }
            stream.ran_dry();
            left -= burst;
        }
    }

    fn effective(stream: &StreamUnread) -> usize {
        lock(&stream.state).effective()
    }

    /// Readers that keep up share the limit: a lone one's window reaches the
    /// most a stream may have, each of three about a quarter of the limit,
    /// and all of them together leave room under it if they stop.
    #[tokio::test(start_paused = true)]
    async fn windows_share_the_room_under_the_limit() {
        for (count, least, most) in [(1, 4 << 20, 4 << 20), (3, 3 << 19, 5 << 19)] {
            let (gate, connection) = regulated();
            let streams: Vec<_> = (0..count).map(|i| connection.register(1 + 2 * i)).collect();
            for stream in &streams {
                stream.opening_grant();
            }
            for _ in 0..100 {
                for stream in &streams {
                    read_through(&connection, stream, 4 << 20, 256 * 1024);
                }
                tokio::time::advance(Duration::from_millis(50)).await;
            }
            let windows: Vec<_> = streams.iter().map(effective).collect();
            assert!(
                windows.iter().all(|w| (least..=most).contains(w)),
                "{windows:?}"
            );
            assert!(windows.iter().sum::<usize>() < 7 << 20, "{windows:?}");
            assert!(gate.room(Instant::now()) > 1 << 20);
        }
    }

    /// A window nobody uses does not hold the others' down, however large it
    /// grew; one in use does, and so does what a stopped reader holds.
    #[tokio::test(start_paused = true)]
    async fn only_windows_in_use_and_unread_data_take_room() {
        let (gate, connection) = regulated();
        let stream = connection.register(1);
        stream.opening_grant();
        for _ in 0..20 {
            read_through(&connection, &stream, 4 << 20, 256 * 1024);
            tokio::time::advance(Duration::from_millis(50)).await;
        }
        tokio::time::advance(EVAL_EVERY).await;
        assert_eq!(effective(&stream), 4 << 20);
        assert_eq!(gate.room(Instant::now()), 4 << 20);
        // Kept open, with nothing to read.
        tokio::time::advance(GROW_WITHIN * 2).await;
        assert_eq!(gate.room(Instant::now()), 8 << 20);
        // Its reader stops with 3 MiB unread.
        connection.received(1, 3 << 20);
        tokio::time::advance(STALL_AFTER).await;
        assert_eq!(gate.room(Instant::now()), 5 << 20);
    }

    /// A window that outgrew the room shrinks as its reader takes data, and
    /// neither stops the stream nor falls under [`ROOM_LEAST`].
    #[test]
    fn a_window_shrinks_towards_the_room() {
        const MIB: usize = 1 << 20;
        assert_eq!(excess(4 * MIB, 4 * MIB), 0);
        assert_eq!(excess(5 * MIB / 2, 2 * MIB), 0);
        assert_eq!(excess(4 * MIB, 2 * MIB), MIB);
        assert_eq!(excess(4 * MIB, 0), (4 * MIB - ROOM_LEAST) / 2);
        assert_eq!(excess(ROOM_LEAST, 0), 0);
    }

    /// Readers that stopped on one connection close the gate, and the only
    /// reader left waits, dry, on another: nothing arrives or is taken
    /// anywhere, and the stall watch alone finds that the gate can open
    /// again, long before they count as stalled.
    #[tokio::test(start_paused = true)]
    async fn readers_stopped_on_one_connection_do_not_hold_another() {
        let gate = ReadGate::new(1 << 20);
        let new = || ConnectionStreams::with_stream_windows(Arc::clone(&gate), 16 << 20, 4 << 20);
        let (one, other) = (new(), new());
        let stopped = one.register(1);
        let waiting = other.register(1);
        one.received(1, 900 * 1024);
        tokio::time::advance(EVAL_EVERY).await;
        other.received(1, 124 * 1024);
        assert!(gate.is_closed());
        waiting.consumed(124 * 1024);
        assert!(gate.is_closed(), "still above the mark it opens at");
        tokio::time::sleep(PARK_AFTER * 2).await;
        assert!(!gate.is_closed());
        assert_eq!(gate.resets(), 0);
        drop((stopped, waiting));
    }
}
