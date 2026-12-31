//! The pipe between a packet-up flow's writer and the worker that sends what
//! was written as POSTs.
//!
//! Xray-core's is `pipe.New(pipe.WithSizeLimit(..))`
//! (`transport/internet/splithttp/dialer.go`): writes gather in a
//! `MultiBuffer` of pooled 8 KiB buffers and the uploader's `ReadMultiBuffer`
//! takes all of it, leaving the pipe with nothing (`transport/pipe/impl.go`).
//! This one does the same with a vector. [`PacketPipeReader::take_reserved`] moves the
//! bytes written since the last POST out as the next POST's body, so they are
//! copied once, from the writer, and the pipe owns no buffer until the next
//! write. HTTP/1.1, which sends one POST at a time and gets its body back,
//! returns it with [`PacketPipeReader::recycle`] for the body after the next;
//! the pipe drops it as soon as the worker finds nothing to send.
//!
//! It replaces `tokio::io::duplex`, whose buffer grows to the pipe's capacity
//! under an upload and is freed only with the flow: `scMaxEachPostBytes`,
//! 1,000,000 bytes by default, for every flow that has ever sent a burst. The
//! worker also copied each POST out of it into a second buffer.

use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{ready, Context, Poll, Waker};

use tokio::io::AsyncWrite;
use tokio::task::coop;
use tokio::time::{Duration, Instant};

use crate::mobile_budget::{Budget, Category, Reservation};

type WaitForBody = Pin<Box<dyn Future<Output = bool> + Send>>;
pub(super) type Packet = (Vec<u8>, Option<PostReservation>);

/// The smallest allocation of a POST body, the size of the buffers Xray-core's
/// pipe is made of. A body is allocated at the length of the one before it,
/// since the POSTs of an upload are alike, and one that fills doubles, up to
/// the pipe's capacity: it costs what it carries rather than
/// `scMaxEachPostBytes`, and a steady upload allocates each body once.
pub(super) const FIRST_BODY_BYTES: usize = 8 * 1024;

// Keep room for the first allocation of 16 simultaneous uploads with a
// pending and an in-flight POST each, without permanently slicing the pool
// into 32 equally small POSTs when fewer writers are active.
const POST_SLOTS: usize = 32;
// UDP-over-XHTTP and the first VLESS header usually fit in one KiB.
// Do not make every short-lived session occupy a full bulk block.
const SMALL_BODY: usize = 1024;
// Large packet uploads cannot send until the configured minimum interval
// has elapsed. Keep a prefix during the first half of the interval so
// uploads due sooner can use the rest of the same Core-wide allowance.
const STAGED_PREFIX: usize = 16 << 10;
const SUSTAINED_POST: usize = 64 << 10;

#[derive(Debug, Default)]
struct PostPool {
    live: Mutex<usize>,
}

struct PostBudget {
    budget: Budget,
    pool: Arc<PostPool>,
    first: usize,
    encoded: bool,
}

/// Count a body only while it actually holds memory, including the time a
/// final HTTP DATA slice keeps it alive. Idle pipes never take a share.
#[derive(Debug)]
pub(super) struct PostReservation {
    charge: Reservation,
    // Prefixes still count against both memory limits. They join the
    // divisor for bulk growth only when permitted to grow past a prefix.
    counted: bool,
    encoded: bool,
    pool: Arc<PostPool>,
}

impl PostReservation {
    fn payload_capacity(&self) -> usize {
        if self.encoded {
            self.charge.bytes() / 4
        } else {
            self.charge.bytes()
        }
    }
}

impl Drop for PostReservation {
    fn drop(&mut self) {
        if self.counted {
            *lock(&self.pool.live) -= 1;
        }
    }
}

impl PostBudget {
    // Reserve room for raw input, its unpadded base64 text and the
    // generated header values before any encoded POST is composed.
    fn cost(&self, bytes: usize) -> usize {
        if self.encoded {
            bytes.saturating_mul(4)
        } else {
            bytes
        }
    }

    // Called with the per-Core pool locked through the actual charge so
    // concurrent growers cannot all spend the same headroom. The budget
    // still enforces the category and whole-Core limits on every charge.
    fn target(&self, live: usize, current: usize, desired: usize) -> usize {
        let (snapshot, constrained) = self.budget.upload_snapshot();
        // On a process warning, keep enough for one normal DATA frame
        // per mobile writer. Never truncate a previously accepted body.
        let desired = if constrained && self.first == SMALL_BODY {
            desired.min(STAGED_PREFIX)
        } else {
            desired
        };
        let limit = self.budget.limit(Category::XhttpUpload);
        let available = limit.saturating_sub(snapshot.by_category[Category::XhttpUpload as usize]);
        let mut headroom = POST_SLOTS.saturating_sub(live) * FIRST_BODY_BYTES;
        if self.first == SMALL_BODY && desired > self.first {
            // Even when every bulk writer has an outstanding body, leave
            // a small opening for the next burst of control datagrams.
            headroom = headroom.max(POST_SLOTS * self.first);
        }
        // A single large upload must not monopolize the pool. Revert to
        // the conservative share under pressure, without truncating data.
        let fair = if snapshot.pressure {
            limit / live.max(POST_SLOTS)
        } else {
            limit.saturating_sub(headroom) / live.max(4)
        };
        let room = current.saturating_add(available.saturating_sub(headroom));
        desired.min(fair.min(room).max(self.first)).max(current)
    }

    fn spare(&self, desired: usize) -> usize {
        if self.first == SMALL_BODY && desired > self.cost(self.first) {
            POST_SLOTS * self.first
        } else {
            0
        }
    }

    fn start(&self, desired: usize, minimum: usize, staged: bool) -> Option<PostReservation> {
        let mut live = lock(&self.pool.live);
        let target = self.target(*live + 1, 0, desired).max(minimum);
        let spare = self.spare(desired);
        let mut held = self.budget.try_reserve(Category::XhttpUpload, 0)?;
        if !held.try_grow_preserving(target, spare)
            && (target == minimum || !held.try_grow_preserving(minimum, spare))
        {
            return None;
        }
        if !staged {
            *live += 1;
        }
        Some(PostReservation {
            charge: held,
            counted: !staged,
            encoded: self.encoded,
            pool: Arc::clone(&self.pool),
        })
    }

    fn grow(&self, held: &mut PostReservation, desired: usize, staged: bool) {
        let mut live = lock(&self.pool.live);
        if !held.counted && !staged {
            *live += 1;
            held.counted = true;
        }
        let current = held.charge.bytes();
        let target = self.target(*live, current, desired);
        if target > current {
            let _ = held
                .charge
                .try_grow_preserving(target - current, self.spare(desired));
        }
    }
}

/// A pipe that holds at most `capacity` bytes, and at least one.
pub(super) fn packet_pipe(capacity: usize) -> (PacketPipeWriter, PacketPipeReader) {
    packet_pipe_with_budget(capacity, None)
}

/// One reservation follows the allocation from its first write through the
/// last DATA slice kept by the wire engine. Mobile H1 returns the reservation after the complete body write.
pub(super) fn packet_pipe_with_budget(
    capacity: usize,
    budget: Option<Budget>,
) -> (PacketPipeWriter, PacketPipeReader) {
    packet_pipe_with_opening(capacity, budget, FIRST_BODY_BYTES, false)
}

pub(super) fn mobile_packet_pipe(
    capacity: usize,
    budget: Budget,
) -> (PacketPipeWriter, PacketPipeReader) {
    packet_pipe_with_opening(capacity, Some(budget), SMALL_BODY, false)
}

pub(super) fn encoded_packet_pipe(
    capacity: usize,
    budget: Budget,
) -> (PacketPipeWriter, PacketPipeReader) {
    packet_pipe_with_opening(capacity, Some(budget), SMALL_BODY, true)
}

fn packet_pipe_with_opening(
    capacity: usize,
    budget: Option<Budget>,
    first: usize,
    encoded: bool,
) -> (PacketPipeWriter, PacketPipeReader) {
    let budget = budget.map(|budget| PostBudget {
        first,
        encoded,
        pool: budget.shared(|| Arc::new(PostPool::default())),
        budget,
    });
    let shared = Arc::new(Mutex::new(State {
        reservation: None,
        body: Vec::new(),
        spare: Vec::new(),
        last_body_len: 0,
        opening_bytes: 0,
        staged: false,
        capacity: capacity.max(1),
        writer_closed: false,
        reader_closed: false,
        reader: None,
        writer: None,
    }));
    (
        PacketPipeWriter {
            pacing: None,
            shared: Arc::clone(&shared),
            budget,
            waiting: None,
        },
        PacketPipeReader {
            shared,
            fill_delay: Duration::ZERO,
            fill_at: None,
        },
    )
}

struct State {
    reservation: Option<PostReservation>,
    /// What has been written and not taken. Unallocated while empty.
    body: Vec<u8>,
    /// The emptied buffer of a body that has been sent, for the next body.
    /// Kept only while the flow keeps writing.
    spare: Vec<u8>,
    /// The length of the body taken last, which sizes the next one.
    last_body_len: usize,
    /// Saturates once the worker has taken the first 64 KiB.
    opening_bytes: u16,
    staged: bool,
    capacity: usize,
    /// The writer was shut down or dropped: what is left is the end.
    writer_closed: bool,
    /// The reader was dropped: nothing written from now on would be sent.
    reader_closed: bool,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl State {
    /// Makes room for `additional` more bytes, which fit the capacity.
    fn reserve(&mut self, additional: usize) -> io::Result<()> {
        if let Some(reservation) = &self.reservation {
            if self.body.capacity() < reservation.payload_capacity() {
                self.body
                    .try_reserve_exact(reservation.payload_capacity() - self.body.len())
                    .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
            }
            return Ok(());
        }
        let needed = self.body.len() + additional;
        if needed <= self.body.capacity() {
            return Ok(());
        }
        let target = if self.body.capacity() == 0 {
            let spare = std::mem::take(&mut self.spare);
            if spare.capacity() >= needed {
                self.body = spare;
                return Ok(());
            }
            needed.max(self.last_body_len).max(FIRST_BODY_BYTES)
        } else {
            needed.max(self.body.capacity().saturating_mul(2))
        }
        .min(self.capacity);
        self.body
            .try_reserve_exact(target - self.body.len())
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    // The state is plain data and every update leaves it consistent.
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn remember(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(current) if current.will_wake(waker) => {}
        _ => *slot = Some(waker.clone()),
    }
}

/// The flow's side: accepts bytes while fewer than the capacity are waiting.
pub(super) struct PacketPipeWriter {
    pub(super) pacing: Option<Arc<super::post_pacing::Pacer>>,
    budget: Option<PostBudget>,
    waiting: Option<(usize, WaitForBody)>,
    shared: Arc<Mutex<State>>,
}

impl PacketPipeWriter {
    fn close(&mut self) {
        self.waiting = None;
        let reader = {
            let mut state = lock(&self.shared);
            state.writer_closed = true;
            state.writer = None;
            state.reader.take()
        };
        if let Some(reader) = reader {
            reader.wake();
        }
    }
}

impl AsyncWrite for PacketPipeWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        // As `tokio::io::duplex` does: a flow that never finds the pipe full
        // still yields to the tasks it shares a thread with.
        let coop = ready!(coop::poll_proceed(cx));
        let this = self.get_mut();
        let mut state = lock(&this.shared);
        if state.writer_closed || state.reader_closed {
            this.waiting = None;
            coop.made_progress();
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // A lower target can delay the next write but must never
        // truncate or reframe an already accepted body.
        let capacity = this.pacing.as_ref().map_or(state.capacity, |pacer| {
            state
                .capacity
                .min(pacer.pipe_limit(state.last_body_len, state.opening_bytes))
        });
        let staged = state.staged;
        let capacity = if staged {
            capacity.min(STAGED_PREFIX)
        } else {
            capacity
        };
        let mut accepted = input.len().min(capacity.saturating_sub(state.body.len()));
        if accepted == 0 {
            if input.is_empty() {
                coop.made_progress();
                return Poll::Ready(Ok(0));
            }
            remember(&mut state.writer, cx.waker());
            return Poll::Pending;
        }
        if let Some(posts) = &this.budget {
            let used = state.body.len();
            let first = if used == 0 && accepted <= posts.first {
                posts.first
            } else {
                FIRST_BODY_BYTES
            };
            let target = (used + accepted)
                .max(first)
                .max(state.body.capacity().saturating_mul(2))
                .min(capacity);
            let target = posts.cost(target);
            if let Some(held) = state.reservation.as_mut() {
                if used + accepted > held.payload_capacity() {
                    posts.grow(held, target, staged);
                    // The worker can send this partial POST. Waiting for more
                    // quota while holding it could starve all other writers.
                    accepted = accepted.min(held.payload_capacity() - used);
                    if accepted == 0 {
                        remember(&mut state.writer, cx.waker());
                        return Poll::Pending;
                    }
                }
            } else {
                // A cancelled poll must not get a grant while the writer
                // is dormant. Wait for the minimum useful POST so a smaller
                // follow-up write never waits for the previous input's size.
                let minimum = posts.cost(posts.first.min(capacity));
                let spare = posts.spare(target);
                // A cancelled bulk write can be followed by a short request
                // which is allowed through the control reserve immediately.
                if this.waiting.as_ref().is_some_and(|(n, _)| *n != spare) {
                    this.waiting = None;
                }
                let held = loop {
                    if let Some((_, wait)) = &mut this.waiting {
                        remember(&mut state.writer, cx.waker());
                        let fits = ready!(wait.as_mut().poll(cx));
                        this.waiting = None;
                        state.writer = None;
                        if !fits {
                            return Poll::Ready(Err(io::ErrorKind::OutOfMemory.into()));
                        }
                    }
                    if let Some(held) = posts.start(target, minimum, staged) {
                        break held;
                    }
                    this.waiting = Some((
                        spare,
                        Box::pin(posts.budget.wait_available_preserving(
                            Category::XhttpUpload,
                            minimum,
                            spare,
                        )),
                    ));
                };
                // A new call may present a different buffer after cancellation.
                accepted = accepted.min(held.payload_capacity());
                state.reservation = Some(held);
            }
        }
        coop.made_progress();
        if let Err(error) = state.reserve(accepted) {
            return Poll::Ready(Err(error));
        }
        state.body.extend_from_slice(&input[..accepted]);
        let reader = state.reader.take();
        drop(state);
        if let Some(reader) = reader {
            reader.wake();
        }
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}

impl Drop for PacketPipeWriter {
    fn drop(&mut self) {
        self.close();
    }
}

/// The worker's side.
pub(super) struct PacketPipeReader {
    shared: Arc<Mutex<State>>,
    fill_delay: Duration,
    fill_at: Option<Instant>,
}

impl PacketPipeReader {
    // Opt in only for paced, mobile body POSTs. A 0-N interval must
    // remain entirely unpaced. Avoid adding timers to short intervals.
    pub(super) fn pace_bulk(&mut self, minimum_ms: u32) {
        self.fill_delay = if minimum_ms >= 10 {
            Duration::from_millis(u64::from(minimum_ms / 2).min(20))
        } else {
            Duration::ZERO
        };
    }

    pub(super) async fn allow_bulk_fill(&mut self) {
        let Some(at) = self.fill_at else { return };
        // A cancelled wait must leave the prefix, its waker and the
        // original deadline intact. Nothing is detached until take().
        if Instant::now() < at {
            tokio::time::sleep_until(at).await;
        }
        self.fill_at = None;
        let writer = {
            let mut state = lock(&self.shared);
            state.staged = false;
            state.writer.take()
        };
        if let Some(writer) = writer {
            writer.wake();
            // The previous POST may have spent the whole interval in
            // flight. Give the writer one turn without requiring more data.
            tokio::task::yield_now().await;
        }
    }

    /// Wait for input without detaching it. The writer can keep appending
    /// to the same body until the minimum interval has elapsed.
    pub(super) async fn wait_for_body(&mut self) -> bool {
        poll_fn(|cx| {
            let mut state = lock(&self.shared);
            if !state.body.is_empty() {
                Poll::Ready(true)
            } else if state.writer_closed {
                Poll::Ready(false)
            } else {
                remember(&mut state.reader, cx.waker());
                Poll::Pending
            }
        })
        .await
    }

    /// Everything written since the last call, at most the pipe's capacity,
    /// once there is something; `None` once the writer has closed and nothing
    /// is left.
    ///
    /// It is pending only while the pipe is empty and takes nothing until it
    /// returns, so dropping the future loses no input.
    #[cfg(test)]
    pub(super) async fn take(&mut self) -> Option<Vec<u8>> {
        self.take_reserved().await.map(|(body, _)| body)
    }

    pub(super) async fn take_reserved(&mut self) -> Option<Packet> {
        poll_fn(|cx| self.poll_take(cx)).await
    }

    /// Gives back the buffer of a body that has been sent. It becomes the
    /// next body's, so an upload that keeps the pipe busy alternates between
    /// two buffers instead of allocating one for every POST; the worker's
    /// next [`Self::take_reserved`] that finds the pipe empty frees it.
    pub(super) fn recycle(&mut self, mut spent: Vec<u8>) {
        spent.clear();
        let replaced = std::mem::replace(&mut lock(&self.shared).spare, spent);
        drop(replaced);
    }

    fn poll_take(&mut self, cx: &mut Context<'_>) -> Poll<Option<Packet>> {
        let coop = ready!(coop::poll_proceed(cx));
        let mut state = lock(&self.shared);
        if state.body.is_empty() {
            // Nothing to send: the flow is idle or over, and holds no buffer.
            let spare = std::mem::take(&mut state.spare);
            let closed = state.writer_closed;
            if !closed {
                remember(&mut state.reader, cx.waker());
            }
            drop(state);
            drop(spare);
            if closed {
                coop.made_progress();
                return Poll::Ready(None);
            }
            return Poll::Pending;
        }
        coop.made_progress();
        let body = std::mem::take(&mut state.body);
        let reservation = state.reservation.take();
        state.last_body_len = body.len();
        state.opening_bytes = state
            .opening_bytes
            .saturating_add(u16::try_from(body.len()).unwrap_or(u16::MAX));
        state.staged = body.len() >= SUSTAINED_POST && !self.fill_delay.is_zero();
        self.fill_at = state.staged.then(|| Instant::now() + self.fill_delay);
        let writer = state.writer.take();
        drop(state);
        if let Some(writer) = writer {
            writer.wake();
        }
        Poll::Ready(Some((body, reservation)))
    }
}

impl Drop for PacketPipeReader {
    fn drop(&mut self) {
        let (unsent, spare, reservation, writer) = {
            let mut state = lock(&self.shared);
            state.reader_closed = true;
            (
                std::mem::take(&mut state.body),
                std::mem::take(&mut state.spare),
                state.reservation.take(),
                state.writer.take(),
            )
        };
        drop((unsent, spare, reservation));
        if let Some(writer) = writer {
            writer.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use futures_util::FutureExt;
    use tokio::io::AsyncWriteExt;

    use super::*;

    const CEILING: usize = 1_000_000;

    fn held(reader: &PacketPipeReader) -> usize {
        let state = lock(&reader.shared);
        state.body.capacity() + state.spare.capacity()
    }

    #[tokio::test(start_paused = true)]
    async fn staged_post_holds_one_prefix_then_wakes_the_writer_and_charges_growth() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
            reader.pace_bulk(30);
            let pool = budget.shared(|| Arc::new(PostPool::default()));
            let burst = vec![1; SUSTAINED_POST];
            writer.write_all(&burst).await.unwrap();
            let previous = reader.take_reserved().await.unwrap();
            assert_eq!(previous.0, burst);
            assert_eq!(*lock(&pool.live), 1);

            let first = writer.write(&burst).await.unwrap();
            assert_eq!(first, STAGED_PREFIX);
            assert_eq!(budget.snapshot().used, SUSTAINED_POST + STAGED_PREFIX);
            assert_eq!(*lock(&pool.live), 1);
            let tail = vec![2; SUSTAINED_POST - first];
            let blocked = writer.write_all(&tail);
            tokio::pin!(blocked);
            assert!(blocked.as_mut().now_or_never().is_none());
            tokio::time::advance(Duration::from_millis(14)).await;
            assert!(reader.allow_bulk_fill().now_or_never().is_none());
            drop(previous);
            assert_eq!(*lock(&pool.live), 0);
            assert_eq!(budget.snapshot().used, STAGED_PREFIX);
            tokio::time::advance(Duration::from_millis(1)).await;
            let ((), sent) = tokio::join!(reader.allow_bulk_fill(), blocked);
            sent.unwrap();
            assert_eq!(*lock(&pool.live), 1);
            let packet = reader.take_reserved().await.unwrap();
            assert_eq!(&packet.0[..first], &burst[..first]);
            assert_eq!(&packet.0[first..], &tail);
            assert_eq!(budget.snapshot().used, packet.0.capacity());
            drop(packet);
            assert_eq!(budget.snapshot().used, 0);
            assert_eq!(*lock(&pool.live), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn zero_minimum_never_stages_and_cancelled_prefixes_release_every_byte() {
        let budget = Budget::mobile();
        for delay in [0, 1, 30] {
            let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
            reader.pace_bulk(delay);
            let burst = vec![7; SUSTAINED_POST];
            writer.write_all(&burst).await.unwrap();
            drop(reader.take_reserved().await);
            let cap = if delay == 30 {
                STAGED_PREFIX
            } else {
                SUSTAINED_POST
            };
            assert_eq!(writer.write(&burst).await.unwrap(), cap);
            assert_eq!(budget.snapshot().used, cap);
            drop(reader);
            assert_eq!(budget.snapshot().used, 0);
            assert_eq!(
                writer.write(b"x").await.unwrap_err().kind(),
                io::ErrorKind::BrokenPipe
            );
        }
    }

    #[tokio::test]
    async fn a_single_free_core_block_wakes_bulk_without_spending_category_spare() {
        let budget = Budget::mobile();
        let _tcp = budget.try_reserve(Category::TunTcp, 12 << 20).unwrap();
        let _grpc = budget.try_reserve(Category::Grpc, 8 << 20).unwrap();
        let mut h2 = budget.try_reserve(Category::H2, 3840 << 10).unwrap();
        let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
        let data = [1; 2048];
        assert!(writer.write(&data).now_or_never().is_none());
        h2.shrink_to(h2.bytes() - SMALL_BODY);
        // Only one KiB became available to the Core. The extra 32 KiB
        // is already free within XhttpUpload.
        assert_eq!(
            writer.write(&data).now_or_never().unwrap().unwrap(),
            SMALL_BODY
        );
        assert_eq!(reader.take_reserved().await.unwrap().0, data[..SMALL_BODY]);
        assert_eq!(
            budget.snapshot().by_category[Category::XhttpUpload as usize],
            0
        );
    }

    #[tokio::test]
    async fn mobile_cancelled_bulk_wait_does_not_block_control_credit() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let limit = budget.limit(Category::XhttpUpload);
            let held = budget
                .try_reserve(Category::XhttpUpload, limit - 4096)
                .unwrap();
            let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
            assert!(writer.write(&[9; 2048]).now_or_never().is_none());
            assert_eq!(writer.write(b"next").now_or_never().unwrap().unwrap(), 4);
            let packet = reader.take_reserved().await.unwrap();
            assert_eq!(packet.0, b"next");
            drop((held, packet));
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[tokio::test]
    async fn mobile_small_requests_fit_beside_full_bulk_posts_and_release_on_cancel() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let limit = budget.limit(Category::XhttpUpload);
            let occupied = budget
                .try_reserve(Category::XhttpUpload, limit - 32 * SMALL_BODY)
                .unwrap();
            let (mut bulk, mut source) = mobile_packet_pipe(CEILING, budget.clone());
            let payload = vec![3; 128 << 10];
            assert!(bulk.write(&payload).now_or_never().is_none());
            let mut held = Vec::new();
            for _ in 0..32 {
                let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
                writer.write_all(b"query").await.unwrap();
                let (body, charge) = reader.take_reserved().await.unwrap();
                assert_eq!(body, b"query");
                assert_eq!(body.capacity(), SMALL_BODY);
                held.push((body, charge));
            }
            assert_eq!(budget.snapshot().used, limit);
            drop((occupied, held));
            bulk.write_all(&payload).await.unwrap();
            assert_eq!(source.take_reserved().await.unwrap().0, payload);
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[tokio::test]
    async fn mobile_upload_shares_follow_live_bodies_and_leave_room_for_new_posts() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let limit = budget.limit(Category::XhttpUpload);
            let mut pipes: Vec<_> = (0..48)
                .map(|_| packet_pipe_with_budget(CEILING, Some(budget.clone())))
                .collect();
            let (active, idle) = pipes.split_at_mut(8);
            for (writer, _) in active.iter_mut() {
                writer.write_all(b"x").await.unwrap();
            }
            let payload = vec![1; CEILING];
            let share = (limit - (POST_SLOTS - 8) * FIRST_BODY_BYTES) / 8;
            assert!(share > limit / POST_SLOTS);
            for (writer, reader) in active.iter_mut() {
                assert_eq!(writer.write(&payload).await.unwrap(), share - 1);
                assert_eq!(held(reader), share);
                assert!(writer.write(b"more").now_or_never().is_none());
            }
            // Even while all eight full bodies stall, each additional
            // writer can start a small request up to the old concurrency.
            for (writer, _) in &mut idle[..POST_SLOTS - 8] {
                assert_eq!(writer.write(b"ok").now_or_never().unwrap().unwrap(), 2);
            }
            assert_eq!(budget.snapshot().used, limit);
            drop(pipes);
            assert_eq!(budget.snapshot().used, 0);
            let (mut writer, _reader) = packet_pipe_with_budget(CEILING, Some(budget.clone()));
            assert!(writer.write(&payload).await.unwrap() > share);
        }
    }

    #[tokio::test]
    async fn process_warning_limits_future_posts_but_delivers_existing_bytes() {
        let budget = Budget::mobile();
        let (mut writer, mut reader) = mobile_packet_pipe(CEILING, budget.clone());
        let payload = vec![7; 128 << 10];
        writer.write_all(&payload).await.unwrap();
        budget.set_pressure(true);
        assert!(writer.write(b"more").now_or_never().is_none());
        assert_eq!(reader.take_reserved().await.unwrap().0, payload);
        assert_eq!(writer.write(&payload).await.unwrap(), STAGED_PREFIX);
        assert_eq!(budget.snapshot().used, STAGED_PREFIX);
        assert_eq!(
            reader.take_reserved().await.unwrap().0,
            payload[..STAGED_PREFIX]
        );
        budget.set_pressure(false);
        assert_eq!(writer.write(&payload).await.unwrap(), payload.len());
        drop((writer, reader));
        assert_eq!(budget.snapshot().used, 0);
    }

    #[tokio::test]
    async fn mobile_upload_pressure_and_post_size_bound_growth() {
        for budget in [Budget::mobile(), Budget::low_memory()] {
            let old_share = budget.limit(Category::XhttpUpload) / POST_SLOTS;
            let configured = old_share + 777;
            let (mut writer, mut reader) =
                packet_pipe_with_budget(configured, Some(budget.clone()));
            let payload = vec![1; CEILING];
            budget.set_pressure(true);
            assert_eq!(writer.write(&payload).await.unwrap(), old_share);
            assert!(writer.write(b"next").now_or_never().is_none());
            budget.set_pressure(false);
            assert_eq!(
                writer.write(&payload).await.unwrap(),
                configured - old_share
            );
            assert!(writer.write(b"next").now_or_never().is_none());
            assert_eq!(reader.take_reserved().await.unwrap().0.len(), configured);
            assert_eq!(budget.snapshot().used, 0);
        }
    }

    #[tokio::test]
    async fn mobile_cancelled_large_write_does_not_strand_a_short_post_or_shutdown() {
        let budget = Budget::low_memory();
        let ceiling = budget.limit(Category::XhttpUpload);
        let mut occupied = budget.try_reserve(Category::XhttpUpload, ceiling).unwrap();
        let (mut writer, mut reader) = packet_pipe_with_budget(CEILING, Some(budget.clone()));
        let large = vec![1; FIRST_BODY_BYTES * 8];
        assert!(writer.write(&large).now_or_never().is_none());
        occupied.shrink_to(ceiling - FIRST_BODY_BYTES);
        assert_eq!(budget.snapshot().used, ceiling - FIRST_BODY_BYTES);
        assert_eq!(writer.write(b"ok").now_or_never().unwrap().unwrap(), 2);
        let short = reader.take_reserved().await.unwrap();
        assert_eq!(short.0, b"ok");
        assert!(writer.write(&large).now_or_never().is_none());
        writer.shutdown().await.unwrap();
        assert!(writer.waiting.is_none());
        assert!(lock(&writer.shared).writer.is_none());
        assert!(reader.take_reserved().await.is_none());
        drop((short, occupied));
        assert_eq!(budget.snapshot().used, 0);
    }

    #[tokio::test]
    async fn a_body_costs_what_it_carries_and_the_pipe_keeps_nothing() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        assert_eq!(held(&reader), 0, "an unused pipe owns no buffer");

        writer.write_all(b"vless-header").await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, b"vless-header");
        assert_eq!(body.capacity(), FIRST_BODY_BYTES);
        assert_eq!(held(&reader), 0);

        // A body that fills doubles.
        let burst = vec![0x42_u8; FIRST_BODY_BYTES + 1];
        writer.write_all(&burst[..FIRST_BODY_BYTES]).await.unwrap();
        writer.write_all(&burst[FIRST_BODY_BYTES..]).await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, burst);
        assert_eq!(body.capacity(), 2 * FIRST_BODY_BYTES);

        // A write past the next doubling is allocated once, at its size.
        let burst = vec![0x42_u8; 16 * FIRST_BODY_BYTES + 1];
        writer.write_all(&burst).await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body.capacity(), burst.len());
        assert_eq!(held(&reader), 0);

        // The next body starts at that length, so an upload of like POSTs
        // allocates each once, and the one after a small body is small again.
        writer.write_all(b"tail").await.unwrap();
        let body = reader.take().await.unwrap();
        assert_eq!(body, b"tail");
        assert_eq!(body.capacity(), burst.len());
        writer.write_all(b"idle").await.unwrap();
        assert_eq!(reader.take().await.unwrap().capacity(), FIRST_BODY_BYTES);
        assert_eq!(held(&reader), 0);
    }

    #[tokio::test]
    async fn a_full_post_is_the_ceiling_and_is_handed_over_without_a_copy() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        let burst = vec![0x42_u8; CEILING + 4096];

        // The pipe takes the ceiling and makes the writer wait for the rest.
        let mut written = 0;
        while let Some(accepted) = writer.write(&burst[written..]).now_or_never() {
            written += accepted.unwrap();
        }
        assert_eq!(written, CEILING);
        let allocation = lock(&reader.shared).body.as_ptr();

        let body = reader.take().await.unwrap();
        assert_eq!(body.len(), CEILING);
        assert_eq!(body.capacity(), CEILING, "growth stops at the ceiling");
        assert_eq!(body.as_ptr(), allocation);
        assert_eq!(
            held(&reader),
            0,
            "a flow that sent a burst keeps none of it"
        );

        writer.write_all(&burst[written..]).await.unwrap();
        assert_eq!(reader.take().await.unwrap().len(), 4096);
    }

    #[tokio::test]
    async fn a_recycled_buffer_carries_the_body_after_next_and_an_idle_flow_drops_it() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        let post = vec![0x42_u8; CEILING];

        // A busy upload: the next body is gathering while one is being sent.
        writer.write_all(&post).await.unwrap();
        let first = reader.take().await.unwrap();
        let first_buffer = first.as_ptr();
        writer.write_all(&post).await.unwrap();
        reader.recycle(first);
        let second = reader.take().await.unwrap();
        assert_ne!(second.as_ptr(), first_buffer);
        writer.write_all(b"tail").await.unwrap();
        let third = reader.take().await.unwrap();
        assert_eq!(third, b"tail");
        assert_eq!(third.as_ptr(), first_buffer, "no allocation for this body");
        assert_eq!(held(&reader), 0);

        // The flow has nothing more to send: the buffer is freed, not kept.
        reader.recycle(third);
        assert_eq!(held(&reader), CEILING);
        assert!(reader.take().now_or_never().is_none());
        assert_eq!(held(&reader), 0);
        drop(second);
    }

    #[tokio::test]
    async fn a_waiting_writer_resumes_when_the_worker_takes_the_body() {
        let (mut writer, mut reader) = packet_pipe(4);
        writer.write_all(b"full").await.unwrap();
        let blocked = tokio::spawn(async move {
            writer.write_all(b"next").await.unwrap();
            writer
        });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());

        assert_eq!(reader.take().await.unwrap(), b"full");
        let _writer = blocked.await.unwrap();
        assert_eq!(reader.take().await.unwrap(), b"next");
    }

    #[tokio::test]
    async fn a_waiting_take_is_empty_handed_and_loses_nothing_when_dropped() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        assert!(reader.take().now_or_never().is_none());
        assert_eq!(held(&reader), 0);

        let waiting = tokio::spawn(async move {
            let body = reader.take().await;
            (reader, body)
        });
        tokio::task::yield_now().await;
        writer.write_all(b"late").await.unwrap();
        let (mut reader, body) = waiting.await.unwrap();
        assert_eq!(body.unwrap(), b"late");

        writer.write_all(b"kept").await.unwrap();
        assert_eq!(reader.take().await.unwrap(), b"kept");
    }

    #[tokio::test]
    async fn shutdown_and_drop_end_the_pipe_after_what_was_written() {
        let (mut writer, mut reader) = packet_pipe(CEILING);
        writer.write_all(b"last").await.unwrap();
        writer.shutdown().await.unwrap();
        assert_eq!(
            writer.write(b"more").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(reader.take().await.unwrap(), b"last");
        assert_eq!(reader.take().await, None);

        let (writer, mut reader) = packet_pipe(CEILING);
        let waiting = tokio::spawn(async move { reader.take().await });
        tokio::task::yield_now().await;
        drop(writer);
        assert_eq!(waiting.await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_dropped_worker_fails_the_writer_and_frees_what_was_unsent() {
        let (mut writer, reader) = packet_pipe(4);
        writer.write_all(b"full").await.unwrap();
        let shared = Arc::clone(&reader.shared);
        let blocked = tokio::spawn(async move { writer.write(b"next").await });
        tokio::task::yield_now().await;

        drop(reader);
        assert_eq!(lock(&shared).body.capacity(), 0);
        assert_eq!(
            blocked.await.unwrap().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }
}
