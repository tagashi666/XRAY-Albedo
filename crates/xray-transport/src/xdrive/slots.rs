//! Sessions in slots, as Xray-core v26.12.22's `slots.go` carries them on a
//! storage that keeps objects by id (Google Drive). Each direction is a
//! ring of slots both ends know by id: frame `n` is written to slot
//! `n % depth`. The wire format is `XDRVSL07`/`XDRVSL08` with descriptor,
//! cumulative/selective credit fields and optionally tagged media blocks in
//! the slot's body.

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use tokio::sync::{mpsc, Notify};
use tokio::time::Instant;

use super::gojson;
use super::names::{downlink_prefix, uplink_prefix};
use super::params::{Params, MAX_SEGMENT_BYTES};
use super::storage::StorageError;
use super::wal::Cancel;

const SLOT_MAGIC: &[u8; 8] = b"XDRVSL07";
const SLOT_WIDE_MAGIC: &[u8; 8] = b"XDRVSL08";
const SLOT_DESCRIPTOR_LEN: usize = 8 + 1 + 4;
const SLOT_ACK_OFFSET: usize = 8 + SLOT_DESCRIPTOR_LEN;
const SLOT_HEADER_LEN: usize = SLOT_ACK_OFFSET + 20;
pub(crate) const SLOT_INLINE_LIMIT: usize = 16 << 10;
pub(crate) const SLOT_INLINE: u8 = 1;
pub(crate) const SLOT_END: u8 = 3;
pub(crate) const SLOT_ERR: u8 = 4;
pub(crate) const SLOT_STREAM: u8 = 5;
const SLOT_TAG_BLOCK: usize = 256 << 10;
const SLOT_MAX_FRAME: usize = 4 << 20;
const SLOT_MAX_MEDIA_BODY: usize = 6 * (1 << 20) / 5;
const SLOT_MAX_UPLOAD_FRAME: usize =
    SLOT_MAX_MEDIA_BODY - SLOT_MAX_MEDIA_BODY.div_ceil(SLOT_TAG_BLOCK) * 8;
const SLOT_STALL_TIMEOUT: Duration = Duration::from_secs(60);
const SLOT_ACK_RETRY: Duration = Duration::from_millis(30);
const SLOT_READ_DELAY: Duration = Duration::from_millis(5);

/// The credit fields carried in a slot frame/watermark. This implementation
/// advances the cumulative sequence and keeps the mask empty; the pinned
/// reference accepts this bounded form, and readers always consume in order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SlotCredit {
    pub seq: i64,
    pub rate: i64,
}

/// One `XDRVSL07`/`XDRVSL08` frame as stored in a slot description.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SlotFrame {
    pub seq: i64,
    pub mode: u8,
    pub size: u32,
    pub ack_seq: i64,
    pub ack_rate: i64,
    pub request_w1: bool,
    pub data: Bytes,
}

#[allow(dead_code)]
impl SlotFrame {
    pub(crate) fn new(seq: i64, mode: u8, data: &Bytes) -> Self {
        Self {
            seq,
            mode,
            size: data.len() as u32,
            ack_seq: -1,
            ack_rate: 0,
            request_w1: false,
            data: if mode == SLOT_INLINE {
                data.clone()
            } else {
                Bytes::new()
            },
        }
    }

    pub(crate) fn encode_credit(&self, credit: SlotCredit, request_w1: bool) -> String {
        let mut raw = Vec::with_capacity(SLOT_HEADER_LEN + self.data.len());
        raw.extend_from_slice(SLOT_MAGIC);
        raw.extend_from_slice(&(self.seq as u64).to_be_bytes());
        raw.push(self.mode);
        raw.extend_from_slice(&self.size.to_be_bytes());
        raw.extend_from_slice(&(credit.seq as u64).to_be_bytes());
        raw.extend_from_slice(&(credit.rate as u64).to_be_bytes());
        raw.extend_from_slice(&(u32::from(request_w1)).to_be_bytes());
        raw.extend_from_slice(&self.data);
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    /// Test helper: encode an `XDRVSL08` frame carrying extra selective-credit words.
    #[cfg(test)]
    pub(crate) fn encode_wide_credit(
        &self,
        credit: SlotCredit,
        request_w1: bool,
        extra_words: &[u32],
    ) -> String {
        let mut raw =
            Vec::with_capacity(SLOT_HEADER_LEN + 1 + 4 * extra_words.len() + self.data.len());
        raw.extend_from_slice(SLOT_WIDE_MAGIC);
        raw.extend_from_slice(&(self.seq as u64).to_be_bytes());
        raw.push(self.mode);
        raw.extend_from_slice(&self.size.to_be_bytes());
        raw.extend_from_slice(&(credit.seq as u64).to_be_bytes());
        raw.extend_from_slice(&(credit.rate as u64).to_be_bytes());
        raw.extend_from_slice(&u32::from(request_w1).to_be_bytes());
        raw.push(extra_words.len() as u8);
        for word in extra_words {
            raw.extend_from_slice(&word.to_be_bytes());
        }
        raw.extend_from_slice(&self.data);
        base64::engine::general_purpose::STANDARD.encode(raw)
    }

    pub(crate) fn encode(&self) -> String {
        self.encode_credit(
            SlotCredit {
                seq: self.ack_seq,
                rate: self.ack_rate,
            },
            self.request_w1,
        )
    }

    pub(crate) fn decode(description: &str) -> Option<Self> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(description)
            .ok()?;
        if raw.len() < SLOT_HEADER_LEN {
            return None;
        }
        let magic = &raw[..8];
        if magic != SLOT_MAGIC && magic != SLOT_WIDE_MAGIC {
            return None;
        }
        let seq = i64::from_be_bytes(raw[8..16].try_into().ok()?);
        let mode = raw[16];
        let size = u32::from_be_bytes(raw[17..21].try_into().ok()?);
        let ack_seq = i64::from_be_bytes(raw[21..29].try_into().ok()?);
        let ack_rate = i64::from_be_bytes(raw[29..37].try_into().ok()?);
        let mask_low = u32::from_be_bytes(raw[37..41].try_into().ok()?);
        let request_w1 = mask_low & 1 != 0;
        let mut header = SLOT_HEADER_LEN;
        if magic == SLOT_WIDE_MAGIC {
            if raw.len() <= header {
                return None;
            }
            let words = raw[header] as usize;
            header += 1;
            if words == 0 || words >= MAX_MASK_WORDS || raw.len() < header + 4 * words {
                return None;
            }
            header += 4 * words;
        }
        let data = Bytes::copy_from_slice(&raw[header..]);
        let n = data.len();
        let inline = mode == SLOT_INLINE && n > 0 && n == size as usize;
        let stream = mode == SLOT_STREAM && n == 0 && size > 0;
        let terminal = (mode == SLOT_END || mode == SLOT_ERR) && n == 0 && size == 0;
        if !(inline || stream || terminal)
            || seq < 0
            || size as usize > MAX_SEGMENT_BYTES
            || n > SLOT_INLINE_LIMIT
        {
            return None;
        }
        Some(Self {
            seq,
            mode,
            size,
            ack_seq,
            ack_rate,
            request_w1,
            data,
        })
    }
}

const MAX_MASK_WORDS: usize = super::params::MAX_CONCURRENCY / 32;

/// `slotTable`: the ring of one direction, its slots and reader watermark.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SlotTable {
    pub slots: Vec<String>,
    pub watermark: String,
    pub names: Vec<String>,
    pub watermark_name: String,
}

impl SlotTable {
    fn to_json(&self) -> String {
        let slots: Vec<String> = self.slots.iter().map(|id| gojson::quote(id)).collect();
        format!(
            "{{\"s\":[{}],\"w\":{}}}",
            slots.join(","),
            gojson::quote(&self.watermark)
        )
    }

    #[cfg(test)]
    fn from_json(value: &serde_json::Map<String, serde_json::Value>) -> Result<Self, ()> {
        let slots = match gojson::field(value, "s") {
            None | Some(serde_json::Value::Null) => Vec::new(),
            Some(serde_json::Value::Array(items)) => items
                .iter()
                .map(|item| match item {
                    serde_json::Value::String(id) => Ok(id.clone()),
                    serde_json::Value::Null => Ok(String::new()),
                    _ => Err(()),
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(()),
        };
        Ok(Self {
            slots,
            watermark: gojson::string(value, "w")?,
            names: Vec::new(),
            watermark_name: String::new(),
        })
    }
}

/// What a client announces a session with.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Ring {
    pub up: SlotTable,
    pub down: SlotTable,
    pub first: Option<Bytes>,
    pub lazy: bool,
    pub announcement_id: String,
}

impl Ring {
    pub(crate) fn to_json(&self) -> String {
        let first = self
            .first
            .as_ref()
            .filter(|first| !first.is_empty())
            .map(|first| {
                format!(
                    ",\"first\":\"{}\"",
                    base64::engine::general_purpose::STANDARD.encode(first)
                )
            })
            .unwrap_or_default();
        let lazy = if self.lazy { ",\"lazy\":true" } else { "" };
        format!(
            "{{\"u\":{},\"d\":{}{first}{lazy}}}",
            self.up.to_json(),
            self.down.to_json()
        )
    }

    #[cfg(test)]
    pub(crate) fn from_json(payload: &[u8]) -> Option<Self> {
        let root = gojson::root(payload).ok()?;
        let table = |name| match gojson::object(&root, name) {
            Ok(Some(object)) => SlotTable::from_json(object).ok(),
            Ok(None) => Some(SlotTable::default()),
            Err(()) => None,
        };
        let first = match gojson::field(&root, "first") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(text)) => Some(Bytes::from(
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .ok()?,
            )),
            Some(_) => return None,
        };
        let lazy = match gojson::field(&root, "lazy") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(value)) => *value,
            Some(_) => return None,
        };
        let ring = Self {
            up: table("u")?,
            down: table("d")?,
            first: first.filter(|first| !first.is_empty()),
            lazy,
            announcement_id: String::new(),
        };
        (ring.lazy && !ring.up.slots.is_empty() && !ring.down.slots.is_empty()).then_some(ring)
    }
}

fn valid_slot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Allocates a lazy ring of `max(2, concurrency)` slots per direction plus a
/// watermark each and one announcement object.
pub(crate) async fn make_lazy_ring(
    store: &Arc<dyn SlotProtocolStore>,
    session: &str,
    params: &Params,
) -> Result<Ring, StorageError> {
    let depth = params.concurrency.max(2);
    let count = 2 * (depth + 1) + 1;
    let ids = store.allocate_ids(count).await?;
    if ids.len() != count || ids.iter().any(|id| !valid_slot_id(id)) {
        return Err(StorageError::Failed("invalid Drive ID batch".to_owned()));
    }
    let table = |prefix: &str, batch: &[String]| -> SlotTable {
        SlotTable {
            slots: batch[..depth].to_vec(),
            watermark: batch[depth].clone(),
            names: (0..depth).map(|i| format!("{prefix}/s{i}")).collect(),
            watermark_name: format!("{prefix}/w"),
        }
    };
    Ok(Ring {
        up: table(&uplink_prefix(session), &ids[..depth + 1]),
        down: table(&downlink_prefix(session), &ids[depth + 1..2 * depth + 2]),
        first: None,
        lazy: true,
        announcement_id: ids[2 * depth + 2].clone(),
    })
}

pub(crate) fn tagged_body(data: &[u8], seq: i64) -> Bytes {
    let mut out = Vec::with_capacity(data.len() + SLOT_MAX_FRAME);
    for block in data.chunks(SLOT_TAG_BLOCK) {
        out.extend_from_slice(&(seq as u64).to_be_bytes());
        out.extend_from_slice(block);
    }
    Bytes::from(out)
}

fn decode_tagged_body(raw: &[u8], seq: i64, size: usize) -> Option<Bytes> {
    let mut out = Vec::with_capacity(size);
    let mut pos = 0;
    while out.len() < size {
        if pos + 8 > raw.len() {
            return None;
        }
        let tag = u64::from_be_bytes(raw[pos..pos + 8].try_into().ok()?);
        if tag != seq as u64 {
            return None;
        }
        pos += 8;
        let take = SLOT_TAG_BLOCK.min(size - out.len());
        if pos + take > raw.len() {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + take]);
        pos += take;
    }
    (pos == raw.len()).then(|| Bytes::from(out))
}

/// What the new slot implementation needs from a storage that keeps objects
/// by id.
#[async_trait]
pub(crate) trait SlotProtocolStore: Send + Sync + fmt::Debug {
    /// `generateIds` for lazy rings and announcers.
    async fn allocate_ids(&self, count: usize) -> Result<Vec<String>, StorageError>;
    /// Creates a slot when `create_name` is set, otherwise updates it by id.
    /// A stream payload is raw tagged media bytes; inline/watermark payloads
    /// pass no body.
    async fn write_slot_file(
        &self,
        id: &str,
        create_name: Option<&str>,
        description: &str,
        body: Option<Bytes>,
        reserved: bool,
    ) -> Result<(), StorageError>;
    async fn read_slot_description(&self, id: &str, reserved: bool)
        -> Result<String, StorageError>;
    async fn read_slot_body(&self, id: &str) -> Result<Bytes, StorageError>;
}

/// The older slot store interface retained for the existing Drive-storage
/// compatibility tests. The session protocol above uses [`SlotProtocolStore`].
#[allow(dead_code)]
#[async_trait]
pub(crate) trait SlotStore: Send + Sync + fmt::Debug {
    async fn make_slot(&self, name: &str) -> Result<String, StorageError>;
    async fn set_slot(
        &self,
        id: &str,
        description: &str,
        body: Option<Bytes>,
    ) -> Result<(), StorageError>;
    async fn read_description(&self, id: &str) -> Result<String, StorageError>;
    async fn read_body(&self, id: &str) -> Result<Bytes, StorageError>;
    async fn read_description_lane(&self, id: &str) -> Result<String, StorageError> {
        self.read_description(id).await
    }
    async fn set_slot_lane(&self, id: &str, description: &str) -> Result<(), StorageError> {
        self.set_slot(id, description, None).await
    }
}

/// The error and wake of one slot reader, shared with the stream/announcer.
#[derive(Debug, Default)]
pub(crate) struct SlotReaderShared {
    error: Mutex<Option<String>>,
    wake: Notify,
}

impl SlotReaderShared {
    pub(crate) fn error(&self) -> Option<io::Error> {
        self.error.lock().unwrap().clone().map(io::Error::other)
    }

    pub(crate) fn fail(&self, error: String) {
        self.error.lock().unwrap().get_or_insert(error);
        self.wake.notify_waiters();
    }

    pub(crate) fn wake(&self) {
        self.wake.notify_one();
    }
}

struct WriterState {
    buf: Vec<u8>,
    seq: i64,
    closed: bool,
    finished: bool,
    err: Option<String>,
    created: Vec<bool>,
    waker: Option<Waker>,
    last_append: Instant,
}

struct SlotWriterInner {
    store: Arc<dyn SlotProtocolStore>,
    table: SlotTable,
    params: Params,
    state: Mutex<WriterState>,
    notify: Notify,
    done: Notify,
    cancel: Cancel,
    first: Mutex<Option<tokio::sync::oneshot::Sender<Bytes>>>,
    read_credit: Arc<AtomicI64>,
}

/// `slotWriter`: buffers writes and stores frames in order in its ring.
#[derive(Clone)]
pub(crate) struct SlotWriter {
    inner: Arc<SlotWriterInner>,
}

impl fmt::Debug for SlotWriter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotWriter").finish_non_exhaustive()
    }
}

impl SlotWriter {
    pub(crate) fn new(
        store: Arc<dyn SlotProtocolStore>,
        table: SlotTable,
        params: Params,
        cancel: Cancel,
        read_credit: Arc<AtomicI64>,
    ) -> Self {
        let inner = Arc::new(SlotWriterInner {
            store,
            table,
            params,
            state: Mutex::new(WriterState {
                buf: Vec::new(),
                seq: 0,
                closed: false,
                finished: false,
                err: None,
                created: Vec::new(),
                waker: None,
                last_append: Instant::now(),
            }),
            notify: Notify::new(),
            done: Notify::new(),
            cancel,
            first: Mutex::new(None),
            read_credit,
        });
        let depth = inner.table.slots.len();
        inner.state.lock().unwrap().created = vec![false; depth];
        tokio::spawn(writer_task(Arc::clone(&inner)));
        Self { inner }
    }

    pub(crate) fn poll_write(&self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let inner = &self.inner;
        let mut state = inner.state.lock().unwrap();
        if let Some(err) = &state.err {
            return Poll::Ready(Err(io::Error::other(err.clone())));
        }
        if state.closed || state.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // Bound in-memory buffering when a reader holds the ring back.
        let cap = inner.params.segment_bytes.saturating_mul(4).max(1 << 20);
        if state.buf.len() >= cap {
            state.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if state.buf.is_empty() {
            state.last_append = Instant::now();
        }
        state.buf.extend_from_slice(data);
        inner.notify.notify_one();
        Poll::Ready(Ok(data.len()))
    }

    pub(crate) fn first_segment(&self) -> tokio::sync::oneshot::Receiver<Bytes> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.inner.first.lock().unwrap() = Some(sender);
        receiver
    }

    pub(crate) fn fail(&self, error: String) {
        let waker = {
            let mut state = self.inner.state.lock().unwrap();
            state.err.get_or_insert(error);
            state.waker.take()
        };
        self.inner.notify.notify_waiters();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) async fn close(&self) -> io::Result<()> {
        {
            let mut state = self.inner.state.lock().unwrap();
            state.closed = true;
        }
        self.inner.notify.notify_waiters();
        loop {
            let done = self.inner.done.notified();
            tokio::pin!(done);
            done.as_mut().enable();
            {
                let state = self.inner.state.lock().unwrap();
                if state.finished {
                    return match &state.err {
                        Some(error) => Err(io::Error::other(error.clone())),
                        None => Ok(()),
                    };
                }
            }
            tokio::select! {
                () = self.inner.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
                () = done => {}
            }
        }
    }
}

fn parse_watermark(desc: &str) -> Result<i64, StorageError> {
    if desc.is_empty() {
        return Ok(-1);
    }
    let root = gojson::root(desc.as_bytes())
        .map_err(|_| StorageError::Failed("invalid receiver watermark".to_owned()))?;
    gojson::int64(&root, "s")
        .map_err(|_| StorageError::Failed("invalid receiver watermark".to_owned()))
}

async fn acked_through(inner: &SlotWriterInner) -> Result<i64, StorageError> {
    match inner
        .store
        .read_slot_description(&inner.table.watermark, true)
        .await
    {
        Ok(desc) => parse_watermark(&desc),
        Err(StorageError::NotFound) => Ok(-1),
        Err(error) => Err(error),
    }
}

async fn wait_acked(inner: &SlotWriterInner, needed: i64) -> Result<(), StorageError> {
    if needed < 0 {
        return Ok(());
    }
    let started = Instant::now();
    loop {
        {
            let state = inner.state.lock().unwrap();
            if let Some(error) = &state.err {
                return Err(StorageError::Failed(error.clone()));
            }
        }
        match acked_through(inner).await {
            Ok(seq) if seq >= needed => return Ok(()),
            Ok(_) => {}
            Err(StorageError::Auth(error)) => return Err(StorageError::Auth(error)),
            Err(StorageError::Failed(_)) | Err(StorageError::NotFound) => {}
        }
        if started.elapsed() >= SLOT_STALL_TIMEOUT {
            return Err(StorageError::Failed(format!(
                "timed out waiting for receiver watermark for slot {}",
                inner.table.slots[(needed.max(0) as usize) % inner.table.slots.len().max(1)]
            )));
        }
        tokio::select! {
            () = inner.cancel.cancelled() => return Err(StorageError::Failed("the session ended".to_owned())),
            () = tokio::time::sleep(SLOT_ACK_RETRY) => {}
        }
    }
}

async fn writer_task(inner: Arc<SlotWriterInner>) {
    enum Next {
        End(i64),
        Frame(Bytes, i64),
        Wait(Option<Duration>),
        Stop,
    }
    let depth = inner.table.slots.len() as i64;
    loop {
        let next = {
            let mut state = inner.state.lock().unwrap();
            if state.err.is_some() || state.finished || inner.cancel.is_cancelled() {
                finish_writer(&inner, &mut state);
                Next::Stop
            } else if state.closed && state.buf.is_empty() {
                Next::End(state.seq)
            } else if !state.buf.is_empty()
                && (state.closed
                    || state.buf.len() >= inner.params.segment_bytes
                    || state.last_append.elapsed() >= inner.params.flush_interval)
            {
                let limit = inner.params.segment_bytes.clamp(1, SLOT_MAX_UPLOAD_FRAME);
                let take = if state.buf.len() >= inner.params.segment_bytes {
                    limit.min(state.buf.len())
                } else {
                    state.buf.len().min(SLOT_MAX_UPLOAD_FRAME)
                };
                let data = Bytes::from(state.buf.drain(..take).collect::<Vec<u8>>());
                let seq = state.seq;
                state.seq += 1;
                if seq == 0 {
                    if let Some(sender) = inner.first.lock().unwrap().take() {
                        let _ = sender.send(data.clone());
                    }
                }
                if state.buf.is_empty() {
                    state.last_append = Instant::now();
                }
                Next::Frame(data, seq)
            } else if !state.buf.is_empty() {
                let wait = inner
                    .params
                    .flush_interval
                    .saturating_sub(state.last_append.elapsed())
                    .max(Duration::from_millis(1));
                Next::Wait(Some(wait))
            } else {
                Next::Wait(None)
            }
        };

        match next {
            Next::Stop => return,
            Next::Wait(delay) => {
                tokio::select! {
                    () = inner.cancel.cancelled() => {
                        let mut state = inner.state.lock().unwrap();
                        finish_writer(&inner, &mut state);
                        return;
                    }
                    () = inner.notify.notified() => {}
                    () = async {
                        match delay {
                            Some(delay) => tokio::time::sleep(delay).await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {}
                }
            }
            Next::End(end_seq) => {
                if end_seq >= depth {
                    if let Err(error) = wait_acked(&inner, end_seq - depth).await {
                        let mut state = inner.state.lock().unwrap();
                        state.err.get_or_insert(error.to_string());
                        finish_writer(&inner, &mut state);
                        return;
                    }
                }
                let idx = (end_seq as usize) % inner.table.slots.len().max(1);
                let create_name = {
                    let state = inner.state.lock().unwrap();
                    if state.created.get(idx).copied().unwrap_or(false) {
                        None
                    } else {
                        inner
                            .table
                            .names
                            .get(idx)
                            .cloned()
                            .filter(|n| !n.is_empty())
                    }
                };
                let credit = SlotCredit {
                    seq: inner.read_credit.load(Ordering::SeqCst),
                    rate: 0,
                };
                let frame = SlotFrame {
                    seq: end_seq,
                    mode: SLOT_END,
                    size: 0,
                    ack_seq: credit.seq,
                    ack_rate: 0,
                    request_w1: true,
                    data: Bytes::new(),
                };
                let desc = frame.encode_credit(credit, true);
                let result = tokio::select! {
                    () = inner.cancel.cancelled() => Err(StorageError::Failed("the session ended".to_owned())),
                    result = inner.store.write_slot_file(
                        inner.table.slots.get(idx).map(String::as_str).unwrap_or(""),
                        create_name.as_deref(),
                        &desc,
                        None,
                        false,
                    ) => result,
                };
                let mut state = inner.state.lock().unwrap();
                if let Err(error) = result {
                    state.err.get_or_insert(error.to_string());
                }
                finish_writer(&inner, &mut state);
                return;
            }
            Next::Frame(chunk, seq) => {
                if seq >= depth {
                    if let Err(error) = wait_acked(&inner, seq - depth).await {
                        let mut state = inner.state.lock().unwrap();
                        state.err.get_or_insert(error.to_string());
                        finish_writer(&inner, &mut state);
                        return;
                    }
                }
                let idx = (seq as usize) % inner.table.slots.len().max(1);
                let create_name = {
                    let state = inner.state.lock().unwrap();
                    if state.created.get(idx).copied().unwrap_or(false) {
                        None
                    } else {
                        inner
                            .table
                            .names
                            .get(idx)
                            .cloned()
                            .filter(|n| !n.is_empty())
                    }
                };
                let mode = if chunk.len() <= SLOT_INLINE_LIMIT {
                    SLOT_INLINE
                } else {
                    SLOT_STREAM
                };
                let body = (mode == SLOT_STREAM).then(|| tagged_body(&chunk, seq));
                let credit = SlotCredit {
                    seq: inner.read_credit.load(Ordering::SeqCst),
                    rate: 0,
                };
                let frame = SlotFrame {
                    seq,
                    mode,
                    size: chunk.len() as u32,
                    ack_seq: credit.seq,
                    ack_rate: credit.rate,
                    request_w1: true,
                    data: if mode == SLOT_INLINE {
                        chunk.clone()
                    } else {
                        Bytes::new()
                    },
                };
                let description = frame.encode_credit(credit, true);
                let result = tokio::select! {
                    () = inner.cancel.cancelled() => Err(StorageError::Failed("the session ended".to_owned())),
                    result = inner.store.write_slot_file(
                        inner.table.slots.get(idx).map(String::as_str).unwrap_or(""),
                        create_name.as_deref(),
                        &description,
                        body,
                        false,
                    ) => result,
                };
                match result {
                    Ok(()) => {
                        let waker = {
                            let mut state = inner.state.lock().unwrap();
                            if let Some(slot) = state.created.get_mut(idx) {
                                *slot = true;
                            }
                            state.waker.take()
                        };
                        if let Some(waker) = waker {
                            waker.wake();
                        }
                    }
                    Err(error) => {
                        let err_frame = SlotFrame {
                            seq,
                            mode: SLOT_ERR,
                            size: 0,
                            ack_seq: credit.seq,
                            ack_rate: 0,
                            request_w1: false,
                            data: Bytes::new(),
                        };
                        let desc = err_frame.encode_credit(credit, false);
                        let _ = inner
                            .store
                            .write_slot_file(
                                inner.table.slots.get(idx).map(String::as_str).unwrap_or(""),
                                create_name.as_deref(),
                                &desc,
                                None,
                                false,
                            )
                            .await;
                        let mut state = inner.state.lock().unwrap();
                        state.err.get_or_insert_with(|| {
                            format!("failed to store segment {seq} > {error}")
                        });
                        finish_writer(&inner, &mut state);
                        return;
                    }
                }
            }
        }
    }
}

fn finish_writer(inner: &SlotWriterInner, state: &mut WriterState) {
    state.finished = true;
    if let Some(waker) = state.waker.take() {
        waker.wake();
    }
    inner.notify.notify_waiters();
    inner.done.notify_waiters();
}

/// Starts the downlink reader and returns its chunks plus shared state.
pub(crate) struct SlotReader;

impl SlotReader {
    pub(crate) fn spawn(
        store: Arc<dyn SlotProtocolStore>,
        table: SlotTable,
        params: Params,
        cancel: Cancel,
        read_credit: Arc<AtomicI64>,
    ) -> (mpsc::Receiver<Bytes>, Arc<SlotReaderShared>) {
        let shared = Arc::new(SlotReaderShared::default());
        let (sender, receiver) = mpsc::channel(params.concurrency.max(2));
        tokio::spawn(slot_reader_run(
            store,
            table,
            params,
            cancel,
            shared.clone(),
            sender,
            read_credit,
        ));
        (receiver, shared)
    }
}

async fn slot_reader_run(
    store: Arc<dyn SlotProtocolStore>,
    table: SlotTable,
    params: Params,
    cancel: Cancel,
    shared: Arc<SlotReaderShared>,
    sender: mpsc::Sender<Bytes>,
    read_credit: Arc<AtomicI64>,
) {
    let depth = table.slots.len() as i64;
    if depth == 0 {
        shared.fail("Drive slot ring has no slots".to_owned());
        return;
    }
    let mut head: i64 = 0;
    let mut last_progress = Instant::now();
    let mut watermark_created = false;
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let idx = (head as usize) % table.slots.len();
        let id = &table.slots[idx];
        let description = match store.read_slot_description(id, true).await {
            Ok(description) => description,
            Err(StorageError::Auth(error)) => {
                shared.fail(error);
                return;
            }
            Err(_) => String::new(),
        };
        let frame = (!description.is_empty())
            .then(|| SlotFrame::decode(&description))
            .flatten();
        let frame = match frame {
            Some(frame) if frame.seq == head => frame,
            Some(frame) if frame.seq < head => {
                // A stale frame from the previous lap: the writer has not overwritten it yet.
                wait_read_delay(&cancel, &shared, &params).await;
                if last_progress.elapsed() >= SLOT_STALL_TIMEOUT {
                    shared.fail(format!("Drive slot {} did not become readable", head));
                    return;
                }
                continue;
            }
            Some(_) | None => {
                wait_read_delay(&cancel, &shared, &params).await;
                if last_progress.elapsed() >= SLOT_STALL_TIMEOUT {
                    shared.fail(format!("Drive slot {} did not become readable", head));
                    return;
                }
                continue;
            }
        };

        let data = match frame.mode {
            SLOT_END => return,
            SLOT_ERR => {
                shared.fail(format!("peer could not store segment {}", head));
                return;
            }
            SLOT_INLINE => frame.data.clone(),
            SLOT_STREAM => {
                let size = frame.size as usize;
                let deadline = Instant::now() + SLOT_STALL_TIMEOUT;
                loop {
                    match store.read_slot_body(id).await {
                        Ok(raw) => {
                            if let Some(data) = decode_tagged_body(&raw, head, size) {
                                break data;
                            }
                        }
                        Err(StorageError::Auth(error)) => {
                            shared.fail(error);
                            return;
                        }
                        Err(_) => {}
                    }
                    if cancel.is_cancelled() {
                        return;
                    }
                    if Instant::now() >= deadline {
                        shared.fail(format!("Drive slot {head} did not become readable"));
                        return;
                    }
                    tokio::time::sleep(SLOT_ACK_RETRY).await;
                }
            }
            _ => {
                shared.fail(format!("Drive slot {head} holds an invalid frame"));
                return;
            }
        };

        read_credit.store(head, Ordering::SeqCst);
        let watermark = format!("{{\"m\":0,\"s\":{head},\"r\":0}}");
        let create_name = if watermark_created {
            None
        } else {
            Some(table.watermark_name.as_str()).filter(|name| !name.is_empty())
        };
        let written = tokio::select! {
            () = cancel.cancelled() => return,
            result = store.write_slot_file(&table.watermark, create_name, &watermark, None, true) => result,
        };
        match written {
            Ok(()) => watermark_created = true,
            Err(StorageError::Auth(error)) => {
                shared.fail(error);
                return;
            }
            Err(error) => {
                // A transient write error is retried on the next frame; keep reading.
                let _ = error;
            }
        }

        last_progress = Instant::now();
        tokio::select! {
            () = cancel.cancelled() => return,
            sent = sender.send(data) => if sent.is_err() { return; },
        }
        head += 1;
    }
}

async fn wait_read_delay(cancel: &Cancel, shared: &SlotReaderShared, params: &Params) {
    let delay = params.min_poll_interval.min(SLOT_READ_DELAY);
    tokio::select! {
        () = cancel.cancelled() => {}
        () = shared.wake.notified() => {}
        () = tokio::time::sleep(delay) => {}
    }
}

#[cfg(test)]
pub(crate) mod memory {
    use super::*;
    use std::collections::HashMap;

    #[derive(Debug, Default)]
    pub(crate) struct MemorySlots {
        pub slots: Mutex<HashMap<String, (String, Bytes)>>,
        pub next: Mutex<u64>,
        pub names: Mutex<HashMap<String, String>>,
        pub fail_set: Mutex<Option<String>>,
        pub sets: Mutex<Vec<(String, String, bool)>>,
    }

    #[async_trait]
    impl SlotStore for MemorySlots {
        async fn make_slot(&self, name: &str) -> Result<String, StorageError> {
            let mut next = self.next.lock().unwrap();
            *next += 1;
            let id = format!("id{next}");
            self.slots
                .lock()
                .unwrap()
                .insert(id.clone(), (String::new(), Bytes::new()));
            self.names
                .lock()
                .unwrap()
                .insert(id.clone(), name.to_owned());
            Ok(id)
        }
        async fn set_slot(
            &self,
            id: &str,
            description: &str,
            body: Option<Bytes>,
        ) -> Result<(), StorageError> {
            self.sets
                .lock()
                .unwrap()
                .push((id.to_owned(), description.to_owned(), body.is_some()));
            if self.fail_set.lock().unwrap().as_deref() == Some(id) {
                *self.fail_set.lock().unwrap() = None;
                return Err(StorageError::Failed("refused".to_owned()));
            }
            let mut slots = self.slots.lock().unwrap();
            let slot = slots
                .entry(id.to_owned())
                .or_insert_with(|| (String::new(), Bytes::new()));
            slot.0 = description.to_owned();
            if let Some(body) = body {
                slot.1 = body;
            }
            Ok(())
        }
        async fn read_description(&self, id: &str) -> Result<String, StorageError> {
            self.slots
                .lock()
                .unwrap()
                .get(id)
                .map(|slot| slot.0.clone())
                .ok_or(StorageError::NotFound)
        }
        async fn read_body(&self, id: &str) -> Result<Bytes, StorageError> {
            self.slots
                .lock()
                .unwrap()
                .get(id)
                .map(|slot| slot.1.clone())
                .ok_or(StorageError::NotFound)
        }
    }

    #[async_trait]
    impl SlotProtocolStore for MemorySlots {
        async fn allocate_ids(&self, count: usize) -> Result<Vec<String>, StorageError> {
            let mut next = self.next.lock().unwrap();
            let mut ids = Vec::with_capacity(count);
            for _ in 0..count {
                *next += 1;
                ids.push(format!("id{next}"));
            }
            Ok(ids)
        }
        async fn write_slot_file(
            &self,
            id: &str,
            create_name: Option<&str>,
            description: &str,
            body: Option<Bytes>,
            _reserved: bool,
        ) -> Result<(), StorageError> {
            if create_name.is_none() && !self.slots.lock().unwrap().contains_key(id) {
                return Err(StorageError::NotFound);
            }
            self.sets
                .lock()
                .unwrap()
                .push((id.to_owned(), description.to_owned(), body.is_some()));
            if self.fail_set.lock().unwrap().as_deref() == Some(id) {
                *self.fail_set.lock().unwrap() = None;
                return Err(StorageError::Failed("refused".to_owned()));
            }
            if let Some(name) = create_name {
                self.names
                    .lock()
                    .unwrap()
                    .insert(id.to_owned(), name.to_owned());
            }
            let mut slots = self.slots.lock().unwrap();
            let slot = slots
                .entry(id.to_owned())
                .or_insert_with(|| (String::new(), Bytes::new()));
            slot.0 = description.to_owned();
            if let Some(body) = body {
                slot.1 = body;
            }
            Ok(())
        }
        async fn read_slot_description(
            &self,
            id: &str,
            _reserved: bool,
        ) -> Result<String, StorageError> {
            self.read_description(id).await
        }
        async fn read_slot_body(&self, id: &str) -> Result<Bytes, StorageError> {
            self.read_body(id).await
        }
    }
}
