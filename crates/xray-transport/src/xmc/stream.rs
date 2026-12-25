//! The carrier after the login: the proxied bytes in Minecraft
//! configuration-state custom payload packets, as Xray-core v26.12.22's
//! client `tickStream` carries them. Every byte passes through it, so
//! Vision's direct mode reads and writes it too.
use super::{
    cfb8::Cfb8,
    proto::{
        decode_body, decode_varint, frame_length, invalid, string, varint, Conn, Fields,
        MAX_COMPRESSED_PACKET, MAX_DATA, MAX_UNCOMPRESSED_BODY, READ_CHUNK,
    },
};
use crate::{BoxedTransportStream, TransportStream};
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::sync::Notify;

const CLIENTBOUND_CUSTOM_PAYLOAD: i32 = 0x01;
pub(crate) const SERVERBOUND_CUSTOM_PAYLOAD_ID: i32 = 0x02;
const CLIENTBOUND_COOKIE_REQUEST: i32 = 0x00;
const SERVERBOUND_COOKIE_RESPONSE: i32 = 0x01;
const CLIENTBOUND_DISCONNECT: i32 = 0x02;
const KEEP_ALIVE: i32 = 0x04;
const CLIENTBOUND_PING: i32 = 0x05;
const SERVERBOUND_PONG: i32 = 0x05;
const DEFAULT_DATA_CHANNEL: &str = "xmc:data";
const DEFAULT_PADDING_CHANNEL: &str = "xmc:pad";
const MAX_PAYLOAD: usize = 24 * 1024;
const MAX_UNSENT_ANSWERS: usize = 64 * 1024;
const TICK_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);
const MAX_QUEUED_DATA: usize = 4 * 1024 * 1024;

enum WriterMessage {
    Data(Vec<u8>),
    Answer(Vec<u8>),
    Flush(u64),
    Shutdown(u64),
}

#[derive(Default)]
struct WriterQueue {
    messages: VecDeque<WriterMessage>,
    queued_data: usize,
    queued_answers: usize,
    error: Option<String>,
    next_id: u64,
    flushed: u64,
    shutdown_done: bool,
    writer_waker: Option<Waker>,
    flush_wakers: Vec<Waker>,
    read_waker: Option<Waker>,
}

struct WriterContext {
    compression: bool,
    data_channel: String,
    padding_channel: String,
    cipher: Cfb8,
    queue: Arc<Mutex<WriterQueue>>,
    notify: Arc<Notify>,
}

impl WriterContext {
    fn fail(&mut self, message: String) {
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.error = Some(message);
        queue.shutdown_done = true;
        if let Some(waker) = queue.writer_waker.take() {
            waker.wake();
        }
        for waker in queue.flush_wakers.drain(..) {
            waker.wake();
        }
        if let Some(waker) = queue.read_waker.take() {
            waker.wake();
        }
    }

    async fn flush_pending(
        &mut self,
        write: &mut WriteHalf<BoxedTransportStream>,
        pending: &mut Vec<u8>,
        include_padding: bool,
        sequence: Option<u64>,
        shutdown: bool,
    ) -> io::Result<()> {
        let drained = pending.len();
        let mut batch = Vec::new();
        for chunk in pending.chunks(MAX_PAYLOAD) {
            let channel = &self.data_channel;
            let frame =
                XmcStream::encode_frame(self.compression, SERVERBOUND_CUSTOM_PAYLOAD_ID, |out| {
                    string(out, channel);
                    out.extend_from_slice(chunk);
                })?;
            batch.extend_from_slice(&frame);
        }
        pending.clear();
        if include_padding {
            let frame =
                XmcStream::encode_frame(self.compression, SERVERBOUND_CUSTOM_PAYLOAD_ID, |out| {
                    string(out, &self.padding_channel);
                    out.push(0);
                })?;
            batch.extend_from_slice(&frame);
        }
        if !batch.is_empty() {
            self.cipher.apply(&mut batch);
            write.write_all(&batch).await?;
        }
        if shutdown {
            write.flush().await?;
            write.shutdown().await?;
        }
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.queued_data = queue.queued_data.saturating_sub(drained);
        if let Some(seq) = sequence {
            queue.flushed = seq;
        }
        if shutdown {
            queue.shutdown_done = true;
        }
        if let Some(waker) = queue.writer_waker.take() {
            waker.wake();
        }
        for waker in queue.flush_wakers.drain(..) {
            waker.wake();
        }
        Ok(())
    }

    async fn run(mut self, mut write: WriteHalf<BoxedTransportStream>) {
        let mut pending = Vec::new();
        let mut tick = Box::pin(tokio::time::sleep(TICK_INTERVAL));
        loop {
            tokio::select! {
                _ = tick.as_mut() => {
                    if let Err(error) = self.flush_pending(&mut write, &mut pending, true, None, false).await {
                        self.fail(format!("write minecraft tick: {error}"));
                        return;
                    }
                    tick = Box::pin(tokio::time::sleep(TICK_INTERVAL));
                }
                _ = self.notify.notified() => {
                    loop {
                        let messages: Vec<WriterMessage> = {
                            let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                            queue.messages.drain(..).collect()
                        };
                        if messages.is_empty() {
                            break;
                        }
                        for message in messages {
                            match message {
                                WriterMessage::Data(data) => pending.extend_from_slice(&data),
                                WriterMessage::Answer(frame) => {
                                    let mut answer = frame;
                                    // Answers go out immediately, after any data queued before them.
                                    let drained = pending.len();
                                    if drained > 0 {
                                        let mut batch = Vec::new();
                                        for chunk in pending.chunks(MAX_PAYLOAD) {
                                            if let Ok(part) = XmcStream::encode_frame(
                                                self.compression,
                                                SERVERBOUND_CUSTOM_PAYLOAD_ID,
                                                |out| {
                                                    string(out, &self.data_channel);
                                                    out.extend_from_slice(chunk);
                                                },
                                            ) {
                                                batch.extend_from_slice(&part);
                                            }
                                        }
                                        pending.clear();
                                        batch.append(&mut answer);
                                        self.cipher.apply(&mut batch);
                                        if let Err(error) = write.write_all(&batch).await {
                                            self.fail(format!("write minecraft answer: {error}"));
                                            return;
                                        }
                                        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                                        queue.queued_data = queue.queued_data.saturating_sub(drained);
                                        if let Some(waker) = queue.writer_waker.take() {
                                            waker.wake();
                                        }
                                    } else {
                                        self.cipher.apply(&mut answer);
                                        if let Err(error) = write.write_all(&answer).await {
                                            self.fail(format!("write minecraft answer: {error}"));
                                            return;
                                        }
                                    }
                                    let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                                    queue.queued_answers = queue.queued_answers.saturating_sub(answer.len());
                                    if let Some(waker) = queue.read_waker.take() {
                                        waker.wake();
                                    }
                                }
                                WriterMessage::Flush(seq) => {
                                    if let Err(error) = self.flush_pending(&mut write, &mut pending, false, Some(seq), false).await {
                                        self.fail(format!("flush minecraft stream: {error}"));
                                        return;
                                    }
                                }
                                WriterMessage::Shutdown(seq) => {
                                    if let Err(error) = self.flush_pending(&mut write, &mut pending, false, Some(seq), true).await {
                                        self.fail(format!("shutdown minecraft stream: {error}"));
                                        return;
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub struct XmcStream {
    inner: ReadHalf<BoxedTransportStream>,
    read_cipher: Cfb8,
    data_channel: String,
    padding_channel: String,
    compression: bool,
    raw: Vec<u8>,
    parsed: usize,
    pending: Vec<u8>,
    consumed: usize,
    scratch: Box<[u8]>,
    eof: bool,
    queue: Arc<Mutex<WriterQueue>>,
    notify: Arc<Notify>,
    writer: tokio::task::JoinHandle<()>,
    flush_target: Option<u64>,
    shutdown_target: Option<u64>,
}

impl Drop for XmcStream {
    fn drop(&mut self) {
        self.writer.abort();
    }
}

impl XmcStream {
    #[allow(dead_code)]
    pub(crate) fn new(conn: Conn<BoxedTransportStream>) -> io::Result<Self> {
        Self::new_configured(conn, DEFAULT_DATA_CHANNEL, DEFAULT_PADDING_CHANNEL)
    }

    pub(crate) fn new_configured(
        conn: Conn<BoxedTransportStream>,
        data_channel: &str,
        padding_channel: &str,
    ) -> io::Result<Self> {
        let compression = conn.compression();
        let (inner, raw, read_cipher, write_cipher) = conn.into_parts();
        let (Some(read_cipher), Some(write_cipher)) = (read_cipher, write_cipher) else {
            return Err(invalid("xmc login left no cipher"));
        };
        let (read_half, write_half) = tokio::io::split(inner);
        let queue = Arc::new(Mutex::new(WriterQueue::default()));
        let notify = Arc::new(Notify::new());
        let context = WriterContext {
            compression,
            data_channel: data_channel.to_owned(),
            padding_channel: padding_channel.to_owned(),
            cipher: write_cipher,
            queue: Arc::clone(&queue),
            notify: Arc::clone(&notify),
        };
        let writer = tokio::spawn(context.run(write_half));
        Ok(Self {
            inner: read_half,
            read_cipher,
            data_channel: data_channel.to_owned(),
            padding_channel: padding_channel.to_owned(),
            compression,
            raw,
            parsed: 0,
            pending: Vec::new(),
            consumed: 0,
            scratch: vec![0; READ_CHUNK].into_boxed_slice(),
            eof: false,
            queue,
            notify,
            writer,
            flush_target: None,
            shutdown_target: None,
        })
    }

    fn queue_error(&self) -> io::Result<()> {
        let queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        match &queue.error {
            Some(error) => Err(io::Error::new(io::ErrorKind::BrokenPipe, error.clone())),
            None => Ok(()),
        }
    }

    fn encode_frame(
        compression: bool,
        id: i32,
        write_data: impl FnOnce(&mut Vec<u8>),
    ) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        varint(&mut body, id);
        let data_start = body.len();
        write_data(&mut body);
        let data_length = body.len() - data_start;
        if data_length > MAX_DATA {
            return Err(invalid(format!("write packet: bad length: {data_length}")));
        }
        let mut frame = Vec::with_capacity(body.len() + 6);
        if compression {
            let packet_length = body
                .len()
                .checked_add(1)
                .filter(|length| *length <= MAX_COMPRESSED_PACKET)
                .ok_or_else(|| invalid("write compressed packet: bad length"))?;
            varint(&mut frame, packet_length as i32);
            frame.push(0);
        } else {
            let body_length =
                i32::try_from(body.len()).map_err(|_| invalid("write packet: bad length"))?;
            varint(&mut frame, body_length);
        }
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    fn append_answer(&mut self, id: i32, write_data: impl FnOnce(&mut Vec<u8>)) -> io::Result<()> {
        let frame = Self::encode_frame(self.compression, id, write_data)?;
        let mut queue = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        queue.queued_answers += frame.len();
        queue.messages.push_back(WriterMessage::Answer(frame));
        drop(queue);
        self.notify.notify_one();
        Ok(())
    }

    /// Takes the next whole frame from `raw`: a payload goes to `pending`, a
    /// keep-alive, ping or cookie request is answered, a disconnect ends the
    /// read and anything else is skipped, as Xray's client does.
    fn take_frame(&mut self) -> io::Result<bool> {
        let available = &self.raw[self.parsed..];
        if self.compression {
            let Some((packet_length, used)) = decode_varint(available)? else {
                return Ok(false);
            };
            if packet_length < 1 || packet_length as usize > MAX_COMPRESSED_PACKET {
                return Err(invalid(format!(
                    "read compressed packet: bad length: {packet_length}"
                )));
            }
            let frame_end = used + packet_length as usize;
            if available.len() < frame_end {
                return Ok(false);
            }
            let payload = &available[used..frame_end];
            self.parsed += frame_end;
            let (data_length, data_used) = decode_varint(payload)?
                .ok_or_else(|| invalid("read compressed data length: short"))?;
            if data_length < 0 || data_length as usize > MAX_UNCOMPRESSED_BODY {
                return Err(invalid(format!(
                    "read compressed packet: bad uncompressed length: {data_length}"
                )));
            }
            let body = if data_length > 0 {
                let mut decoder = flate2::read::ZlibDecoder::new(&payload[data_used..]);
                let mut out = vec![0u8; data_length as usize];
                use std::io::Read;
                decoder
                    .read_exact(&mut out)
                    .map_err(|error| invalid(format!("decompress packet: {error}")))?;
                out
            } else {
                payload[data_used..].to_vec()
            };
            if body.is_empty() {
                return Err(invalid("read compressed packet: empty body"));
            }
            let (id, data) = decode_body(&body)?;
            return self.handle_packet(id, data);
        }
        let Some((length, header)) = frame_length(available)? else {
            return Ok(false);
        };
        if available.len() < header + length {
            return Ok(false);
        }
        let body = &available[header..header + length];
        self.parsed += header + length;
        let (id, data) = decode_body(body)?;
        let data = data.to_vec();
        self.handle_packet(id, &data)
    }

    fn handle_packet(&mut self, id: i32, data: &[u8]) -> io::Result<bool> {
        match id {
            CLIENTBOUND_CUSTOM_PAYLOAD => {
                let mut fields = Fields(data);
                let channel = fields.string()?;
                if channel == self.data_channel.as_bytes() {
                    self.pending.clear();
                    self.pending.extend_from_slice(fields.rest());
                    self.consumed = 0;
                } else if channel != self.padding_channel.as_bytes() {
                    // Server chatter on a channel the tunnel does not use.
                }
            }
            KEEP_ALIVE => {
                let id = Fields(data).long()?;
                self.append_answer(KEEP_ALIVE, |out| {
                    out.extend_from_slice(&id.to_be_bytes());
                })?;
            }
            CLIENTBOUND_PING => {
                let id = Fields(data).int()?;
                self.append_answer(SERVERBOUND_PONG, |out| {
                    out.extend_from_slice(&id.to_be_bytes());
                })?;
            }
            CLIENTBOUND_COOKIE_REQUEST => {
                let key = Fields(data).string()?.to_vec();
                self.append_answer(SERVERBOUND_COOKIE_RESPONSE, |out| {
                    string(out, &String::from_utf8_lossy(&key));
                    out.push(0);
                })?;
            }
            CLIENTBOUND_DISCONNECT => {
                let reason = match Fields(data).string() {
                    Ok(reason) => String::from_utf8_lossy(reason).into_owned(),
                    Err(_) => "invalid reason".to_owned(),
                };
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("minecraft disconnected: {reason}"),
                ));
            }
            _ => {}
        }
        Ok(true)
    }
}

impl AsyncRead for XmcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            this.queue_error()?;
            {
                let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
                if queue.queued_answers > MAX_UNSENT_ANSWERS {
                    queue.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            if this.consumed < this.pending.len() {
                let n = buf.remaining().min(this.pending.len() - this.consumed);
                buf.put_slice(&this.pending[this.consumed..this.consumed + n]);
                this.consumed += n;
                return Poll::Ready(Ok(()));
            }
            if this.take_frame()? {
                continue;
            }
            if this.eof {
                if this.parsed < this.raw.len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "read minecraft packet stream: truncated packet",
                    )));
                }
                return Poll::Ready(Ok(()));
            }
            this.raw.drain(..this.parsed);
            this.parsed = 0;
            let mut read = ReadBuf::new(&mut this.scratch);
            let polled = Pin::new(&mut this.inner).poll_read(cx, &mut read);
            match polled {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            let filled = read.filled().len();
            if filled == 0 {
                this.eof = true;
                continue;
            }
            let start = this.raw.len();
            this.raw.extend_from_slice(&this.scratch[..filled]);
            this.read_cipher.apply(&mut this.raw[start..]);
        }
    }
}

impl AsyncWrite for XmcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.queue_error()?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
        if queue.queued_data >= MAX_QUEUED_DATA {
            queue.writer_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let accepted = buf.len().min(MAX_QUEUED_DATA - queue.queued_data);
        queue
            .messages
            .push_back(WriterMessage::Data(buf[..accepted].to_vec()));
        queue.queued_data += accepted;
        drop(queue);
        this.notify.notify_one();
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_error()?;
        let target = match this.flush_target {
            Some(target) => target,
            None => {
                let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
                queue.next_id += 1;
                let target = queue.next_id;
                queue.messages.push_back(WriterMessage::Flush(target));
                this.flush_target = Some(target);
                drop(queue);
                this.notify.notify_one();
                target
            }
        };
        let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(error) = &queue.error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                error.clone(),
            )));
        }
        if queue.flushed >= target {
            this.flush_target = None;
            Poll::Ready(Ok(()))
        } else {
            queue.flush_wakers.push(cx.waker().clone());
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_error()?;
        let target = match this.shutdown_target {
            Some(target) => target,
            None => {
                let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
                queue.next_id += 1;
                let target = queue.next_id;
                queue.messages.push_back(WriterMessage::Shutdown(target));
                this.shutdown_target = Some(target);
                drop(queue);
                this.notify.notify_one();
                target
            }
        };
        let mut queue = this.queue.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(error) = &queue.error {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                error.clone(),
            )));
        }
        if queue.shutdown_done && queue.flushed >= target {
            Poll::Ready(Ok(()))
        } else {
            queue.flush_wakers.push(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl TransportStream for XmcStream {
    fn release_record_alignment(&mut self) {}

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

#[cfg(test)]
mod tests;
