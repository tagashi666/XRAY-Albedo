use std::cmp;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{unpad_vision_block, VisionCommand, VisionError, VisionPadding};

const HEADER_LEN: usize = 5;
const USER_ID_LEN: usize = 16;
const MAX_CONTENT_LEN: usize = u16::MAX as usize;
const XRAY_BUFFER_SIZE: usize = 8192;
const XRAY_PADDING_OVERHEAD: usize = 21;
const MAX_BUFFER_CONTENT: usize = XRAY_BUFFER_SIZE - XRAY_PADDING_OVERHEAD;
const TLS_APPLICATION_DATA_START: [u8; 3] = [0x17, 0x03, 0x03];
const READ_CHUNK_LEN: usize = 8 * 1024;
const TLS_CLIENT_HANDSHAKE_START: [u8; 2] = [0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: [u8; 3] = [0x16, 0x03, 0x03];
const TLS_13_SUPPORTED_VERSIONS: [u8; 6] = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_HANDSHAKE_TYPE_SERVER_HELLO: u8 = 0x02;
const TLS_AES_128_CCM_8_SHA256: u16 = 0x1305;

/// Whether the bytes a stream has yet to return are a TCP socket's, unchanged.
///
/// A relay asks before each read. Once a stream answers [`RawRead::Socket`]
/// the relay may stop reading the stream and move the socket's bytes itself,
/// which on Linux it does in the kernel with `splice(2)`. The answer is
/// therefore a promise: nothing is buffered above the socket, and every later
/// read would have done nothing but hand the socket's bytes over.
#[cfg(target_os = "linux")]
pub enum RawRead<'a> {
    /// The stream decodes what it reads, and always will.
    Never,
    /// Bytes are still buffered above the socket, or the stream has not
    /// switched to it yet. Read once more, then ask again.
    NotYet,
    /// Everything left to read is still in this socket.
    Socket(&'a tokio::net::TcpStream),
}

pub trait VisionStreamIo: AsyncRead + AsyncWrite + Unpin {
    /// Notify the transport that direct mode can never engage on this stream,
    /// so any record-boundary read alignment kept for a lossless direct-mode
    /// unwrap can be dropped. Default: no-op.
    fn release_record_alignment(&mut self) {}

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// What [`poll_read_direct`](Self::poll_read_direct) reads from, when
    /// that is a bare TCP socket. Asking commits the stream to direct reads,
    /// as the first `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl VisionStreamIo for tokio::io::DuplexStream {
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

impl<T> VisionStreamIo for std::io::Cursor<T>
where
    std::io::Cursor<T>: AsyncRead + AsyncWrite + Unpin,
{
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

pub struct VisionStream<S> {
    inner: S,
    user_id: [u8; USER_ID_LEN],
    padding: VisionPadding,
    pending_write: BytesMut,
    pending_write_len: usize,
    pending_direct_write_mode: bool,
    pending_end_write_mode: bool,
    pending_raw: BytesMut,
    raw_read: BytesMut,
    decoded_read: BytesMut,
    inbound_user_id_seen: bool,
    padding_write_mode: bool,
    direct_write_mode: bool,
    padding_read_mode: bool,
    direct_read_mode: bool,
    inner_eof: bool,
    packets_to_filter: usize,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
    /// Bytes still to come of an inner TLS record begun in an earlier write;
    /// -1 means the stream is not currently inside a valid TLS record.
    record_remaining: i32,
    record_type: u8,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, user_id: [u8; USER_ID_LEN], seed: [u32; 4]) -> Self {
        Self {
            inner,
            user_id,
            padding: VisionPadding::new(user_id, seed),
            pending_write: BytesMut::new(),
            pending_write_len: 0,
            pending_direct_write_mode: false,
            pending_end_write_mode: false,
            pending_raw: BytesMut::new(),
            raw_read: BytesMut::new(),
            decoded_read: BytesMut::new(),
            inbound_user_id_seen: false,
            padding_write_mode: true,
            direct_write_mode: false,
            padding_read_mode: true,
            direct_read_mode: false,
            inner_eof: false,
            packets_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
            record_remaining: 0,
            record_type: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn queue_empty_padding_frame(&mut self) -> io::Result<()> {
        self.queue_padded_write(&[], VisionCommand::Continue, true)
    }

    fn fill_output(&mut self, output: &mut ReadBuf<'_>) -> bool {
        let len = cmp::min(output.remaining(), self.decoded_read.len());
        if len == 0 {
            return false;
        }

        output.put_slice(&self.decoded_read.split_to(len));
        true
    }

    fn queue_padded_write(
        &mut self,
        input: &[u8],
        command: VisionCommand,
        long_padding: bool,
    ) -> io::Result<()> {
        self.padding
            .pad_into_with_long_padding(input, command, long_padding, 0, &mut self.pending_write)
            .map_err(vision_to_io)
    }

    fn next_frame_len(&self) -> io::Result<Option<usize>> {
        let Some(offset) = self.next_frame_offset() else {
            return Ok(None);
        };

        if self.raw_read.len() < offset + HEADER_LEN {
            return Ok(None);
        }

        VisionCommand::try_from(self.raw_read[offset]).map_err(vision_to_io)?;
        let content_len =
            u16::from_be_bytes([self.raw_read[offset + 1], self.raw_read[offset + 2]]) as usize;
        let padding_len =
            u16::from_be_bytes([self.raw_read[offset + 3], self.raw_read[offset + 4]]) as usize;
        let frame_len = offset + HEADER_LEN + content_len + padding_len;

        if self.raw_read.len() < frame_len {
            return Ok(None);
        }

        Ok(Some(frame_len))
    }

    fn next_frame_offset(&self) -> Option<usize> {
        if self.raw_read.is_empty() {
            return None;
        }

        if self.inbound_user_id_seen {
            return Some(0);
        }

        if self.raw_read.len() < USER_ID_LEN {
            if self.user_id.starts_with(&self.raw_read) {
                return None;
            }

            return Some(0);
        }

        if self.raw_read[..USER_ID_LEN] == self.user_id {
            Some(USER_ID_LEN)
        } else {
            Some(0)
        }
    }

    fn filter_tls_packet(&mut self, packet: &[u8]) {
        if self.packets_to_filter == 0 || packet.is_empty() {
            return;
        }

        self.packets_to_filter -= 1;
        if packet.len() >= 6 {
            if packet[..TLS_SERVER_HANDSHAKE_START.len()] == TLS_SERVER_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_SERVER_HELLO
            {
                self.remaining_server_hello =
                    (i32::from(packet[3]) << 8 | i32::from(packet[4])) + HEADER_LEN as i32;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if packet.len() >= 79 && self.remaining_server_hello >= 79 {
                    let session_id_len = packet[43] as usize;
                    let cipher_offset = 43 + session_id_len + 1;
                    if packet.len() >= cipher_offset + 2 {
                        self.cipher =
                            u16::from_be_bytes([packet[cipher_offset], packet[cipher_offset + 1]]);
                    }
                }
            } else if packet[..TLS_CLIENT_HANDSHAKE_START.len()] == TLS_CLIENT_HANDSHAKE_START
                && packet[5] == TLS_HANDSHAKE_TYPE_CLIENT_HELLO
            {
                self.is_tls = true;
            }
        }

        if self.remaining_server_hello > 0 {
            let end = cmp::min(self.remaining_server_hello as usize, packet.len());
            self.remaining_server_hello -= packet.len() as i32;
            if packet[..end]
                .windows(TLS_13_SUPPORTED_VERSIONS.len())
                .any(|window| window == TLS_13_SUPPORTED_VERSIONS)
            {
                if self.cipher != 0 && self.cipher != TLS_AES_128_CCM_8_SHA256 {
                    self.enable_xtls = true;
                }
                self.packets_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.packets_to_filter = 0;
            }
        }
    }
}

impl<S> VisionStream<S>
where
    S: VisionStreamIo,
{
    fn decode_next_frame(&mut self) -> io::Result<bool> {
        let Some(frame_len) = self.next_frame_len()? else {
            return Ok(false);
        };

        let frame = self.raw_read.split_to(frame_len);
        let unpadded = unpad_vision_block(&frame, &self.user_id).map_err(vision_to_io)?;
        self.inbound_user_id_seen = true;
        let command = unpadded.command;
        self.filter_tls_packet(&unpadded.payload);
        self.decoded_read.extend_from_slice(&unpadded.payload);
        if matches!(command, VisionCommand::End | VisionCommand::Direct) {
            self.padding_read_mode = false;
            self.direct_read_mode = command == VisionCommand::Direct;
            self.decoded_read.extend_from_slice(&self.raw_read.split());
            if command == VisionCommand::End {
                // The peer will never switch this stream to direct mode; the
                // transport can stop aligning reads to TLS record boundaries.
                self.inner.release_record_alignment();
            }
        }

        Ok(true)
    }

    /// Whether the rest of the download is the carrier's socket: true once
    /// the peer sent `Direct` and everything decoded before it was read.
    #[cfg(target_os = "linux")]
    pub fn raw_read(&mut self) -> RawRead<'_> {
        if !self.decoded_read.is_empty() {
            return RawRead::NotYet;
        }
        if self.direct_read_mode {
            return self.inner.raw_read_direct();
        }
        if self.padding_read_mode {
            RawRead::NotYet
        } else {
            // `End`: the carrier's own session keeps decoding to the last byte.
            RawRead::Never
        }
    }

    fn poll_drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let written =
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending_write))?;
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write vision frame",
                )));
            }

            self.pending_write.advance(written);
        }

        if self.pending_direct_write_mode {
            std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.padding_write_mode = false;
            self.direct_write_mode = true;
            self.pending_direct_write_mode = false;
        } else if self.pending_end_write_mode {
            self.padding_write_mode = false;
            self.pending_end_write_mode = false;
        }

        while !self.pending_raw.is_empty() {
            let written = if self.direct_write_mode {
                std::task::ready!(
                    Pin::new(&mut self.inner).poll_write_direct(cx, &self.pending_raw)
                )?
            } else {
                std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, &self.pending_raw))?
            };
            if written == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write vision trailing bytes",
                )));
            }
            self.pending_raw.advance(written);
        }

        Poll::Ready(Ok(()))
    }
}

impl<S> AsyncRead for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.fill_output(output) || output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.direct_read_mode {
            return Pin::new(&mut this.inner).poll_read_direct(cx, output);
        }
        if !this.padding_read_mode {
            return Pin::new(&mut this.inner).poll_read(cx, output);
        }

        loop {
            if this.decode_next_frame()? {
                if this.fill_output(output) || output.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if this.direct_read_mode {
                    return Pin::new(&mut this.inner).poll_read_direct(cx, output);
                }
                if !this.padding_read_mode {
                    return Pin::new(&mut this.inner).poll_read(cx, output);
                }
                continue;
            }

            if this.inner_eof {
                return Poll::Ready(Ok(()));
            }

            let mut bytes = [0; READ_CHUNK_LEN];
            let mut read_buf = ReadBuf::new(&mut bytes);
            match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let filled = read_buf.filled();
                    if filled.is_empty() {
                        this.inner_eof = true;
                        if this.raw_read.is_empty() {
                            return Poll::Ready(Ok(()));
                        }

                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete vision frame",
                        )));
                    }

                    this.raw_read.extend_from_slice(filled);
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S> AsyncWrite for VisionStream<S>
where
    S: VisionStreamIo,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if !this.pending_write.is_empty()
            || this.pending_direct_write_mode
            || this.pending_end_write_mode
            || !this.pending_raw.is_empty()
        {
            std::task::ready!(this.poll_drain_pending(cx))?;
        }

        if this.pending_write_len != 0 {
            let accepted_len = this.pending_write_len;
            this.pending_write_len = 0;
            return Poll::Ready(Ok(accepted_len));
        }

        if this.direct_write_mode {
            return Pin::new(&mut this.inner).poll_write_direct(cx, input);
        }
        if !this.padding_write_mode {
            return Pin::new(&mut this.inner).poll_write(cx, input);
        }

        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let accepted_len = cmp::min(input.len(), MAX_CONTENT_LEN);
        let input = &input[..accepted_len];
        this.filter_tls_packet(input);
        let (end, remaining, record_type) =
            tls_record_end(input, this.record_remaining.max(0), this.record_type);
        this.record_remaining = remaining;
        this.record_type = record_type;
        let boundary = usize::try_from(end).unwrap_or(0).min(input.len());
        if this.is_tls && end > 0 {
            let (command, direct_after, end_after) = if this.enable_xtls {
                (VisionCommand::Direct, true, false)
            } else {
                (VisionCommand::End, false, true)
            };
            let segments = reshape_vision_segments(&input[..boundary]);
            for (index, segment) in segments.iter().enumerate() {
                this.queue_padded_write(
                    segment,
                    if index + 1 == segments.len() {
                        command
                    } else {
                        VisionCommand::Continue
                    },
                    true,
                )?;
            }
            this.pending_direct_write_mode = direct_after;
            this.pending_end_write_mode = end_after;
            if boundary < input.len() {
                this.pending_raw.extend_from_slice(&input[boundary..]);
            }
        } else if !this.is_tls12_or_above && this.packets_to_filter <= 1 {
            this.queue_padded_write(input, VisionCommand::End, this.is_tls)?;
            this.pending_end_write_mode = true;
        } else {
            for segment in reshape_vision_segments(input) {
                this.queue_padded_write(segment, VisionCommand::Continue, this.is_tls)?;
            }
        }
        this.pending_write_len = accepted_len;

        std::task::ready!(this.poll_drain_pending(cx))?;

        let accepted_len = this.pending_write_len;
        this.pending_write_len = 0;
        Poll::Ready(Ok(accepted_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_flush_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_flush(cx)
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        std::task::ready!(this.poll_drain_pending(cx))?;
        if this.direct_write_mode {
            Pin::new(&mut this.inner).poll_shutdown_direct(cx)
        } else {
            Pin::new(&mut this.inner).poll_shutdown(cx)
        }
    }
}

fn vision_to_io(error: VisionError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// Mirrors Xray-core's `ReshapeMultiBuffer`: buffers are 8 KiB chunks and a
/// chunk reaching `buf.Size-21` is split at the last TLS application-data
/// header inside 21..=8171, or at 4096 when there is none.
fn reshape_vision_segments(input: &[u8]) -> Vec<&[u8]> {
    let mut segments = Vec::new();
    for chunk in input.chunks(XRAY_BUFFER_SIZE) {
        if chunk.len() >= MAX_BUFFER_CONTENT {
            let index = chunk
                .windows(TLS_APPLICATION_DATA_START.len())
                .rposition(|window| window == TLS_APPLICATION_DATA_START)
                .filter(|index| (XRAY_PADDING_OVERHEAD..=MAX_BUFFER_CONTENT).contains(index))
                .unwrap_or(XRAY_BUFFER_SIZE / 2);
            if index > 0 && index < chunk.len() {
                segments.push(&chunk[..index]);
                segments.push(&chunk[index..]);
                continue;
            }
        }
        segments.push(chunk);
    }
    segments
}

/// Walks a write as inner TLS records, as Xray-core v26.12.22's
/// `tlsRecordEnd` does. `skip` bytes finish a record of `record_type` from an
/// earlier write. Returns the end of the last complete application-data
/// record in this write (`0` for none or a handshake-containing write), how
/// many bytes of the last record are still to come (`-1` if not TLS records or
/// a partial record header), and the type of the last record begun.
fn tls_record_end(input: &[u8], skip: i32, mut record_type: u8) -> (i32, i32, u8) {
    let mut end = 0_i32;
    let mut handshake = skip > 0 && record_type == 0x16;
    let mut index = usize::try_from(skip.max(0)).unwrap_or(0);
    if skip > 0 && record_type == 0x17 && index <= input.len() {
        end = skip;
    }
    while index + HEADER_LEN <= input.len() {
        record_type = input[index];
        if !(0x14..=0x17).contains(&record_type) || input[index + 1] != 0x03 {
            return (0, -1, 0);
        }
        handshake = handshake || record_type == 0x16;
        let next = index
            + HEADER_LEN
            + ((usize::from(input[index + 3]) << 8) | usize::from(input[index + 4]));
        if record_type == 0x17 && next <= input.len() {
            end = next as i32;
        }
        index = next;
    }
    if handshake {
        end = 0;
    }
    if index < input.len() {
        return (end, -1, 0);
    }
    (end, (index - input.len()) as i32, record_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const USER_ID: [u8; USER_ID_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    #[tokio::test]
    async fn reads_raw_bytes_after_direct_block() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let direct = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::Direct, 0)
            .unwrap();
        let mut stream = VisionStream::new(
            std::io::Cursor::new([direct.to_vec(), b"raw".to_vec()].concat()),
            USER_ID,
            [0, 0, 0, 0],
        );
        let mut output = Vec::new();

        stream.read_to_end(&mut output).await.unwrap();

        assert_eq!(output, b"paddedraw");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_read_waits_for_decoded_bytes_and_never_follows_end() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let end = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::End, 0)
            .unwrap();
        let mut stream =
            VisionStream::new(std::io::Cursor::new(end.to_vec()), USER_ID, [0, 0, 0, 0]);
        let mut output = [0; 3];

        // Still padding: the peer may yet send `Direct`.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output).await.unwrap();
        // `End` arrived, but half of its payload is still to be read.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output).await.unwrap();
        assert!(matches!(stream.raw_read(), RawRead::Never));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn raw_read_after_direct_is_the_carriers_answer() {
        let mut padding = VisionPadding::new(USER_ID, [0, 0, 0, 0]);
        let direct = padding
            .pad(BytesMut::from(&b"padded"[..]), VisionCommand::Direct, 0)
            .unwrap();
        let mut stream = VisionStream::new(
            std::io::Cursor::new([direct.to_vec(), b"raw".to_vec()].concat()),
            USER_ID,
            [0, 0, 0, 0],
        );
        let mut output = [0; 9];

        stream.read_exact(&mut output[..6]).await.unwrap();
        // "raw" followed the block into the stream's own buffer.
        assert!(matches!(stream.raw_read(), RawRead::NotYet));
        stream.read_exact(&mut output[6..]).await.unwrap();
        assert_eq!(&output, b"paddedraw");
        // A cursor is no socket, and says so as any carrier does by default.
        assert!(matches!(stream.raw_read(), RawRead::Never));
    }

    fn tls_record(typ: u8, body_len: usize) -> Vec<u8> {
        let mut record = vec![0u8; HEADER_LEN + body_len];
        record[0] = typ;
        record[1] = 3;
        record[2] = 3;
        record[3] = (body_len >> 8) as u8;
        record[4] = body_len as u8;
        for (index, byte) in record[HEADER_LEN..].iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        record
    }

    fn join(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    #[test]
    fn tls_record_end_matches_upstream_cases() {
        let handshake = tls_record(0x16, 100);
        let application = tls_record(0x17, 100);
        let cases = vec![
            (
                "aligned",
                join(&[&application, &application]),
                0,
                0,
                (210, 0, 0x17),
            ),
            (
                "cut",
                join(&[&application, &application[..50]]),
                0,
                0,
                (105, 55, 0x17),
            ),
            (
                "carried data",
                join(&[&application[60..], &application]),
                45,
                0x17,
                (150, 0, 0x17),
            ),
            (
                "carried data, cut",
                join(&[&application[60..], &application[..50]]),
                45,
                0x17,
                (45, 55, 0x17),
            ),
            (
                "carried handshake",
                join(&[&handshake[60..], &application]),
                45,
                0x16,
                (0, 0, 0x17),
            ),
            (
                "inside a record",
                application[..50].to_vec(),
                80,
                0x17,
                (0, 30, 0x17),
            ),
            (
                "handshake",
                join(&[&handshake, &application]),
                0,
                0,
                (0, 0, 0x17),
            ),
            (
                "cut header",
                join(&[&application, &application[..3]]),
                0,
                0,
                (105, -1, 0),
            ),
            (
                "not tls",
                b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                0,
                0,
                (0, -1, 0),
            ),
        ];
        for (name, data, skip, record_type, expected) in cases {
            assert_eq!(tls_record_end(&data, skip, record_type), expected, "{name}");
        }
    }

    #[derive(Default)]
    struct RecordingIo {
        normal: Vec<u8>,
        direct: Vec<u8>,
    }

    impl AsyncRead for RecordingIo {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for RecordingIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.normal.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl VisionStreamIo for RecordingIo {
        fn poll_read_direct(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _output: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_write_direct(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.direct.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }
    }

    fn unpad_all_frames(
        mut bytes: &[u8],
        user_id: &[u8; USER_ID_LEN],
    ) -> (Vec<u8>, Vec<VisionCommand>) {
        let mut payload = Vec::new();
        let mut commands = Vec::new();
        let mut first = true;
        while !bytes.is_empty() {
            if first {
                assert!(bytes.len() >= USER_ID_LEN);
                assert_eq!(&bytes[..USER_ID_LEN], user_id);
                bytes = &bytes[USER_ID_LEN..];
                first = false;
            }
            assert!(bytes.len() >= HEADER_LEN);
            let command = VisionCommand::try_from(bytes[0]).unwrap();
            let content_len = u16::from_be_bytes([bytes[1], bytes[2]]) as usize;
            let padding_len = u16::from_be_bytes([bytes[3], bytes[4]]) as usize;
            let total = HEADER_LEN + content_len + padding_len;
            assert!(bytes.len() >= total);
            commands.push(command);
            payload.extend_from_slice(&bytes[HEADER_LEN..HEADER_LEN + content_len]);
            assert!(bytes[HEADER_LEN + content_len..total]
                .iter()
                .all(|byte| *byte == 0));
            bytes = &bytes[total..];
        }
        (payload, commands)
    }

    #[tokio::test]
    async fn vision_writer_switches_on_back_to_back_records_at_their_boundaries() {
        let mut upload = join(&[&tls_record(0x14, 1), &tls_record(0x17, 53)]);
        let mut download = tls_record(0x16, 1679);
        for _ in 0..8 {
            upload.extend_from_slice(&tls_record(0x17, 16401));
            download.extend_from_slice(&tls_record(0x17, 16401));
        }
        let cases: Vec<(&str, Vec<u8>, Vec<usize>, usize)> = vec![
            (
                "upload, first batch ends on the boundary",
                upload.clone(),
                vec![64],
                64,
            ),
            ("upload, 8 KiB first batch", upload.clone(), vec![8192], 64),
            (
                "upload, boundary inside a short batch",
                upload,
                vec![100],
                64,
            ),
            (
                "download, records cut by every batch",
                download.clone(),
                vec![1684, 8192, 16384],
                1684 + 16406,
            ),
            (
                "download, 64 KiB batches",
                download,
                vec![1684],
                1684 + 3 * 16406,
            ),
        ];
        for (name, stream_data, batches, want_padded) in cases {
            let mut stream = VisionStream::new(RecordingIo::default(), USER_ID, [0, 0, 0, 0]);
            stream.is_tls = true;
            stream.is_tls12_or_above = true;
            stream.enable_xtls = true;
            stream.packets_to_filter = 0;
            let mut offset = 0usize;
            let mut batch_index = 0usize;
            while offset < stream_data.len() {
                let batch = batches
                    .get(batch_index)
                    .copied()
                    .unwrap_or(65536)
                    .min(stream_data.len() - offset);
                stream
                    .write_all(&stream_data[offset..offset + batch])
                    .await
                    .unwrap();
                offset += batch;
                batch_index += 1;
            }
            stream.flush().await.unwrap();
            let io = stream.into_inner();
            let (padded, commands) = unpad_all_frames(&io.normal, &USER_ID);
            assert_eq!(commands.last(), Some(&VisionCommand::Direct), "{name}");
            assert_eq!(padded.len(), want_padded, "{name}");
            assert_eq!(join(&[&padded, &io.direct]), stream_data, "{name}");
        }
    }
}
