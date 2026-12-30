use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes};
use quinn::{RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, TryAcquireError};
use tokio::time::timeout;
use xray_proxy::hysteria::{
    decode_tcp_response, encode_tcp_request, TcpRequest, WireError, MAX_MESSAGE_LENGTH,
    MAX_PADDING_LENGTH,
};
use xray_routing::{Network, Target};

use super::client::{random_padding, Shared};
use super::{HysteriaClient, HysteriaError};
use crate::stream::QUIC_SEND_WINDOW_SAMPLE_BYTES;
use crate::TransportStream;

const RESPONSE_HEADER_LIMIT: usize = 1 + 8 + MAX_MESSAGE_LENGTH + 8 + MAX_PADDING_LENGTH;

struct PendingStream {
    streams: Option<(SendStream, RecvStream)>,
}
impl Drop for PendingStream {
    fn drop(&mut self) {
        if let Some((send, recv)) = &mut self.streams {
            let _ = send.reset(VarInt::from_u32(0));
            let _ = recv.stop(VarInt::from_u32(0));
        }
    }
}

pub struct HysteriaTcpStream {
    send: SendStream,
    recv: RecvStream,
    prefix: Bytes,
    send_finished: bool,
    bytes_since_window_sample: usize,
    restricted_upload: bool,
    uploaded: usize,
    downloaded: usize,
    first_download: Option<Instant>,
    receive_grant: usize,
    _connection: Arc<Shared>,
    _slot: OwnedSemaphorePermit,
    _lease: Option<Arc<dyn Send + Sync>>,
}

impl HysteriaClient {
    pub async fn open_tcp(&self, target: &Target) -> Result<HysteriaTcpStream, HysteriaError> {
        let address = super::address(target, Network::Tcp)?;
        if !self.is_live() {
            return Err(HysteriaError::Closed);
        }
        let slot = Arc::clone(&self.shared.tcp_slots)
            .try_acquire_owned()
            .map_err(|error| match error {
                TryAcquireError::Closed => HysteriaError::Closed,
                TryAcquireError::NoPermits => HysteriaError::SessionLimit,
            })?;
        self.shared.admit_tcp()?;
        timeout(self.shared.limits.operation_timeout, async {
            let streams = self
                .shared
                .connection()?
                .open_bi()
                .await
                .map_err(|_| HysteriaError::Stream)?;
            let mut pending = PendingStream {
                streams: Some(streams),
            };
            let (send, recv) = pending.streams.as_mut().expect("opened stream");
            let padding = random_padding(64, 512);
            let request = encode_tcp_request(&TcpRequest {
                address: &address,
                padding: padding.as_bytes(),
            })
            .map_err(|_| HysteriaError::Target)?;
            let mut remaining = request.as_slice();
            while !remaining.is_empty() {
                let count =
                    std::future::poll_fn(|cx| poll_send(send, &self.shared, cx, remaining, true))
                        .await
                        .map_err(|_| HysteriaError::Stream)?;
                if count == 0 {
                    return Err(HysteriaError::Stream);
                }
                remaining = &remaining[count..];
            }
            let mut received = Vec::new();
            let consumed = loop {
                match decode_tcp_response(&received) {
                    Ok((response, consumed)) => {
                        if response.status != 0 {
                            return Err(HysteriaError::TcpRejected);
                        }
                        break consumed;
                    }
                    Err(WireError::Incomplete) => {}
                    Err(_) => return Err(HysteriaError::TcpResponse),
                }
                if received.len() >= RESPONSE_HEADER_LIMIT {
                    return Err(HysteriaError::TcpResponse);
                }
                let mut chunk = [0u8; 1024];
                let count = AsyncReadExt::read(recv, &mut chunk)
                    .await
                    .map_err(|_| HysteriaError::Stream)?;
                if count == 0 {
                    return Err(HysteriaError::TcpResponse);
                }
                received.extend_from_slice(&chunk[..count]);
            };
            let prefix = Bytes::copy_from_slice(&received[consumed..]);
            let (send, recv) = pending.streams.take().expect("opened stream");
            Ok(HysteriaTcpStream {
                send,
                recv,
                prefix,
                send_finished: false,
                bytes_since_window_sample: 0,
                restricted_upload: false,
                uploaded: 0,
                downloaded: 0,
                first_download: None,
                receive_grant: 0,
                _connection: Arc::clone(&self.shared),
                _lease: self.lease.clone(),
                _slot: slot,
            })
        })
        .await
        .map_err(|_| HysteriaError::Timeout)?
    }
}

fn poll_send(
    send: &mut SendStream,
    shared: &Shared,
    cx: &mut Context<'_>,
    input: &[u8],
    opening: bool,
) -> Poll<io::Result<usize>> {
    let mut write = || AsyncWrite::poll_write(Pin::new(&mut *send), cx, input);
    let result = write();
    if result.is_pending() && shared.mobile && opening && input.len() <= 1024 {
        return shared.with_control_room(write).unwrap_or(Poll::Pending);
    }
    result
}

// Two short replies minutes apart do not indicate a bulk transfer. Time
// only the first sample and its threshold crossing, never each DATA read.
fn download_sample(before: usize, n: usize, start: &mut Option<Instant>) -> usize {
    if before == 0 {
        *start = Some(Instant::now());
    } else if before < super::mobile::DOWNLOAD_SAMPLE
        && before + n >= super::mobile::DOWNLOAD_SAMPLE
        && start.is_some_and(|at| at.elapsed() > Duration::from_secs(2))
    {
        *start = Some(Instant::now());
        return 0;
    }
    before
}

impl HysteriaTcpStream {
    fn account(&mut self, bytes: usize, upload: bool) {
        if bytes == 0 || !self._connection.mobile {
            return;
        }
        let traffic = if upload {
            &mut self.uploaded
        } else {
            &mut self.downloaded
        };
        let before =
            if !upload && self.receive_grant == 0 && *traffic < super::mobile::DOWNLOAD_SAMPLE {
                download_sample(*traffic, bytes, &mut self.first_download)
            } else {
                *traffic
            };
        *traffic = before.saturating_add(bytes);
        if upload
            && before < super::mobile::FANOUT_THRESHOLD
            && *traffic >= super::mobile::FANOUT_THRESHOLD
        {
            // New TCP requests and short messages retain Quinn's default
            // priority. Already buffered bulk writes may finish first.
            let _ = self.send.set_priority(-1);
        }
        // Once a transfer can have reached its full grant, keep checking
        // for changes in pressure or fan-out, but at the desktop cadence.
        // A 3 KiB flight on a long RTT can take tens of seconds to
        // transmit a MiB. Check for recovery within a few flights.
        let sample = if upload && self.restricted_upload {
            8 * 1024
        } else if before < QUIC_SEND_WINDOW_SAMPLE_BYTES {
            64 * 1024
        } else {
            QUIC_SEND_WINDOW_SAMPLE_BYTES
        };
        if (before < super::mobile::BULK_THRESHOLD && *traffic >= super::mobile::BULK_THRESHOLD)
            || (!upload
                && before < super::mobile::DOWNLOAD_SAMPLE
                && *traffic >= super::mobile::DOWNLOAD_SAMPLE)
            || (before < super::mobile::FANOUT_THRESHOLD
                && *traffic >= super::mobile::FANOUT_THRESHOLD)
            || before / sample != *traffic / sample
        {
            let download = (!upload).then_some((&mut self.recv, &mut self.receive_grant));
            let restricted = self._connection.bulk(*traffic, download);
            if upload {
                self.restricted_upload = restricted;
            }
        }
    }
}

impl AsyncRead for HysteriaTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let count = output.remaining().min(this.prefix.len());
            output.put_slice(&this.prefix[..count]);
            this.prefix.advance(count);
            this.account(count, false);
            if this.prefix.is_empty() {
                this.prefix = Bytes::new();
            }
            return Poll::Ready(Ok(()));
        }
        let before = output.filled().len();
        let can_read = output.remaining() != 0;
        let result = redact_io(AsyncRead::poll_read(Pin::new(&mut this.recv), cx, output));
        let count = output.filled().len() - before;
        this.account(count, false);
        // A zero-size caller buffer does not mean EOF. Reclaim a stream
        // grant only when no more data can be buffered for this receive half.
        if count == 0 && can_read && result.is_ready() {
            this._connection.release_receive(&mut this.receive_grant);
        }
        result
    }
}

impl AsyncWrite for HysteriaTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = redact_io(poll_send(
            &mut this.send,
            &this._connection,
            cx,
            input,
            this.uploaded < 4096,
        ));
        if let Poll::Ready(Ok(written)) = result {
            this.account(written, true);
            this.bytes_since_window_sample += written;
            if this.bytes_since_window_sample >= QUIC_SEND_WINDOW_SAMPLE_BYTES {
                this.bytes_since_window_sample = 0;
                this._connection.track_send_window();
            }
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        redact_io(AsyncWrite::poll_flush(
            Pin::new(&mut self.get_mut().send),
            cx,
        ))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = redact_io(AsyncWrite::poll_shutdown(Pin::new(&mut this.send), cx));
        if matches!(result, Poll::Ready(Ok(()))) {
            this.send_finished = true;
        }
        result
    }
}

impl TransportStream for HysteriaTcpStream {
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

impl Drop for HysteriaTcpStream {
    fn drop(&mut self) {
        if !self.send_finished {
            let _ = self.send.reset(VarInt::from_u32(0));
        }
        let _ = self.recv.stop(VarInt::from_u32(0));
        self._connection.release_receive(&mut self.receive_grant);
    }
}

fn redact_io<T>(result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(error)) => {
            Poll::Ready(Err(io::Error::new(error.kind(), "Hysteria stream failed")))
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spaced_small_responses_do_not_promote_idle_readers() {
        let mut start = Some(Instant::now() - Duration::from_secs(5));
        assert_eq!(download_sample(16 * 1024, 8 * 1024, &mut start), 0);
        assert_eq!(download_sample(16 * 1024, 8 * 1024, &mut start), 16 * 1024);
    }
}
