use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RemoteReadEnd {
    Closed,
    Failed,
}

/// Coalesce only immediately available data, up to `limit` bytes (at most
/// [`TCP_DOWNLOAD_CHUNK_SIZE`]). H2/TLS readers can return one small frame
/// per poll even when more frames are ready; handing each frame to the stack
/// separately adds avoidable task/channel round trips. Preserve a terminal
/// result following data so the bridge delivers those bytes first.
///
/// The reads go into a buffer on the stack of the poll that makes them, and
/// what they took is copied out at its own size: one allocation and one copy
/// per batch, and a flow waiting for its remote keeps no read buffer.
pub(super) async fn read_remote_batch<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> (Bytes, Option<RemoteReadEnd>) {
    debug_assert!(limit > 0 && limit <= TCP_DOWNLOAD_CHUNK_SIZE);
    let mut waiting: Option<
        futures_util::future::BoxFuture<
            'static,
            Option<xray_transport::mobile_budget::Reservation>,
        >,
    > = None;
    std::future::poll_fn(|cx| {
        // Reserve the grant before polling the transport. If it has no data,
        // drop the grant at the end of this poll: a silent connection must
        // not strand credit. Charged bytes survive every stack queue hop.
        let budget = Budget::current();
        let slot = if !budget.is_mobile() {
            None
        } else if let Some(slot) = waiting
            .is_none()
            .then(|| budget.try_reserve(Category::TunTcp, limit))
            .flatten()
        {
            Some(slot)
        } else {
            // A release can already have assigned this waiter its credit.
            // Poll that request through completion, including spurious wakes.
            if waiting.is_none() {
                waiting = Some(Box::pin(budget.reserve(Category::TunTcp, limit)));
            }
            let slot = std::task::ready!(waiting
                .as_mut()
                .expect("registered reservation")
                .as_mut()
                .poll(cx));
            waiting = None;
            let Some(slot) = slot else {
                return std::task::Poll::Ready((Bytes::new(), Some(RemoteReadEnd::Failed)));
            };
            Some(slot)
        };
        let mut storage = [std::mem::MaybeUninit::<u8>::uninit(); TCP_DOWNLOAD_CHUNK_SIZE];
        let mut buffer =
            tokio::io::ReadBuf::uninit(&mut storage[..limit.min(TCP_DOWNLOAD_CHUNK_SIZE)]);
        let mut end = None;
        while buffer.remaining() > 0 {
            let before = buffer.filled().len();
            match std::pin::Pin::new(&mut *reader).poll_read(cx, &mut buffer) {
                std::task::Poll::Pending if before == 0 => return std::task::Poll::Pending,
                std::task::Poll::Pending => break,
                std::task::Poll::Ready(Err(_)) => {
                    end = Some(RemoteReadEnd::Failed);
                    break;
                }
                std::task::Poll::Ready(Ok(())) if buffer.filled().len() == before => {
                    end = Some(RemoteReadEnd::Closed);
                    break;
                }
                std::task::Poll::Ready(Ok(())) => {}
            }
        }
        let bytes = Bytes::copy_from_slice(buffer.filled());
        let bytes = if let Some(mut slot) = slot {
            slot.shrink_to(bytes.len());
            charged_bytes(bytes, slot)
        } else {
            bytes
        };
        std::task::Poll::Ready((bytes, end))
    })
    .await
}

#[derive(Debug)]
pub(super) struct DownloadDelivery {
    /// Carries how many bytes the producer may read next.
    accepted: tokio::sync::oneshot::Sender<usize>,
    // Cancellation of the sending future must not unlock another DNS writer
    // while its previous chunk is still in the event or pending-data queue.
    _serial: Option<Arc<tokio::sync::OwnedMutexGuard<()>>>,
}

impl DownloadDelivery {
    /// Lets the producer read again, at most `grant` bytes.
    pub(super) fn complete(self, grant: usize) -> bool {
        self.accepted.send(grant).is_ok()
    }

    #[cfg(test)]
    pub(super) fn test_channel() -> (Self, tokio::sync::oneshot::Receiver<usize>) {
        let (accepted, receiver) = tokio::sync::oneshot::channel();
        (
            Self {
                accepted,
                _serial: None,
            },
            receiver,
        )
    }

    #[cfg(test)]
    pub(super) fn test() -> Self {
        Self::test_channel().0
    }
}

/// Serializes complete writes (including DNS frames) within one TCP flow.
/// An acknowledgement permits another chunk only when the stack has room in
/// its bounded prefetch queue. There is at most one unacknowledged 64 KiB chunk
/// per flow, including deferred data; admitted chunks cannot fill the previous
/// multi-megabyte queues or stop the shared control/UDP channel.
pub(super) async fn send_remote_data(
    stack_tx: &mpsc::Sender<StackEvent>,
    serial: &Arc<tokio::sync::Mutex<()>>,
    handle: SocketHandle,
    generation: u64,
    data: Bytes,
) -> Result<(), ()> {
    // DNS and locally generated responses do not pass through read_remote_batch.
    let budget = Budget::current();
    let data = if budget.is_mobile() {
        let slot = budget
            .reserve(Category::TunTcp, data.len())
            .await
            .ok_or(())?;
        charged_bytes(data, slot)
    } else {
        data
    };
    let guard = Arc::new(serial.clone().lock_owned().await);
    send_remote_data_granted(stack_tx, Some(guard), handle, generation, data)
        .await
        .map(|_| ())
}

/// [`send_remote_data`], returning how many bytes the stack lets the flow
/// read next. Ordinary relays are the sole writer and already wait
/// for their last delivery. Only concurrent DNS writers need a mutex.
pub(super) async fn send_remote_data_granted(
    stack_tx: &mpsc::Sender<StackEvent>,
    serial: Option<Arc<tokio::sync::OwnedMutexGuard<()>>>,
    handle: SocketHandle,
    generation: u64,
    mut data: Bytes,
) -> Result<usize, ()> {
    let split_frame = data.len() > TCP_DOWNLOAD_CHUNK_SIZE;
    let mut grant = TCP_DOWNLOAD_CHUNK_SIZE;
    while !data.is_empty() {
        let chunk = if !split_frame {
            std::mem::take(&mut data)
        } else {
            // Do not retain an entire DNS response in a small queued slice.
            let take = data.len().min(TCP_DOWNLOAD_CHUNK_SIZE);
            let budget = Budget::current();
            let chunk = if budget.is_mobile() {
                // A slice keeps the parent and its one charge until the last byte.
                data.slice(..take)
            } else {
                Bytes::copy_from_slice(&data[..take])
            };
            data = data.slice(take..);
            chunk
        };
        let (accepted, delivered) = tokio::sync::oneshot::channel();
        stack_tx
            .send(StackEvent::RemoteData {
                handle,
                generation,
                data: chunk,
                delivery: DownloadDelivery {
                    accepted,
                    _serial: serial.clone(),
                },
            })
            .await
            .map_err(|_| ())?;
        grant = delivered.await.map_err(|_| ())?;
    }
    Ok(grant)
}

pub(super) enum DownloadCompletion {
    ReadGrant(usize),
    FinSent,
}

pub(super) type PendingDownload<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Option<Result<DownloadCompletion, ()>>> + Send + 'a>,
>;
