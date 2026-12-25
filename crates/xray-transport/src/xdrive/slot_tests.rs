//! Slot wire frames, lazy rings and whole sessions over an in-memory
//! [`MemorySlots`] store, covering the Xray-core v26.12.22 protocol.

use std::sync::atomic::AtomicI64;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use super::params::Params;
use super::slots::memory::MemorySlots;
use super::slots::{
    make_lazy_ring, tagged_body, Ring, SlotCredit, SlotFrame, SlotProtocolStore, SlotReader,
    SlotTable, SLOT_END, SLOT_ERR, SLOT_INLINE, SLOT_INLINE_LIMIT, SLOT_STREAM,
};
use super::stream::XdriveStream;
use super::wal::Cancel;
use super::XdriveTuning;

fn params(concurrency: u32) -> Params {
    Params::from_tuning(&XdriveTuning {
        flush_interval_ms: 5,
        poll_interval_ms: 5,
        max_poll_interval_ms: 20,
        eager_window_ms: 2000,
        concurrency,
        ..XdriveTuning::default()
    })
}

#[test]
fn frames_round_trip_in_the_v26_12_22_wire_format() {
    let data = Bytes::from_static(b"segment");
    let inline = SlotFrame::new(7, SLOT_INLINE, &data);
    let decoded = SlotFrame::decode(&inline.encode()).unwrap();
    assert_eq!(decoded, inline);
    assert_eq!(decoded.seq, 7);
    assert_eq!(decoded.mode, SLOT_INLINE);
    assert_eq!(decoded.size, data.len() as u32);
    let credit = SlotCredit { seq: 42, rate: 0 };
    let encoded = inline.encode_credit(credit, true);
    let decoded = SlotFrame::decode(&encoded).unwrap();
    assert_eq!((decoded.ack_seq, decoded.ack_rate), (42, 0));
    assert!(decoded.request_w1);

    // A stream frame has a size but no inline data; end and err are empty.
    let stream = SlotFrame::new(8, SLOT_STREAM, &data);
    let decoded = SlotFrame::decode(&stream.encode()).unwrap();
    assert!(decoded.data.is_empty());
    assert_eq!(decoded.size, data.len() as u32);
    assert_eq!(decoded.mode, SLOT_STREAM);
    for mode in [SLOT_END, SLOT_ERR] {
        let frame = SlotFrame::new(9, mode, &Bytes::new());
        assert_eq!(SlotFrame::decode(&frame.encode()).unwrap().mode, mode);
    }

    assert!(SlotFrame::decode("not base64!").is_none());
    assert!(SlotFrame::decode("WERSVlNMMDE=").is_none());
    let mut raw = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD
            .decode(inline.encode())
            .unwrap()
    };
    raw[0] = b'Y';
    let bad = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(raw)
    };
    assert!(SlotFrame::decode(&bad).is_none());

    // XDRVSL08 carries extra selective-ack words after the header.
    use base64::Engine as _;
    let mut wide = Vec::new();
    wide.extend_from_slice(b"XDRVSL08");
    wide.extend_from_slice(&7u64.to_be_bytes());
    wide.push(SLOT_INLINE);
    wide.extend_from_slice(&(data.len() as u32).to_be_bytes());
    wide.extend_from_slice(&(-1i64 as u64).to_be_bytes());
    wide.extend_from_slice(&0u64.to_be_bytes());
    wide.extend_from_slice(&1u32.to_be_bytes());
    wide.push(1);
    wide.extend_from_slice(&0u32.to_be_bytes());
    wide.extend_from_slice(&data);
    let decoded =
        SlotFrame::decode(&base64::engine::general_purpose::STANDARD.encode(wide)).unwrap();
    assert_eq!(decoded.data, data);
    assert_eq!(decoded.seq, 7);
}

#[test]
fn rings_are_lazy_and_omit_internal_names() {
    let ring = Ring {
        up: SlotTable {
            slots: vec!["a".into(), "b\"<".into()],
            watermark: "w1".into(),
            names: vec!["streams/s/c2s/s0".into(), "streams/s/c2s/s1".into()],
            watermark_name: "streams/s/c2s/w".into(),
        },
        down: SlotTable {
            slots: vec!["c".into()],
            watermark: "w2".into(),
            names: vec!["streams/s/s2c/s0".into()],
            watermark_name: "streams/s/s2c/w".into(),
        },
        first: None,
        lazy: true,
        announcement_id: "announce".into(),
    };
    let json = ring.to_json();
    assert_eq!(
        json,
        r#"{"u":{"s":["a","b\"\u003c"],"w":"w1"},"d":{"s":["c"],"w":"w2"},"lazy":true}"#
    );
    let decoded = Ring::from_json(json.as_bytes()).unwrap();
    assert_eq!(decoded.up.slots, ring.up.slots);
    assert_eq!(decoded.down.watermark, ring.down.watermark);
    assert!(decoded.lazy);
    assert!(Ring::from_json(br#"{"u":{"s":["a"],"w":"w1"},"d":{"s":["c"],"w":"w2"}}"#).is_none());
}

#[tokio::test]
async fn lazy_rings_follow_concurrency_and_allocate_all_ids() {
    for (concurrency, depth) in [(0, 64), (1, 2), (2, 2), (8, 8), (1000, 256)] {
        let store = Arc::new(MemorySlots::default());
        let dyn_store: Arc<dyn SlotProtocolStore> = store.clone();
        let params = if concurrency == 0 {
            super::params::for_slot_store(&XdriveTuning::default())
        } else {
            params(concurrency)
        };
        let ring = make_lazy_ring(&dyn_store, "abc", &params).await.unwrap();
        assert_eq!((ring.up.slots.len(), ring.down.slots.len()), (depth, depth));
        assert!(ring.up.names[1].ends_with("/c2s/s1"));
        assert!(ring.down.watermark_name.ends_with("/s2c/w"));
        assert!(ring.lazy);
        assert!(!ring.announcement_id.is_empty());
        assert_eq!(
            (ring.up.slots.len() + ring.down.slots.len() + 3),
            2 * depth + 3
        );
    }
}

async fn session(concurrency: u32) -> (Arc<MemorySlots>, XdriveStream, XdriveStream, Ring) {
    let store = Arc::new(MemorySlots::default());
    let dyn_store: Arc<dyn SlotProtocolStore> = store.clone();
    let p = params(concurrency);
    let ring = make_lazy_ring(&dyn_store, "s", &p).await.unwrap();
    let client = XdriveStream::slots(
        Arc::clone(&dyn_store),
        ring.up.clone(),
        ring.down.clone(),
        p,
    );
    let server = XdriveStream::slots(dyn_store, ring.down.clone(), ring.up.clone(), p);
    (store, client, server, ring)
}

async fn read_exactly(stream: &mut XdriveStream, size: usize) -> Vec<u8> {
    let mut got = vec![0; size];
    timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("the bytes arrive")
        .unwrap();
    got
}

#[tokio::test]
async fn sessions_carry_bytes_both_ways_and_end() {
    let (store, mut client, mut server, ring) = session(2).await;
    client.write_all(b"hello").await.unwrap();
    assert_eq!(read_exactly(&mut server, 5).await, b"hello");
    server.write_all(b"world").await.unwrap();
    assert_eq!(read_exactly(&mut client, 5).await, b"world");

    let big: Vec<u8> = (0..300_000u32).map(|n| (n % 251) as u8).collect();
    client.write_all(&big).await.unwrap();
    assert_eq!(read_exactly(&mut server, big.len()).await, big);
    client.shutdown().await.unwrap();
    let mut rest = Vec::new();
    timeout(Duration::from_secs(20), server.read_to_end(&mut rest))
        .await
        .unwrap()
        .unwrap();
    assert!(rest.is_empty());

    let sets = store.sets.lock().unwrap().clone();
    let frames: Vec<SlotFrame> = sets
        .iter()
        .filter(|(id, _, _)| ring.up.slots.contains(id))
        .filter_map(|(_, description, _)| SlotFrame::decode(description))
        .collect();
    assert!(frames.iter().any(|f| f.mode == SLOT_STREAM));
    assert!(frames
        .iter()
        .all(|f| f.mode != SLOT_STREAM || f.size as usize > SLOT_INLINE_LIMIT));
    assert_eq!(frames.last().unwrap().mode, SLOT_END);
    // Stream frames carry their tagged body in the same write.
    assert!(sets
        .iter()
        .filter(|(_, d, _)| SlotFrame::decode(d).is_some_and(|f| f.mode == SLOT_STREAM))
        .all(|(_, _, body)| *body));
    // The reader's watermark names the last frame it took.
    let watermark = store.slots.lock().unwrap()[&ring.up.watermark].0.clone();
    assert!(watermark.contains("\"s\":"));
}

#[tokio::test]
async fn a_slot_waits_for_its_reader_before_a_lap() {
    let store = Arc::new(MemorySlots::default());
    let dyn_store: Arc<dyn SlotProtocolStore> = store.clone();
    let p = params(2);
    let ring = make_lazy_ring(&dyn_store, "s", &p).await.unwrap();
    let mut client = XdriveStream::slots(
        Arc::clone(&dyn_store),
        ring.up.clone(),
        ring.down.clone(),
        p,
    );
    // No server reader: after two frames the third must wait for the watermark.
    for chunk in [vec![1u8; 100], vec![2; 100], vec![3; 100]] {
        client.write_all(&chunk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let written = || -> Vec<i64> {
        store
            .sets
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _, _)| ring.up.slots.contains(id))
            .filter_map(|(_, description, _)| SlotFrame::decode(description).map(|f| f.seq))
            .collect()
    };
    // Two slots filled; the third remains buffered until the reader acks.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while written().len() < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(written(), [0, 1]);
    dyn_store
        .write_slot_file(
            &ring.up.watermark,
            Some(&ring.up.watermark_name),
            r#"{"m":0,"s":0,"r":0}"#,
            None,
            true,
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while written().len() < 3 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(written(), [0, 1, 2]);
    drop(client);
}

#[tokio::test]
async fn a_segment_the_writer_cannot_store_fails_the_reader() {
    let (store, mut client, mut server, ring) = session(2).await;
    *store.fail_set.lock().unwrap() = Some(ring.up.slots[0].clone());
    client.write_all(b"lost").await.unwrap();
    let mut buf = [0u8; 8];
    let read = timeout(Duration::from_secs(20), server.read(&mut buf))
        .await
        .unwrap();
    let error = read.unwrap_err().to_string();
    assert!(error.contains("peer could not store segment 0"), "{error}");
    let slot0 = store.slots.lock().unwrap()[&ring.up.slots[0]].0.clone();
    assert_eq!(SlotFrame::decode(&slot0).unwrap().mode, SLOT_ERR);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(client.write_all(b"more").await.is_err());
}

/// Writes several frames to the slot store and leaves them without any
/// acknowledgement (watermark absent), then starts a fresh reader as after a
/// restart. Both `XDRVSL07` and wide `XDRVSL08` frames must deliver every
/// byte exactly once: no loss and no duplicate.
#[tokio::test]
async fn restart_after_wal_write_before_ack_delivers_once_for_v07_and_v08() {
    let p = params(8);
    for wide in [false, true] {
        let store = Arc::new(MemorySlots::default());
        let dyn_store: Arc<dyn SlotProtocolStore> = store.clone();
        let ring = make_lazy_ring(&dyn_store, "restart", &p).await.unwrap();
        let large: Vec<u8> = (0..40_000u32).map(|n| (n * 7 + 3) as u8).collect();
        let parts: Vec<&[u8]> = vec![b"first", b"second", &large, b"last"];
        let expected: Vec<u8> = parts.concat();

        for (seq, part) in parts.iter().enumerate() {
            let seq_i = seq as i64;
            let data = Bytes::copy_from_slice(part);
            let mode = if data.len() <= SLOT_INLINE_LIMIT {
                SLOT_INLINE
            } else {
                SLOT_STREAM
            };
            let frame = SlotFrame {
                seq: seq_i,
                mode,
                size: data.len() as u32,
                ack_seq: -1,
                ack_rate: 0,
                request_w1: true,
                data: if mode == SLOT_INLINE {
                    data.clone()
                } else {
                    Bytes::new()
                },
            };
            let credit = SlotCredit { seq: -1, rate: 0 };
            let description = if wide {
                frame.encode_wide_credit(credit, true, &[0x0000_0002])
            } else {
                frame.encode_credit(credit, true)
            };
            let body = (mode == SLOT_STREAM).then(|| tagged_body(part, seq_i));
            dyn_store
                .write_slot_file(
                    &ring.up.slots[seq],
                    Some(&ring.up.names[seq]),
                    &description,
                    body,
                    true,
                )
                .await
                .unwrap();
        }
        let end_seq = parts.len() as i64;
        let end = SlotFrame {
            seq: end_seq,
            mode: SLOT_END,
            size: 0,
            ack_seq: -1,
            ack_rate: 0,
            request_w1: false,
            data: Bytes::new(),
        };
        let credit = SlotCredit { seq: -1, rate: 0 };
        let description = if wide {
            end.encode_wide_credit(credit, false, &[0x0000_0002])
        } else {
            end.encode_credit(credit, false)
        };
        dyn_store
            .write_slot_file(
                &ring.up.slots[end_seq as usize],
                Some(&ring.up.names[end_seq as usize]),
                &description,
                None,
                true,
            )
            .await
            .unwrap();
        // No reader has started, so the watermark / ACK object is absent.
        assert!(matches!(
            dyn_store
                .read_slot_description(&ring.up.watermark, true)
                .await,
            Err(super::storage::StorageError::NotFound)
        ));

        // Restart: a fresh reader starts from the durable slot WAL after the
        // pre-ACK write and reads the frames to END.
        let cancel = Cancel::default();
        let read_credit = Arc::new(AtomicI64::new(-1));
        let (mut chunks, shared) = SlotReader::spawn(
            Arc::clone(&dyn_store),
            ring.up.clone(),
            p,
            cancel.clone(),
            Arc::clone(&read_credit),
        );
        let mut got = Vec::new();
        let mut delivered_chunks = 0usize;
        while let Some(chunk) = timeout(Duration::from_secs(10), chunks.recv())
            .await
            .unwrap_or_else(|_| panic!("wide={wide}: reader stalled"))
        {
            delivered_chunks += 1;
            got.extend_from_slice(&chunk);
        }
        assert!(
            shared.error().is_none(),
            "wide={wide}: {:?}",
            shared.error()
        );
        assert_eq!(got.len(), expected.len(), "wide={wide}: loss or duplicate");
        assert_eq!(got, expected, "wide={wide}: data differs");
        let expected_chunks: usize = parts
            .iter()
            .map(|part| {
                let first = (4 << 10).min(part.len());
                1 + (part.len() - first).div_ceil(32 << 10)
            })
            .sum();
        assert_eq!(
            delivered_chunks, expected_chunks,
            "wide={wide}: duplicate delivery"
        );
        assert_eq!(read_credit.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert_eq!(
            dyn_store
                .read_slot_description(&ring.up.watermark, true)
                .await
                .unwrap(),
            r#"{"m":0,"s":3,"r":0}"#,
            "wide={wide}: ACK watermark"
        );
        cancel.cancel();
    }
}
