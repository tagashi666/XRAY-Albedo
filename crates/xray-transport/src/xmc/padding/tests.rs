use super::*;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::ReadBuf;

/// `validatePaddingSchedule`, for the schedules this side builds.
fn validate(schedule: &[Turn], prefix: usize) {
    assert!(!schedule.is_empty());
    for (i, turn) in schedule.iter().enumerate() {
        for delay in [&turn.start_delay, &turn.chunk_delay].into_iter().flatten() {
            assert!(delay.start() <= delay.end(), "turn {i}");
        }
        if let Some(chunk) = &turn.write_chunk {
            assert!(chunk.start() <= chunk.end() && *chunk.end() <= MAX_CHUNK);
            assert!(turn.variants.is_empty(), "turn {i}");
        }
        let (min, max) = match &turn.length {
            Some(range) => {
                assert!(turn.variants.is_empty());
                assert!(*range.start() >= 1 && range.start() <= range.end());
                assert!(*range.end() <= MAX_TURN);
                (*range.start(), *range.end())
            }
            None => {
                assert!(!turn.variants.is_empty(), "turn {i}");
                let totals = turn.variants.iter().map(|variant| {
                    assert_eq!(variant.chunks.len(), variant.delays.len());
                    assert!(variant.chunks.iter().all(|c| (1..=MAX_CHUNK).contains(c)));
                    variant.chunks.iter().sum::<usize>()
                });
                let totals: Vec<usize> = totals.collect();
                (*totals.iter().min().unwrap(), *totals.iter().max().unwrap())
            }
        };
        if let Some(send) = &turn.send {
            assert!(turn.variants.is_empty());
            assert!(min <= *send.start() && send.start() <= send.end() && *send.end() <= max);
        }
        if i == 0 {
            assert!(turn.client_sends);
            assert!(min - prefix >= 1);
            for _ in 0..turn.variants.len().max(1) * 4 {
                turn.plan(prefix).unwrap();
            }
        } else {
            assert_ne!(turn.client_sends, schedule[i - 1].client_sends, "turn {i}");
        }
    }
}

#[test]
fn the_schedule_matches_the_captured_templates() {
    let schedule = schedule();
    assert_eq!(schedule.len(), STARTUP_TURNS + 33);
    for (i, turn) in schedule.iter().enumerate() {
        assert_eq!(turn.client_sends, i % 2 == 0, "turn {i}");
    }
    let lengths: [&[usize]; STARTUP_TURNS] = [
        &[44],
        &[72],
        &[25],
        &[41172],
        &[2],
        &[
            7464, 8267, 8790, 8153, 7375, 7347, 8184, 6633, 7670, 8241, 7857, 7254, 8407, 8283,
            6804, 8177, 8177, 7929, 8296, 8177,
        ],
    ];
    for (turn, want) in schedule.iter().zip(lengths) {
        let got: Vec<usize> = turn
            .variants
            .iter()
            .map(|variant| variant.chunks.iter().sum())
            .collect();
        assert_eq!(got, want);
        assert_eq!(turn.length, None);
    }
    let starts = [None, Some(ms(0, 20)), Some(ms(2, 22)), Some(ms(20, 50))];
    for (turn, start) in schedule.iter().zip(starts) {
        assert_eq!(turn.start_delay, start);
    }
    assert_eq!(schedule[4].start_delay, Some(ms(10, 35)));
    assert_eq!(schedule[5].start_delay, Some(ms(35, 50)));
    assert_eq!(schedule[3].variants[0].chunks.len(), 30);
    assert!(schedule[5]
        .variants
        .iter()
        .all(|variant| variant.chunks[0] == 4941));
    for (i, turn) in schedule[STARTUP_TURNS..].iter().enumerate() {
        assert_eq!(turn.length, Some(PLAY_JOIN[i].0..=PLAY_JOIN[i].1));
        assert!(turn.variants.is_empty());
        if turn.client_sends {
            assert_eq!(turn.start_delay, Some(ms(1, 30)));
            assert_eq!(turn.chunk_delay, None);
            assert_eq!(turn.write_chunk, Some(1024..=1024));
        } else {
            assert_eq!(turn.start_delay, Some(ms(1, 45)));
            assert_eq!(turn.chunk_delay, Some(ms(1, 4)));
            assert_eq!(turn.write_chunk, Some(32 * 1024..=48 * 1024));
        }
    }
    validate(&schedule, 2);
}

#[test]
fn variants_pause_where_the_captures_paused() {
    let schedule = schedule();
    let registry = &schedule[3].variants[0];
    for (i, delay) in registry.delays.iter().enumerate() {
        let want = match i {
            28 => Some(ms(1, 4)),
            29 => Some(ms(44, 61)),
            _ => None,
        };
        assert_eq!(*delay, want, "registry chunk {i}");
    }
    for variant in &schedule[5].variants {
        let n = variant.chunks.len();
        for (i, delay) in variant.delays.iter().enumerate() {
            let want = if i == n - 1 {
                Some(ms(9, 20))
            } else if i == n / 2 {
                Some(ms(1, 5))
            } else {
                None
            };
            assert_eq!(*delay, want);
        }
    }
    for turn in &schedule[..3] {
        assert!(turn.variants[0].delays.iter().all(Option::is_none));
    }
}

#[test]
fn one_play_turn_carries_the_burst() {
    assert_eq!(
        (0..20).map(burst_slot).collect::<Vec<_>>(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2]
    );
    for selected in 0..3 {
        let schedule = with_burst(selected);
        validate(&schedule, 2);
        let sends: Vec<_> = schedule
            .iter()
            .enumerate()
            .filter_map(|(i, turn)| turn.send.clone().map(|send| (i - STARTUP_TURNS, send)))
            .collect();
        let mut want = vec![(0, 6..=44), (2, 6..=45), (10, 2..=19)];
        want[selected].1 = [877..=883, 884..=887, 851..=851][selected].clone();
        assert_eq!(sends, want);
    }
    for _ in 0..20 {
        validate(&client_schedule(), 2);
    }
}

#[test]
fn a_turn_sends_within_its_send_range() {
    let mut turn = client_play(6, 883);
    turn.send = Some(877..=883);
    for _ in 0..100 {
        let (record, chunks, delays) = turn.plan(0).unwrap();
        assert!((877..=883).contains(&record));
        assert_eq!(chunks, [record]);
        assert_eq!(delays, [None]);
    }
    turn.send = None;
    let records: std::collections::HashSet<usize> =
        (0..200).map(|_| turn.plan(0).unwrap().0).collect();
    assert!(records.iter().all(|record| (6..=883).contains(record)));
    assert!(records.len() > 20, "lengths are drawn: {records:?}");
}

#[test]
fn generated_chunks_split_the_record() {
    let turn = Turn {
        length: Some(2000..=2000),
        ..client_play(1, 1)
    };
    let (record, chunks, delays) = turn.plan(0).unwrap();
    assert_eq!(
        (record, chunks, delays),
        (2000, vec![1024, 976], vec![None, None])
    );

    let server = server_play(100_000, 100_000);
    let (record, chunks, delays) = server.plan(0).unwrap();
    assert_eq!(record, 100_000);
    assert_eq!(chunks.iter().sum::<usize>(), 100_000);
    let chunk = chunks[0];
    assert!((32 * 1024..=48 * 1024).contains(&chunk));
    assert!(chunks[..chunks.len() - 1].iter().all(|c| *c == chunk));
    assert_eq!(delays[0], None);
    assert!(delays[1..].iter().all(|delay| *delay == Some(ms(1, 4))));

    // A prefix the turn cannot hold is refused.
    assert!(client_play(2, 2).plan(2).is_err());
    assert_eq!(client_play(3, 3).plan(2).unwrap().0, 1);
}

#[test]
fn a_prefix_takes_whole_chunks() {
    let turn = variants(true, vec![chunks(&[2, 26, 16])], None);
    assert_eq!(turn.plan(2).unwrap(), (42, vec![26, 16], vec![None, None]));
    assert_eq!(turn.plan(28).unwrap(), (16, vec![16], vec![None]));
    assert_eq!(turn.plan(0).unwrap().0, 44);
    assert!(turn.plan(3).is_err(), "splits a chunk");
    assert!(turn.plan(44).is_err(), "leaves nothing");
}

/// A carrier that records each write.
#[derive(Default)]
struct Recorder {
    writes: Vec<Vec<u8>>,
}

impl AsyncRead for Recorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes.push(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

use crate::xmc::proto::{decode_body, decode_varint, Fields};

fn decode_padding_frames(writes: &[Vec<u8>], channel: &str, packet_id: i32) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    for write in writes {
        let (body_len, used) = decode_varint(write).unwrap().unwrap();
        assert_eq!(used + body_len as usize, write.len());
        let (id, data) = decode_body(&write[used..]).unwrap();
        assert_eq!(id, packet_id);
        let mut fields = Fields(data);
        assert_eq!(fields.string().unwrap(), channel.as_bytes());
        let payload = fields.rest().to_vec();
        assert!(payload.iter().all(|byte| *byte == 0));
        payloads.push(payload);
    }
    payloads
}

#[tokio::test(start_paused = true)]
async fn writes_valid_custom_payload_frames_with_the_captured_sizes() {
    let mut conn = Conn::new(Recorder::default());
    variants(true, vec![chunks(&[2, 26, 16])], None)
        .write(&mut conn, 2, "xmc:pad", 0x02)
        .await
        .unwrap();
    let turn = Turn {
        length: Some(2000..=2000),
        ..client_play(1, 1)
    };
    turn.write(&mut conn, 0, "xmc:pad", 0x02).await.unwrap();
    let (recorder, ..) = conn.into_parts();
    let sizes: Vec<usize> = recorder.writes.iter().map(Vec::len).collect();
    assert_eq!(sizes, [26, 16, 1024, 976]);
    let payloads = decode_padding_frames(&recorder.writes, "xmc:pad", 0x02);
    let framing = Framing::new("xmc:pad");
    for (size, payload) in sizes.iter().zip(&payloads) {
        assert_eq!(framing.frame_data_length(*size), Some(payload.len()));
        assert_eq!(framing.frame_length(payload.len()), *size);
    }
    // The 2-byte login-ack prefix took the first variant chunks.
    assert_eq!(payloads[0].len(), 16);
    assert_eq!(payloads[1].len(), 6);
}

#[test]
fn framing_plans_reachable_wire_sizes_and_rounds_short_chunks_up() {
    let framing = Framing::new("xmc:pad");
    assert_eq!(framing.plan(0).unwrap(), Vec::<usize>::new());
    assert_eq!(framing.plan(2).unwrap(), vec![10]);
    for length in [10, 26, 42, 2000, 32767, 65536] {
        let frames = framing.plan(length).unwrap();
        if length >= framing.overhead() {
            assert_eq!(frames.iter().sum::<usize>(), length, "{length}");
        }
        for frame in frames {
            let data = framing.frame_data_length(frame).unwrap();
            assert_eq!(framing.frame_length(data), frame);
            assert!(data <= MAX_PADDING_FRAME_DATA);
        }
    }
    // A custom channel changes the frame overhead.
    let custom = Framing::new("custom:pad");
    let frames = custom.plan(24).unwrap();
    assert_eq!(frames, vec![24]);
    assert_eq!(custom.frame_data_length(24).unwrap(), 11);
}

#[tokio::test(start_paused = true)]
async fn run_writes_only_this_sides_turns() {
    let custom = |client_sends: bool, length: usize| Turn {
        client_sends,
        length: Some(length..=length),
        variants: Vec::new(),
        start_delay: None,
        chunk_delay: None,
        write_chunk: None,
        send: None,
        delay: None,
    };
    let schedule = vec![custom(true, 100), custom(false, 200)];
    let mut client = Conn::new(Recorder::default());
    run(&mut client, &schedule, true, 0, "custom:pad", 0x02)
        .await
        .unwrap();
    let (recorder, ..) = client.into_parts();
    let sizes: Vec<usize> = recorder.writes.iter().map(Vec::len).collect();
    assert_eq!(sizes.iter().sum::<usize>(), 100);
    decode_padding_frames(&recorder.writes, "custom:pad", 0x02);

    let mut server = Conn::new(Recorder::default());
    run(&mut server, &schedule, false, 2, "custom:pad", 0x01)
        .await
        .unwrap();
    let (recorder, ..) = server.into_parts();
    let sizes: Vec<usize> = recorder.writes.iter().map(Vec::len).collect();
    assert_eq!(sizes.iter().sum::<usize>(), 200);
    decode_padding_frames(&recorder.writes, "custom:pad", 0x01);
}

#[test]
fn configured_padding_schedule_is_bounded() {
    let padding = |length_min, length_max, client_sends, delay_ms| XmcPadding {
        length_min,
        length_max,
        client_sends,
        delay_min: Duration::from_millis(delay_ms),
        delay_max: Duration::from_millis(delay_ms),
    };
    assert!(configured_schedule(&[]).unwrap().is_empty());
    let schedule =
        configured_schedule(&[padding(1, 8, true, 5), padding(1, 8, false, 20)]).unwrap();
    assert_eq!(schedule.len(), 2);
    assert_eq!(schedule[0].length, Some(1..=8));
    assert_eq!(schedule[1].delay, Some(ms(20, 20)));

    assert!(configured_schedule(&[padding(1, 8, false, 0)]).is_err());
    assert!(configured_schedule(&[padding(0, 8, true, 0)]).is_err());
    assert!(configured_schedule(&[padding(8, 1, true, 0)]).is_err());
    assert!(configured_schedule(&[padding(1, MAX_TURN + 1, true, 0)]).is_err());
    assert!(configured_schedule(&[padding(1, 8, true, 111_000)]).is_err());
    assert!(configured_schedule(&vec![padding(1, 8, true, 0); MAX_PADDING_TURNS + 1]).is_err());
    let mut turns = Vec::new();
    for i in 0..9 {
        turns.push(padding(1, MAX_TURN, i % 2 == 0, 0));
    }
    assert!(configured_schedule(&turns).is_err(), "more than 64 MiB");
}

#[tokio::test]
async fn run_rejects_a_prefixed_schedule_that_starts_with_the_peer() {
    let schedule = vec![Turn {
        client_sends: false,
        length: Some(100..=100),
        variants: Vec::new(),
        start_delay: None,
        chunk_delay: None,
        write_chunk: None,
        send: None,
        delay: None,
    }];
    let mut conn = Conn::new(Recorder::default());
    assert!(run(&mut conn, &schedule, true, 2, "xmc:pad", 0x02)
        .await
        .is_err());
}
