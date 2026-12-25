//! The startup padding of Xray-core's xmc mask: turns that copy the
//! lengths and write boundaries of a Minecraft 26.1.2 login, with broad
//! random timing. Each turn travels as valid configuration-state custom
//! payload frames on the padding channel; only the wire sizes are padded.
use super::{
    proto::{invalid, string, varint_size, Conn},
    XmcPadding,
};
use rand::Rng;
use std::{io, ops::RangeInclusive, time::Duration};
use tokio::io::{AsyncRead, AsyncWrite};

/// `paddingBufferLength`: the default write chunk.
const DEFAULT_CHUNK: usize = 16 * 1024;
const MAX_CHUNK: usize = 48 * 1024;
const MAX_TURN: usize = 8 * 1024 * 1024;
/// The bounds configured padding is held to.
const MAX_PADDING_TURNS: usize = 256;
const MAX_PADDING_TOTAL_LENGTH: usize = 64 * 1024 * 1024;
const MAX_PADDING_SCHEDULE_DELAY_MS: u64 = 110 * 1000;
const MAX_PADDING_FRAME_DATA: usize = 32767;

type Delay = RangeInclusive<Duration>;

const fn ms(min: u64, max: u64) -> Delay {
    Duration::from_millis(min)..=Duration::from_millis(max)
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Variant {
    pub(crate) chunks: Vec<usize>,
    /// The pause before each chunk, if any.
    pub(crate) delays: Vec<Option<Delay>>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Turn {
    pub(crate) client_sends: bool,
    /// The lengths a turn may have, when it has no variants.
    pub(crate) length: Option<RangeInclusive<usize>>,
    pub(crate) variants: Vec<Variant>,
    pub(crate) start_delay: Option<Delay>,
    pub(crate) chunk_delay: Option<Delay>,
    /// The write chunk length, drawn from the range.
    pub(crate) write_chunk: Option<RangeInclusive<usize>>,
    /// The narrower range this side sends within.
    pub(crate) send: Option<RangeInclusive<usize>>,
    /// The inter-turn pause a configured schedule puts before this turn.
    pub(crate) delay: Option<Delay>,
}

fn chunks(chunks: &[usize]) -> Variant {
    Variant {
        chunks: chunks.to_vec(),
        delays: vec![None; chunks.len()],
    }
}

/// `pacedPaddingVariant`.
fn paced(chunks: &[usize], pauses: &[(usize, Delay)]) -> Variant {
    let mut delays = vec![None; chunks.len()];
    for (chunk, delay) in pauses {
        delays[*chunk] = Some(delay.clone());
    }
    Variant {
        chunks: chunks.to_vec(),
        delays,
    }
}

fn variants(client_sends: bool, variants: Vec<Variant>, start: Option<Delay>) -> Turn {
    Turn {
        client_sends,
        length: None,
        variants,
        start_delay: start,
        chunk_delay: None,
        write_chunk: None,
        send: None,
        delay: None,
    }
}

/// `playStartPaddingVariant`.
fn play_start(chunks: &[usize]) -> Variant {
    paced(
        chunks,
        &[(chunks.len() / 2, ms(1, 5)), (chunks.len() - 1, ms(9, 20))],
    )
}

/// `clientPlayPaddingTurn`.
fn client_play(min: usize, max: usize) -> Turn {
    Turn {
        client_sends: true,
        length: Some(min..=max),
        variants: Vec::new(),
        start_delay: Some(ms(1, 30)),
        chunk_delay: None,
        write_chunk: Some(1024..=1024),
        send: None,
        delay: None,
    }
}

/// `serverPlayPaddingTurn`.
fn server_play(min: usize, max: usize) -> Turn {
    Turn {
        client_sends: false,
        length: Some(min..=max),
        variants: Vec::new(),
        start_delay: Some(ms(1, 45)),
        chunk_delay: Some(ms(1, 4)),
        write_chunk: Some(32 * 1024..=MAX_CHUNK),
        send: None,
        delay: None,
    }
}

const PLAY_STARTS: [&[usize]; 20] = [
    &[4941, 252, 259, 267, 268, 251, 303, 259, 264, 54, 346],
    &[
        4941, 262, 284, 272, 260, 260, 313, 264, 151, 224, 207, 215, 224, 390,
    ],
    &[
        4941, 257, 272, 275, 260, 260, 313, 283, 274, 226, 207, 230, 215, 204, 221, 352,
    ],
    &[
        4941, 259, 272, 288, 260, 260, 311, 270, 70, 236, 223, 201, 210, 352,
    ],
    &[4941, 255, 269, 277, 263, 260, 136, 207, 210, 232, 325],
    &[4941, 259, 270, 274, 263, 258, 327, 170, 210, 375],
    &[
        4941, 257, 275, 291, 260, 260, 325, 269, 70, 230, 226, 207, 221, 352,
    ],
    &[4941, 252, 273, 262, 252, 254, 306, 93],
    &[4941, 273, 270, 269, 258, 256, 322, 221, 207, 215, 438],
    &[
        4941, 259, 275, 274, 250, 258, 308, 267, 154, 233, 209, 207, 213, 393,
    ],
    &[
        4941, 254, 267, 272, 260, 253, 311, 167, 204, 232, 207, 481, 8,
    ],
    &[4941, 259, 269, 272, 261, 313, 207, 213, 500, 19],
    &[
        4941, 262, 269, 274, 263, 274, 311, 270, 242, 210, 229, 221, 210, 431,
    ],
    &[
        4941, 259, 265, 277, 263, 277, 316, 269, 156, 204, 210, 226, 207, 413,
    ],
    &[4941, 215, 251, 249, 317, 260, 270, 249, 52],
    &[
        4941, 224, 263, 277, 316, 267, 272, 260, 138, 230, 226, 207, 204, 352,
    ],
    &[
        4941, 221, 258, 263, 319, 269, 288, 263, 136, 204, 210, 220, 207, 378,
    ],
    &[
        4941, 221, 258, 260, 316, 273, 291, 226, 204, 229, 213, 489, 8,
    ],
    &[
        4941, 238, 260, 261, 306, 272, 277, 260, 224, 241, 212, 207, 204, 393,
    ],
    &[
        4941, 224, 260, 260, 309, 272, 277, 277, 138, 207, 207, 212, 241, 352,
    ],
];

const REGISTRY: [usize; 30] = [
    1590, 226, 329, 229, 186, 151, 78, 81, 79, 235, 67, 67, 78, 71, 82, 74, 982, 117, 1118, 1038,
    970, 400, 239, 49, 50, 95, 65, 104, 32320, 2,
];

/// `startupPaddingSchedule2612`.
fn startup() -> Vec<Turn> {
    vec![
        variants(true, vec![chunks(&[2, 26, 16])], None),
        variants(false, vec![chunks(&[26, 21, 25])], Some(ms(0, 20))),
        variants(true, vec![chunks(&[25])], Some(ms(2, 22))),
        variants(
            false,
            vec![paced(&REGISTRY, &[(28, ms(1, 4)), (29, ms(44, 61))])],
            Some(ms(20, 50)),
        ),
        variants(true, vec![chunks(&[2])], Some(ms(10, 35))),
        variants(
            false,
            PLAY_STARTS
                .iter()
                .map(|chunks| play_start(chunks))
                .collect(),
            Some(ms(35, 50)),
        ),
    ]
}

const STARTUP_TURNS: usize = 6;

/// `playJoinPaddingSchedule2612`'s bounds: the Play tail through the client's
/// `player_loaded`, client turns first.
const PLAY_JOIN: [(usize, usize); 33] = [
    (6, 883),
    (346, 58638),
    (6, 887),
    (388, 61077),
    (2, 50),
    (575, 65584),
    (6, 45),
    (86, 63563),
    (2, 44),
    (42, 51983),
    (2, 851),
    (309, 25083),
    (2, 19),
    (74, 63885),
    (8, 24),
    (30, 66128),
    (2, 19),
    (26, 35818),
    (6, 19),
    (35, 59407),
    (6, 19),
    (37, 65328),
    (2, 19),
    (26, 60622),
    (6, 19),
    (11, 60808),
    (8, 43),
    (55, 62027),
    (2, 19),
    (427, 65622),
    (5, 19),
    (35, 59401),
    (6, 19),
];

/// `clientPlayBursts2612`: the Play turn, its regular send range and the
/// client initialization burst's.
type Burst = (usize, RangeInclusive<usize>, RangeInclusive<usize>);
const BURSTS: [Burst; 3] = [
    (0, 6..=44, 877..=883),
    (2, 6..=45, 884..=887),
    (10, 2..=19, 851..=851),
];

/// `buildPaddingSchedule2612`.
pub(crate) fn schedule() -> Vec<Turn> {
    let mut schedule = startup();
    debug_assert_eq!(schedule.len(), STARTUP_TURNS);
    schedule.extend(PLAY_JOIN.iter().enumerate().map(|(i, &(min, max))| {
        if i % 2 == 0 {
            client_play(min, max)
        } else {
            server_play(min, max)
        }
    }));
    schedule
}

/// `newClientPaddingSchedule2612`: one of three Play turns carries the
/// client's initialization burst.
pub(crate) fn client_schedule() -> Vec<Turn> {
    with_burst(burst_slot(rand::thread_rng().gen_range(0..20)))
}

/// `clientPlayBurstChoices2612`: the 20 samples put the burst first 17
/// times, second twice and third once.
pub(crate) fn burst_slot(draw: u32) -> usize {
    match draw {
        0..=16 => 0,
        17 | 18 => 1,
        _ => 2,
    }
}

pub(crate) fn with_burst(selected: usize) -> Vec<Turn> {
    let mut schedule = schedule();
    for (i, (play_index, regular, burst)) in BURSTS.into_iter().enumerate() {
        schedule[STARTUP_TURNS + play_index].send =
            Some(if i == selected { burst } else { regular });
    }
    schedule
}

fn pick<T: Copy + rand::distributions::uniform::SampleUniform + PartialOrd>(
    range: &RangeInclusive<T>,
) -> T {
    if range.start() == range.end() {
        return *range.start();
    }
    rand::thread_rng().gen_range(range.clone())
}

async fn pause(delay: &Option<Delay>) {
    if let Some(delay) = delay {
        let delay = pick(delay);
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
    }
}

/// What one turn writes: the record length, its chunks and the pause
/// before each.
pub(crate) type Plan = (usize, Vec<usize>, Vec<Option<Delay>>);

/// The custom payload framing of one padding channel. Frame padding carries
/// the startup padding in ordinary Minecraft custom payload packets, so the
/// channel name decides the frame overhead and the exact frame sizes.
#[derive(Clone, Debug)]
pub(crate) struct Framing<'a> {
    channel: &'a str,
}

impl<'a> Framing<'a> {
    pub(crate) fn new(channel: &'a str) -> Self {
        Self { channel }
    }

    fn overhead(&self) -> usize {
        3 + self.channel.len()
    }

    fn max_frame_length(&self) -> usize {
        self.frame_length(MAX_PADDING_FRAME_DATA)
    }

    fn frame_length(&self, data_length: usize) -> usize {
        let body = 2 + self.channel.len() + data_length;
        varint_size(body as i32) + body
    }

    fn frame_data_length(&self, frame_length: usize) -> Option<usize> {
        for overhead in self.overhead()..=self.overhead() + 2 {
            let Some(data_length) = frame_length.checked_sub(overhead) else {
                continue;
            };
            if data_length <= MAX_PADDING_FRAME_DATA
                && self.frame_length(data_length) == frame_length
            {
                return Some(data_length);
            }
        }
        None
    }

    /// `plan` splits a byte count into reachable frame wire sizes summing to
    /// it where possible; lengths below the smallest frame round up to it.
    pub(crate) fn plan(&self, length: usize) -> io::Result<Vec<usize>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let overhead = self.overhead();
        if length < overhead {
            return Ok(vec![overhead]);
        }
        let max_frame = self.max_frame_length();
        let mut frame_lengths = Vec::with_capacity(length / DEFAULT_CHUNK + 1);
        let mut remaining = length;
        while remaining > 0 {
            let mut candidate = remaining.min(max_frame);
            let mut picked = 0;
            while candidate >= overhead {
                if self.frame_data_length(candidate).is_none() {
                    candidate -= 1;
                    continue;
                }
                let rest = remaining - candidate;
                if rest > 0 && rest < overhead {
                    candidate -= 1;
                    continue;
                }
                picked = candidate;
                break;
            }
            if picked == 0 {
                return Err(invalid(format!("cannot frame {length} padding bytes")));
            }
            frame_lengths.push(picked);
            remaining -= picked;
        }
        Ok(frame_lengths)
    }
}

impl Turn {
    /// `paddingTurnAcceptsLength`.
    #[allow(dead_code)]
    pub(crate) fn accepts(&self, total: usize) -> bool {
        match &self.length {
            Some(range) => range.contains(&total),
            None => self
                .variants
                .iter()
                .any(|variant| variant.chunks.iter().sum::<usize>() == total),
        }
    }

    /// `selectPaddingVariant` and the chunking of `writePaddingTurn`, after
    /// `prefix` bytes another packet already took from the turn. The returned
    /// length is the bytes left for this turn's frames, not counting the
    /// prefix.
    pub(crate) fn plan(&self, prefix: usize) -> io::Result<Plan> {
        if self.variants.is_empty() {
            let range = self
                .send
                .as_ref()
                .or(self.length.as_ref())
                .ok_or_else(|| invalid("padding turn without lengths"))?;
            let record = pick(range)
                .checked_sub(prefix)
                .filter(|record| *record >= 1)
                .ok_or_else(|| invalid("padding turn too short for its prefix"))?;
            let chunk = match &self.write_chunk {
                None => DEFAULT_CHUNK,
                Some(range) => pick(range),
            };
            let chunks: Vec<usize> = (0..record)
                .step_by(chunk)
                .map(|start| chunk.min(record - start))
                .collect();
            let mut delays = vec![self.chunk_delay.clone(); chunks.len()];
            delays[0] = None;
            return Ok((record, chunks, delays));
        }
        let variant = &self.variants[rand::thread_rng().gen_range(0..self.variants.len())];
        // The prefix must cover whole chunks at the start: `trimPaddingPrefix`.
        let (mut remaining, mut first) = (prefix, 0);
        while first < variant.chunks.len() && remaining > 0 {
            remaining = remaining
                .checked_sub(variant.chunks[first])
                .ok_or_else(|| invalid(format!("prefix length {prefix} splits chunk {first}")))?;
            first += 1;
        }
        if first == variant.chunks.len() {
            return Err(invalid(format!(
                "prefix length {prefix} leaves no padding record"
            )));
        }
        let chunks = variant.chunks[first..].to_vec();
        Ok((
            chunks.iter().sum(),
            chunks,
            variant.delays[first..].to_vec(),
        ))
    }

    /// Writes one local turn as custom payload frames on `channel`.
    async fn write<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        conn: &mut Conn<S>,
        prefix: usize,
        channel: &str,
        packet_id: i32,
    ) -> io::Result<()> {
        pause(&self.start_delay).await;
        let (payload_len, chunks, delays) = self.plan(prefix)?;
        if chunks.is_empty() {
            return Err(invalid("padding turn without chunks"));
        }
        debug_assert_eq!(chunks.iter().sum::<usize>(), payload_len);
        let framing = Framing::new(channel);
        for (chunk, delay) in chunks.iter().zip(&delays) {
            pause(delay).await;
            for frame_length in framing.plan(*chunk)? {
                let data_length = framing
                    .frame_data_length(frame_length)
                    .ok_or_else(|| invalid(format!("cannot frame {frame_length} padding bytes")))?;
                let mut data = Vec::with_capacity(1 + channel.len() + data_length);
                string(&mut data, channel);
                data.resize(data.len() + data_length, 0);
                conn.write_packet(packet_id, &data).await?;
            }
        }
        Ok(())
    }
}

/// `paddingScheduleFromConfig` builds the complete schedule from configured
/// turns, bounded at build time so one handshake cannot ask for unbounded
/// padding.
pub(crate) fn configured_schedule(paddings: &[XmcPadding]) -> io::Result<Vec<Turn>> {
    if paddings.len() > MAX_PADDING_TURNS {
        return Err(invalid(format!(
            "too many padding turns: {} (at most {MAX_PADDING_TURNS})",
            paddings.len()
        )));
    }
    let mut total_length = 0usize;
    let mut total_delay = 0u64;
    let mut schedule = Vec::with_capacity(paddings.len());
    for (i, padding) in paddings.iter().enumerate() {
        if padding.length_min < 1 || padding.length_max < padding.length_min {
            return Err(invalid(format!("invalid padding length range at turn {i}")));
        }
        if padding.length_max > MAX_TURN {
            return Err(invalid(format!(
                "padding turn {i} is too long: {}",
                padding.length_max
            )));
        }
        if padding.delay_min > padding.delay_max {
            return Err(invalid(format!("invalid padding delay range at turn {i}")));
        }
        let delay_max_ms = padding.delay_max.as_millis() as u64;
        total_length = total_length
            .checked_add(padding.length_max)
            .ok_or_else(|| invalid("padding turns are too long in total"))?;
        if total_length > MAX_PADDING_TOTAL_LENGTH {
            return Err(invalid(format!(
                "padding turns are longer than {MAX_PADDING_TOTAL_LENGTH} bytes in total"
            )));
        }
        total_delay = total_delay
            .checked_add(delay_max_ms)
            .ok_or_else(|| invalid("padding pauses are too long in total"))?;
        if total_delay > MAX_PADDING_SCHEDULE_DELAY_MS {
            return Err(invalid(format!(
                "padding pauses are longer than {MAX_PADDING_SCHEDULE_DELAY_MS} ms in total"
            )));
        }
        schedule.push(Turn {
            client_sends: padding.client_sends,
            length: Some(padding.length_min..=padding.length_max),
            variants: Vec::new(),
            start_delay: None,
            chunk_delay: None,
            write_chunk: None,
            send: None,
            delay: Some(padding.delay_min..=padding.delay_max),
        });
    }
    if !schedule.is_empty() && !schedule[0].client_sends {
        return Err(invalid(
            "first prefixed padding turn is not client-to-server",
        ));
    }
    Ok(schedule)
}

/// `runPaddingSchedule`: writes this side's turns and applies the configured
/// pauses. Peer padding is drained lazily by the stream, filtering frames on
/// the padding channel.
pub(crate) async fn run<S: AsyncRead + AsyncWrite + Unpin>(
    conn: &mut Conn<S>,
    schedule: &[Turn],
    client: bool,
    prefix: usize,
    padding_channel: &str,
    packet_id: i32,
) -> io::Result<()> {
    let first_prefix = if schedule.is_empty() {
        return Ok(());
    } else {
        prefix
    };
    if first_prefix > 0 && !schedule[0].client_sends {
        return Err(invalid(
            "first prefixed padding turn is not client-to-server",
        ));
    }
    for (i, turn) in schedule.iter().enumerate() {
        let prefix = if i == 0 { first_prefix } else { 0 };
        let sends = turn.client_sends == client;
        if !sends {
            if let Some(delay) = &turn.delay {
                let minimum = *delay.start();
                if !minimum.is_zero() {
                    tokio::time::sleep(minimum).await;
                }
            }
            continue;
        }
        if let Some(delay) = &turn.delay {
            let delay = pick(delay);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        turn.write(conn, prefix, padding_channel, packet_id)
            .await
            .map_err(|error| {
                io::Error::new(error.kind(), format!("write padding turn {i}: {error}"))
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
