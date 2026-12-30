//! The gRPC message framing Xray's `Hunk` rides in.
//!
//! `message Hunk { bytes data = 1; }` (`Xray-core/transport/internet/grpc/
//! encoding/stream.proto:6-8`) behind gRPC's own five-byte prefix, so one
//! write of N bytes is: a compression flag, a big-endian u32 length, the
//! protobuf tag `0x0a`, a varint length, and the payload. Overhead is seven
//! bytes below 128 and eight below 16384.
//!
//! Xray's write side (`encoding/hunkconn.go:131-140`, `Write`) hands the
//! whole buffer straight to `hc.Send(&Hunk{Data: buf[:]})` for every write,
//! including a zero-length one — nothing on that path special-cases an empty
//! slice. But proto3 `bytes` fields have *implicit* presence: a value of
//! length zero is the field's default and generated marshalling code skips
//! it rather than emitting an empty entry. The generated `Hunk` field has no
//! `optional` keyword (`stream.pb.go:26`, tag `protobuf:"bytes,1,opt,name=
//! data,proto3"` — proto3's plain `opt`, not `oneof`-backed presence), so
//! protobuf-go's field-coder table selects the "NoZero" coder for it:
//! `!fd.HasPresence()` routes `BytesKind` to `coderBytesNoZero`
//! (`google.golang.org/protobuf@v1.36.11/internal/impl/codec_tables.go:
//! 200,273-278`), whose `appendBytesNoZero` returns the buffer untouched
//! when `len(v) == 0` (`codec_gen.go:5477-5485`), never writing the tag byte.
//! So an empty write serializes to a *zero-length* Hunk message: still a real
//! gRPC frame (length 0 in the five-byte prefix), just with no protobuf body
//! after it — not `0a 00`, which would claim a present-but-empty field.
//!
//! Everything above is the `Tun` RPC. `TunMulti` carries `MultiHunk`, a
//! different message, and the difference reaches only the read side: see
//! [`HunkMode`] for what it is, and [`encode_hunk`] for why one encoder still
//! serves both.

/// Which of Xray's two tunnel messages a call carries.
///
/// `multiMode` is not a different `:path` with the same payload behind it: the
/// two RPCs carry different messages. `rpc Tun` streams `Hunk`, whose `data` is
/// a singular `bytes`; `rpc TunMulti` streams `MultiHunk`, whose `data` is
/// `repeated bytes` (`Xray-core/transport/internet/grpc/encoding/
/// stream.proto:6-17`). On the read side that is the whole difference:
/// `MultiHunkReaderWriter.forceFetch` takes `hunk.Data` as a `[][]byte` and
/// `ReadMultiBuffer` walks every element of it (`encoding/multiconn.go:
/// 71-113`), so in multi mode each occurrence of field 1 is payload, where in
/// single mode only the last one is.
///
/// It is a constructor argument of [`HunkDecoder`] rather than a setter, and
/// the same value picks the `:path` in [`grpc_request_path`],
/// because the two must agree: a decoder in single mode on a `TunMulti` call
/// drops every chunk of a message bar its last, with no error and nothing
/// logged. `h2client::GrpcCall` is where the one value is derived and the pair
/// travels together.
///
/// [`grpc_request_path`]: super::test_only::grpc_request_path
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HunkMode {
    /// `rpc Tun (stream Hunk)`.
    Single,
    /// `rpc TunMulti (stream MultiHunk)`.
    Multi,
}

/// `payloadLen + sizeLen` (`grpc@v1.81.0/rpc_util.go:858-860`).
const GRPC_HEADER_LEN: usize = 5;

/// No varint of a `usize` is longer, so one fixed-size scratch array holds any
/// of them.
const MAX_VARINT_LEN: usize = 10;

/// grpc-go's `defaultClientMaxReceiveMessageSize`
/// (`grpc@v1.81.0/clientconn.go:141`). Xray installs no `MaxCallRecvMsgSize`
/// call option anywhere under `transport/internet/grpc/`, so the stock client
/// default is what a real Xray peer holds itself to and what we hold it to.
const MAX_RECEIVE_MESSAGE_SIZE: usize = 1024 * 1024 * 4;

/// A single legal gRPC message may be 4 MiB, but one such response must not
/// make every later small read on that stream carry a 4 MiB allocation. Small
/// framing bursts keep their allocation; unusually large spent buffers are
/// released once they no longer hold useful bytes.
const MAX_RETAINED_DECODER_CAPACITY: usize = 64 * 1024;

/// The largest payload one `Hunk` may carry, which
/// [`GrpcStream::poll_write`](super::test_only::GrpcStream) clamps every write
/// to.
///
/// The bound is the peer's receive cap rather than gRPC's own `u32` length
/// prefix, because that is the one a real call reaches: an Xray gRPC inbound is
/// a stock grpc-go server — nothing under `Xray-core/transport/internet/grpc/`
/// installs a `MaxRecvMsgSize` — so it holds a message to
/// `defaultServerMaxReceiveMessageSize` (`grpc@v1.81.0/server.go:60,191`) and
/// answers a longer one with `ResourceExhausted`, ending the RPC. Our own
/// decoder refuses one on the same grounds, so an unclamped write could frame a
/// message neither end would read.
///
/// Five bytes below the cap: the protobuf tag, plus the four-byte varint a
/// length this size takes. [`encode_hunk`] of exactly this many bytes therefore
/// produces a body of exactly the cap.
pub const MAX_HUNK_PAYLOAD_LEN: usize = MAX_RECEIVE_MESSAGE_SIZE - 5;

/// Writes `value` into `out` and reports how many bytes it took.
///
/// The width is wanted before the message is assembled, because it is what
/// makes the buffer exactly the right size — see [`encode_hunk`]. Encoding
/// into scratch and measuring is the only derivation of it there is: computing
/// the width a second way, to size the buffer, would be a second opinion that
/// need only disagree once, after an edit to either, to leave the length
/// prefix describing a body that is not there.
fn put_varint(out: &mut [u8; MAX_VARINT_LEN], mut value: usize) -> usize {
    let mut width = 0;
    while value >= 0x80 {
        out[width] = (value as u8) | 0x80;
        width += 1;
        value >>= 7;
    }
    out[width] = value as u8;
    width + 1
}

/// Encodes one write as a single uncompressed `Hunk` message.
///
/// **The same bytes serve [`HunkMode::Multi`], which is why there is no
/// multi-mode encoder.** A `MultiHunk` carrying one element marshals to the
/// identical body: `appendBytesSlice` writes `0a <varint> <payload>` per
/// element (`protobuf@v1.36.11/internal/impl/codec_gen.go:5558-5565`), which
/// for one element is what the singular coder writes. An empty write matches
/// too, by a different route — that loop does *not* skip a zero-length element,
/// but `WriteMultiBuffer` never hands it one: it drops every zero-length buffer
/// before building the slice (`Xray-core/transport/internet/grpc/encoding/
/// multiconn.go:121-129`), so an empty `MultiBuffer` becomes `MultiHunk{Data:
/// [][]byte{}}`, over which the loop writes nothing at all, exactly as
/// `Hunk{Data: nil}` does. Checked by marshalling both with Xray's own
/// generated types.
///
/// **What is forgone is the batching**, and deliberately. Xray writes several
/// elements per message because the layer above hands it a `buf.MultiBuffer`
/// with several buffers already in it; `AsyncWrite::poll_write` is handed one
/// contiguous slice per call, so there is no batch here to pack. Making one
/// would mean holding a write back for a sibling that may never come, which
/// buys a few bytes of protobuf overhead at the cost of latency on a tunnel.
///
/// The buffer is allocated to the encoded size *exactly*, which is the whole
/// cost of the write path rather than tidiness: `Bytes::from(Vec<u8>)` adopts
/// the allocation as it stands when `len == cap` and otherwise boxes a
/// `Shared` header alongside it (`bytes-1.11.1/src/bytes.rs:960-979`), so a
/// buffer sized by a safe upper bound costs a second allocation on every
/// write. Measured with a counting global allocator over 10000 writes at 4,
/// 16 and 128 KiB: 1.00 allocations per write here against 2.00 for an
/// over-reserved `BytesMut`, at every size.
///
/// A `BytesMut` carried on the stream and split per write is the tempting way
/// to reach 0.00, and it is a trap: `BytesMut::split` is `split_to(len)`, which
/// `shallow_clone`s both halves onto one `Shared`
/// (`bytes-1.11.1/src/bytes_mut.rs:394-411,1061-1069`), so the stream keeps the
/// largest frame it ever encoded alive for as long as it lives while reporting
/// a `capacity()` of single digits.
///
/// The length prefix is written last, patched back over the placeholder from
/// what actually landed in the buffer rather than from the count that sized
/// it. The two agreeing is then the one thing worth asserting, and the
/// `len == cap` check below is exactly that assertion: a prefix that lied
/// about its body would corrupt the wire silently, since the decoder trusts it
/// to know where the message ends.
///
/// The one input this cannot frame is a payload past gRPC's `u32` length
/// prefix, and the guard for it lives in the caller rather than here:
/// [`GrpcStream::poll_write`](super::test_only::GrpcStream) clamps to
/// [`MAX_HUNK_PAYLOAD_LEN`] and returns the shorter count, which `AsyncWrite`
/// permits and `write_all` loops on. A transport crate in a proxy should not
/// crash on how large a caller's buffer is, and the clamp is three orders of
/// magnitude below the prefix's ceiling, so the assertion below is a statement
/// of that contract rather than a check anything is expected to reach.
pub fn encode_hunk(payload: &[u8]) -> Vec<u8> {
    let mut varint = [0u8; MAX_VARINT_LEN];
    let varint_len = put_varint(&mut varint, payload.len());

    // No tag, no varint for an empty payload: proto3 drops a zero-length
    // `bytes` field entirely (see the module doc), so the message body is
    // empty and only the five-byte gRPC prefix, with length 0, goes out.
    let sized_body = if payload.is_empty() {
        0
    } else {
        1 + varint_len + payload.len()
    };

    let mut out = Vec::with_capacity(GRPC_HEADER_LEN + sized_body);
    out.push(0x00); // uncompressed
    out.extend_from_slice(&[0x00; GRPC_HEADER_LEN - 1]); // length placeholder
    if !payload.is_empty() {
        out.push(0x0a); // field 1, wire type 2
        out.extend_from_slice(&varint[..varint_len]);
        out.extend_from_slice(payload);
    }

    let written_body = out.len() - GRPC_HEADER_LEN;
    debug_assert!(
        u32::try_from(written_body).is_ok(),
        "a Hunk body of {written_body} bytes cannot state its own length in gRPC's u32 prefix; \
         `poll_write` clamps every payload to {MAX_HUNK_PAYLOAD_LEN} bytes"
    );
    out[1..GRPC_HEADER_LEN].copy_from_slice(&(written_body as u32).to_be_bytes());
    debug_assert_eq!(
        out.len(),
        out.capacity(),
        "the sized body and the written body disagree, which both costs \
         `Bytes::from` an allocation and means the length prefix is wrong"
    );

    out
}

/// Reassembles `Hunk` messages from however the HTTP/2 layer chops the stream.
///
/// **An empty payload is not end of stream.** `encode_hunk(&[])` puts a real
/// five-byte, zero-body message on the wire (see the module doc), and Xray's
/// own reader treats it as a legal zero-byte read: `HunkReaderWriter.Read`
/// fetches the hunk, `copy(buf, h.buf[0:])` copies nothing and it returns
/// `(0, nil)` (`Xray-core/transport/internet/grpc/encoding/hunkconn.go:
/// 91-105`). In Rust `Ok(0)` out of an `AsyncRead` means EOF instead, so
/// whatever wrapper sits above this decoder must *not* forward an empty
/// payload to its caller as a completed read — it has to loop and ask for the
/// next message. Translating one into EOF would tear down a live tunnel the
/// moment a peer flushed an empty write.
///
/// **The mode is not defaulted.** There is no `Default` impl and no setter, so
/// a decoder cannot exist without being told which message it is reading; see
/// [`HunkMode`] for what the wrong answer costs.
#[derive(Debug)]
pub struct HunkDecoder {
    mode: HunkMode,
    buffer: Vec<u8>,
    consumed: usize,
}

impl HunkDecoder {
    pub fn new(mode: HunkMode) -> Self {
        Self {
            mode,
            buffer: Vec::new(),
            consumed: 0,
        }
    }

    // Reserve room while the HTTP/2 chunk is still charged to its read
    // gate. Never double a near-complete 4 MiB Hunk for its final bytes.
    pub(super) fn push_charged(
        &mut self,
        bytes: &[u8],
        charge: &mut crate::mobile_budget::Reservation,
    ) -> bool {
        let needed = self.buffer.len().saturating_add(bytes.len());
        let target = if needed > self.buffer.capacity() {
            needed
                .next_power_of_two()
                .min(MAX_RECEIVE_MESSAGE_SIZE + GRPC_HEADER_LEN)
                .max(needed)
        } else {
            self.buffer.capacity()
        };
        // The stream delivers decoded bytes in place. Compacting a spent
        // large Hunk may still need a copy of the last DATA frame's tail.
        let overlap = if target > MAX_RETAINED_DECODER_CAPACITY {
            bytes.len()
        } else {
            0
        };
        if !charge.try_grow((target + overlap).saturating_sub(charge.bytes())) {
            return false;
        }
        if target > self.buffer.capacity() {
            self.buffer.reserve_exact(target - self.buffer.len());
        }
        self.push(bytes);
        true
    }

    pub(super) fn discard(&mut self) {
        self.buffer = Vec::new();
        self.consumed = 0;
    }

    pub(super) fn retained(&mut self) -> usize {
        if self.buffer.is_empty() {
            self.buffer = Vec::new();
        }
        self.buffer.capacity()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// Fast path for a complete one-field Hunk in one DATA frame. Both
    /// protobuf modes interpret a single field identically. Any tail, other
    /// fields, compression, or split prefix goes through the full decoder.
    pub(super) fn whole_hunk<'a>(&self, chunk: &'a [u8]) -> Option<&'a [u8]> {
        if self.buffered_len() != 0 {
            return None;
        }
        let range = Self::canonical_range(chunk)?;
        (range.end == chunk.len()).then(|| &chunk[range])
    }

    /// Recognize a single field only when both the complete gRPC body
    /// and its exact protobuf length are present. A coalesced HTTP/2 DATA
    /// frame or a message split across many frames can use the same path.
    fn canonical_range(chunk: &[u8]) -> Option<std::ops::Range<usize>> {
        if chunk.len() < 8 || chunk[0] != 0 || chunk[5] != 0x0a {
            return None;
        }
        let size = u32::from_be_bytes(chunk[1..5].try_into().ok()?) as usize;
        if !(3..=MAX_RECEIVE_MESSAGE_SIZE).contains(&size) || size > chunk.len() - GRPC_HEADER_LEN {
            return None;
        }
        let end = GRPC_HEADER_LEN + size;
        let (length, width) = read_varint(&chunk[6..end]).ok()?;
        let start = 6 + width;
        (start < end && length == (end - start) as u64).then_some(start..end)
    }

    pub(super) fn next_canonical(&mut self) -> Option<std::ops::Range<usize>> {
        // After a large message, compact its tail and refund the spent
        // allocation before even a small part of the next message waits.
        if self.consumed != 0 && self.buffer.capacity() > MAX_RETAINED_DECODER_CAPACITY {
            return None;
        }
        let range = Self::canonical_range(&self.buffer[self.consumed..])?;
        let start = self.consumed + range.start;
        self.consumed += range.end;
        Some(start..self.consumed)
    }

    /// Keep a partially delivered message in the input allocation. The
    /// stream drains this range before appending any more DATA. In a DATA
    /// frame containing many Hunks, advance a cursor instead of shifting
    /// the entire tail on every read.
    pub(super) fn next_range(&mut self) -> Result<Option<std::ops::Range<usize>>, String> {
        if let Some(range) = self.next_canonical() {
            return Ok(Some(range));
        }
        let Some((bytes, length)) = self.parse_message()? else {
            self.compact();
            return Ok(None);
        };
        let start = self.consumed + GRPC_HEADER_LEN;
        self.consumed += length;
        Ok(Some(start..start + bytes))
    }

    pub(super) fn slice(&self, range: std::ops::Range<usize>) -> &[u8] {
        &self.buffer[range]
    }

    pub(super) fn delivered(&mut self) {
        if self.consumed == self.buffer.len()
            || self.buffer.capacity() > MAX_RETAINED_DECODER_CAPACITY
        {
            self.compact();
        }
    }

    /// The next complete message's payload, or `None` when more bytes are
    /// needed. `Err` means the stream is unusable, not that it stalled.
    ///
    /// The error stays a `String` rather than becoming
    /// `TransportError::Grpc`, which now exists: this decoder is pure framing
    /// with nothing transport-shaped to say, and `GrpcStream` is where the
    /// message picks up its `io::Error` wrapper anyway. The sibling decoder
    /// returns `TransportError::WebSocketProtocol`
    /// (`websocket_frame.rs:next_event`) only because it was written before
    /// there was a caller to hold that concern.
    pub fn next_payload(&mut self) -> Result<Option<Vec<u8>>, String> {
        let Some((bytes, length)) = self.parse_message()? else {
            self.compact();
            return Ok(None);
        };
        let start = self.consumed + GRPC_HEADER_LEN;
        if length > MAX_RETAINED_DECODER_CAPACITY {
            // Transfer the input allocation to the pending reader. Only
            // the tail of the same HTTP/2 DATA frame needs a new buffer.
            self.buffer.copy_within(start..start + bytes, 0);
            let tail = self.buffer.split_off(self.consumed + length);
            let mut payload = std::mem::replace(&mut self.buffer, tail);
            self.consumed = 0;
            payload.truncate(bytes);
            return Ok(Some(payload));
        }
        let payload = self.buffer[start..start + bytes].to_vec();
        self.consumed += length;
        self.compact();
        Ok(Some(payload))
    }

    /// How many bytes of a message that has not finished arriving the decoder
    /// is holding.
    ///
    /// `Ok(None)` alone cannot tell "the peer has sent whole messages and
    /// stopped" from "a Hunk arrived cut in half": both stall identically, so
    /// an `AsyncRead` wrapper that only watched `next_payload` would report a
    /// clean EOF over a truncated message and silently drop it. grpc-go draws
    /// the line — an `io.EOF` landing part-way through the five-byte header
    /// becomes `io.ErrUnexpectedEOF`
    /// (`grpc@v1.81.0/internal/transport/transport.go:360-380`), and so does
    /// one landing inside a body the header already promised
    /// (`rpc_util.go:787-792`). `GrpcStream` draws it the same way: a non-zero
    /// count when the h2 stream ends is truncation, not EOF.
    pub fn buffered_len(&self) -> usize {
        self.buffer.len() - self.consumed
    }

    /// Drops the bytes already handed out, so a long-lived stream does not
    /// grow its buffer without bound.
    fn compact(&mut self) {
        if self.consumed == 0 {
            return;
        }

        let remaining = self.buffer.len() - self.consumed;
        if remaining == 0 {
            if self.buffer.capacity() > MAX_RETAINED_DECODER_CAPACITY {
                self.buffer = Vec::new();
            } else {
                self.buffer.clear();
            }
            self.consumed = 0;
            return;
        }

        if self.buffer.capacity() > MAX_RETAINED_DECODER_CAPACITY
            && remaining <= self.buffer.capacity() / 2
        {
            let mut compact = Vec::with_capacity(remaining);
            compact.extend_from_slice(&self.buffer[self.consumed..]);
            self.buffer = compact;
        } else {
            self.buffer.copy_within(self.consumed.., 0);
            self.buffer.truncate(remaining);
        }
        self.consumed = 0;
    }

    fn parse_message(&mut self) -> Result<Option<(usize, usize)>, String> {
        let bytes = &mut self.buffer[self.consumed..];
        if bytes.len() < GRPC_HEADER_LEN {
            return Ok(None);
        }

        // Both checks below run off the header alone, before the body is
        // waited for, mirroring `recvMsg`: it reads the five bytes, rejects an
        // over-long length, and only then calls `p.r.Read(int(length))`
        // (`grpc@v1.81.0/rpc_util.go:771-794`). Deferring either to "once the
        // body arrives" would let a peer make us hold an arbitrary buffer by
        // declaring a length it never sends.
        match bytes[0] {
            0 => {}
            // `checkRecvPayload` refuses `compressionMade` outright when the
            // response carried no `grpc-encoding`, which ours never does:
            // "compressed flag set with identity or empty encoding"
            // (`grpc@v1.81.0/rpc_util.go:894-906`).
            1 => {
                return Err(
                    "gRPC message has the compressed flag set but no grpc-encoding was \
                     negotiated"
                        .to_owned(),
                )
            }
            format => return Err(format!("unexpected gRPC payload format {format}")),
        }

        let length = u32::from_be_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        if length > MAX_RECEIVE_MESSAGE_SIZE {
            return Err(format!(
                "gRPC message of {length} bytes exceeds the {MAX_RECEIVE_MESSAGE_SIZE} byte \
                 receive limit"
            ));
        }

        let total = GRPC_HEADER_LEN + length;
        if bytes.len() < total {
            return Ok(None);
        }

        Ok(Some((
            parse_hunk(&mut bytes[GRPC_HEADER_LEN..total], self.mode)?,
            total,
        )))
    }
}

/// The body of a `Hunk` or a `MultiHunk`: field 1 is the payload, everything
/// else is skipped.
///
/// **What `mode` decides is what a *repeated* field 1 means**, and the two
/// answers are opposites because the two messages are:
///
/// * `Hunk.data` is a singular `bytes`, so protobuf-go assigns it —
///   `consumeBytesNoZero` does `*p.Bytes() = append(([]byte)(nil), v...)`
///   (`protobuf@v1.36.11/internal/impl/codec_gen.go:5489-5500`) — and the
///   earlier entry is overwritten: `0a 02 "hi" 0a 03 "yo!"` decodes to `"yo!"`.
///   Concatenating would put bytes into the tunnel that the Go peer never put
///   there, which for a byte stream is worse than matching a quirk: Xray
///   marshals one `Data` per `Hunk`, so a second entry already means we and the
///   peer disagree about the message.
/// * `MultiHunk.data` is `repeated bytes` (`Xray-core/transport/internet/grpc/
///   encoding/stream.proto:10-12`), so `consumeBytesSlice` *appends* —
///   `*sp = append(*sp, append(emptyBuf[:], v...))` (`codec_gen.go:5568-5580`)
///   — and the same body decodes to two elements. Every one of them is payload:
///   `forceFetch` keeps the whole `[][]byte` and `ReadMultiBuffer` walks it
///   into the `MultiBuffer` it returns (`encoding/multiconn.go:71-113`).
///   Dropping all but the last is the entire point of the mode, silently
///   discarded.
///
/// Both verified by unmarshalling the same bytes into Xray's own generated
/// types: `Hunk.Data` comes back `"yo!"`, `MultiHunk.Data` comes back
/// `["hi" "yo!"]`.
///
/// The elements are concatenated rather than handed over separately because
/// the layer above is a byte stream: `ReadMultiBuffer` feeds its elements to a
/// `cnc.Connection` that copies them out in order, and it skips the zero-length
/// ones (`multiconn.go:96-99`) — which concatenation does by construction.
///
/// One behaviour common to both messages: **a wire-type mismatch on field 1 is
/// not a parse error.** Both field coders return `errUnknown` for `wtyp !=
/// BytesType` (`codec_gen.go:5490-5492` and `:5570-5572`), and
/// `unmarshalPointerEager` then skips the value as an unknown field instead of
/// failing (`internal/impl/decode.go:218-231`). So it is handled here by the
/// same skip path as an unrecognised field number.
///
/// One deliberate divergence: wire type 3 (start group). protobuf-go walks the
/// group to its `EndGroupType` and skips it (`protowire/wire.go:130-153`),
/// which needs a recursive skipper and its own depth limit. Neither message has
/// a group in it, so a group here means the peer is not sending one of them,
/// and refusing is safer than recursing on its say-so.
fn parse_hunk(body: &mut [u8], mode: HunkMode) -> Result<usize, String> {
    // `MaxValidNumber` (`protobuf@v1.36.11/encoding/protowire/wire.go:24-27`),
    // enforced here because the decoder that unmarshals a `Hunk` enforces it:
    // `unmarshalPointerEager` parses every tag inline and refuses a field
    // number outside `MinValidNumber..=MaxValidNumber` with `errDecode`
    // (`internal/impl/decode.go:153-158`).
    //
    // **`protowire.ConsumeTag` is the more permissive reading and the wrong
    // one to match.** It checks only `num < MinValidNumber`, and `DecodeTag`
    // cuts at `MaxInt32` rather than at `MaxValidNumber`
    // (`wire.go:168-178,525-531`), so on its own it passes every number below
    // 2^31. Nothing on `proto.Unmarshal`'s path calls it. Checked rather than
    // reasoned: a body whose unknown field is numbered 2^29 comes back from
    // both `encoding.Hunk` and `encoding.MultiHunk` as "cannot parse invalid
    // wire-format data", and one numbered 2^29 - 1 unmarshals clean.
    const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;

    let mut data = 0;
    let mut cursor = 0;

    while cursor < body.len() {
        let (tag, width) = read_varint(&body[cursor..])?;
        cursor += width;

        let field = tag >> 3;
        if field == 0 || field > MAX_FIELD_NUMBER {
            return Err(format!("protobuf field number {field} is out of range"));
        }

        let wire_type = tag & 7;
        if wire_type == 2 {
            let (length, width) = read_varint(&body[cursor..])?;
            let start = cursor + width; // `read_varint` already proved it fits
            let end = usize::try_from(length)
                .ok()
                .and_then(|length| start.checked_add(length))
                .filter(|end| *end <= body.len())
                .ok_or_else(|| {
                    format!("protobuf field {field} declares {length} bytes, past the end of the gRPC message")
                })?;

            if field == 1 {
                // The one line the mode changes: `Hunk` assigns, `MultiHunk`
                // appends. See this function's doc for the two coders.
                if mode == HunkMode::Single {
                    data = 0;
                }
                // The destination lies entirely behind the unread fields.
                body.copy_within(start..end, data);
                data += end - start;
            }
            cursor = end;
            continue;
        }

        let value_width = match wire_type {
            // The varint's own bounds check is `read_varint`'s.
            0 => read_varint(&body[cursor..])?.1,
            1 => 8,
            5 => 4,
            other => return Err(format!("unsupported protobuf wire type {other}")),
        };
        cursor = cursor
            .checked_add(value_width)
            .filter(|end| *end <= body.len())
            .ok_or_else(|| {
                format!("protobuf field {field} runs past the end of the gRPC message")
            })?;
    }

    Ok(data)
}

/// protowire's `ConsumeVarint` (`protobuf@v1.36.11/encoding/protowire/
/// wire.go:267-365`): at most ten bytes, and the tenth carries one bit, so a
/// value wider than 64 bits is an overflow rather than a wrapped number.
/// Non-minimal encodings pass, as they do there.
///
/// The loop cannot fall through with ten bytes in hand — byte ten either has
/// no continuation bit, and returns, or exceeds 1, and overflows — so reaching
/// the end means the varint was truncated by the end of the message.
fn read_varint(bytes: &[u8]) -> Result<(u64, usize), String> {
    let mut value = 0u64;
    for (index, byte) in bytes.iter().take(10).enumerate() {
        if index == 9 && *byte > 1 {
            return Err("protobuf varint overflows 64 bits".to_owned());
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }

    Err("protobuf varint runs past the end of the gRPC message".to_owned())
}

#[cfg(test)]
mod memory_tests {
    use super::*;

    #[test]
    fn adjacent_single_field_hunks_keep_their_payloads_in_place_and_stop_before_errors() {
        let first = encode_hunk(&[1; 1024]);
        let second = encode_hunk(&[2; 300]);
        let invalid = [0, 0, 0, 0, 3, 10, 4, 3];
        for mode in [HunkMode::Single, HunkMode::Multi] {
            let mut decoder = HunkDecoder::new(mode);
            decoder.push(&first);
            decoder.push(&second);
            decoder.push(&invalid);
            let a = decoder.next_range().unwrap().unwrap();
            let b = decoder.next_canonical().unwrap();
            assert_eq!(decoder.slice(a), &[1; 1024]);
            assert_eq!(decoder.slice(b), &[2; 300]);
            assert_eq!(decoder.buffer[..first.len()], first);
            assert!(decoder.next_canonical().is_none());
            assert_eq!(decoder.buffered_len(), invalid.len());
            assert!(decoder.next_range().is_err());
        }
    }

    #[test]
    fn a_small_adjacent_hunk_cannot_keep_a_spent_large_message_alive() {
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        decoder.push(&encode_hunk(&vec![1; 128 << 10]));
        decoder.push(&encode_hunk(b"next"));
        assert_eq!(decoder.next_range().unwrap().unwrap().len(), 128 << 10);
        assert!(decoder.next_canonical().is_none());
        decoder.delivered();
        assert!(decoder.retained() <= MAX_RETAINED_DECODER_CAPACITY);
        let range = decoder.next_canonical().unwrap();
        assert_eq!(decoder.slice(range), b"next");
    }

    #[test]
    fn whole_hunk_requires_one_complete_message_and_no_buffered_prefix() {
        let frame = encode_hunk(&[0x5a; 512]);
        for mode in [HunkMode::Single, HunkMode::Multi] {
            let mut decoder = HunkDecoder::new(mode);
            assert_eq!(decoder.whole_hunk(&frame), Some(&frame[8..]));
            for end in 0..frame.len() {
                assert!(decoder.whole_hunk(&frame[..end]).is_none());
            }
            for offset in [0, 4, 5, 6] {
                let mut malformed = frame.clone();
                malformed[offset] ^= 1;
                assert!(decoder.whole_hunk(&malformed).is_none());
            }
            assert!(decoder
                .whole_hunk(&[frame.clone(), frame.clone()].concat())
                .is_none());
            assert!(decoder.whole_hunk(&encode_hunk(&[])).is_none());
            decoder.push(&frame[..1]);
            assert!(decoder.whole_hunk(&frame).is_none());
        }
    }

    #[test]
    fn in_place_reads_keep_message_boundaries_and_partial_tails() {
        let first = encode_hunk(&vec![0x41; 128 << 10]);
        let second = encode_hunk(b"next");
        let repeat = [0, 0, 0, 0, 6, 10, 1, 65, 10, 1, 66];
        for mode in [HunkMode::Single, HunkMode::Multi] {
            let mut decoder = HunkDecoder::new(mode);
            decoder.push(&first);
            decoder.push(&second[..3]);
            let range = decoder.next_range().unwrap().unwrap();
            assert_eq!(range.len(), 128 << 10);
            assert!(decoder.slice(range).iter().all(|&b| b == 0x41));
            decoder.delivered();
            assert_eq!(decoder.buffered_len(), 3);
            assert!(decoder.retained() <= MAX_RETAINED_DECODER_CAPACITY);
            assert!(decoder.next_range().unwrap().is_none());
            decoder.push(&second[3..]);
            decoder.push(&repeat);
            let range = decoder.next_range().unwrap().unwrap();
            assert_eq!(decoder.slice(range), b"next");
            decoder.delivered();
            let range = decoder.next_range().unwrap().unwrap();
            let expected: &[u8] = if mode == HunkMode::Single {
                b"B"
            } else {
                b"AB"
            };
            assert_eq!(decoder.slice(range), expected);
            decoder.delivered();
            assert_eq!(decoder.retained(), 0);
        }
    }

    #[test]
    fn charged_small_message_uses_one_allocation_of_credit() {
        use crate::mobile_budget::{Budget, Category};
        let budget = Budget::low_memory();
        let mut charge = budget.try_reserve(Category::Grpc, 0).unwrap();
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        let frame = encode_hunk(&[7; 8192]);
        assert!(decoder.push_charged(&frame, &mut charge));
        assert_eq!(charge.bytes(), decoder.buffer.capacity());
        let range = decoder.next_range().unwrap().unwrap();
        assert_eq!(decoder.slice(range), &[7; 8192]);
        decoder.delivered();
        charge.shrink_to(decoder.retained());
        assert_eq!(budget.snapshot().used, 0);
    }

    #[test]
    fn a_large_message_does_not_pin_its_allocation_for_the_stream_lifetime() {
        let payload = vec![0x5a; MAX_HUNK_PAYLOAD_LEN];
        let frame = encode_hunk(&payload);
        let mut decoder = HunkDecoder::new(HunkMode::Single);

        decoder.push(&frame);
        let decoded = decoder
            .next_payload()
            .expect("the frame must decode")
            .expect("the frame is complete");

        assert_eq!(decoded.len(), payload.len());
        assert_eq!(decoder.buffered_len(), 0);
        assert!(
            decoder.buffer.capacity() <= MAX_RETAINED_DECODER_CAPACITY,
            "spent 4 MiB frame retained {} bytes",
            decoder.buffer.capacity()
        );
    }

    #[test]
    fn compaction_preserves_a_second_message_already_in_the_buffer() {
        let first = encode_hunk(&vec![0x41; 128 * 1024]);
        let second_payload = b"next";
        let second = encode_hunk(second_payload);
        let mut decoder = HunkDecoder::new(HunkMode::Single);
        decoder.push(&first);
        decoder.push(&second);

        let decoded = decoder
            .next_payload()
            .expect("first frame")
            .expect("first complete");
        assert_eq!(decoded.len(), 128 * 1024);
        assert_eq!(
            decoder
                .next_payload()
                .expect("second frame")
                .expect("second complete"),
            second_payload
        );
    }
}
