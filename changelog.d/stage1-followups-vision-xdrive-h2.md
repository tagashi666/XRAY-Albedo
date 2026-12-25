# Stage 1 follow-ups: Vision 8 KiB reshape and XDRIVE Chromium HTTP/2

- Vision: ported `ReshapeMultiBuffer`-equivalent 8 KiB chunking (split >=8171
  at the last TLS application-data start in 21..=8171 or 4096) and
  `XtlsPadding` padding clamp (`buf.Size - 21 - contentLen`) alongside the
  previously ported record-boundary state machine.
- XDRIVE: switched HTTP/2 opening settings to pinned Chromium v26.12.22
  defaults (HEADER_TABLE_SIZE 64 KiB, ENABLE_PUSH off, stream window 6 MiB,
  encoder table 4 KiB, header list 256 KiB, connection window 15 MiB, no
  default MAX_FRAME_SIZE) and updated the Go oracle fixture.
- Remaining follow-ups in the same Stage 1 pass: XMC 50 ms tick
  coalescing/idle padding, XHTTP H2 `refundOnArrival`, XDRIVE Drive retry/lane
  pacing and template singleflight/error classification, TURN non-protector
  socket options/rebind, unknown-field parity, and the remaining Chromium
  TLS/QUIC/uTLS audit.
