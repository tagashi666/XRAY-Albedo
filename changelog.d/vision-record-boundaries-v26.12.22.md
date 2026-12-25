# Vision record boundaries parity with Xray-core v26.12.22

- Ported `tlsRecordEnd` and Vision writer record tracking
  (`recordRemaining`/`recordType`) into `crates/xray-proxy/src/vless/vision_stream.rs`.
  Writes record the exact inner TLS record state across calls, handle
  handshake/non-TLS/partial-header/partial-record cases like Go's
  `tlsRecordEnd`, and split writes at the last complete application-data
  record boundary.
- Padded prefixes now end with `Direct` (XTLS enabled) or `End`, with trailing
  bytes after the boundary forwarded unpadded; when XTLS is enabled the padded
  prefix is flushed and the trailing bytes use direct writes. Existing
  read/unpadding, direct-mode and splice behavior are preserved.
- Added unit tests for all pinned `TestTlsRecordEnd` cases and all five
  `TestVisionWriterSwitchesOnBackToBackRecords` batch scenarios, plus a public
  `VisionStream` test covering a record spanning writes and an in-write
  boundary with a trailing partial record sent raw.
- Documented the ported behavior and the remaining Rust streaming-frame-sizing
  difference (no Go 8 KiB `ReshapeMultiBuffer` buffer pooling).
