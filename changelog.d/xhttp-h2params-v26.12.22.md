# XHTTP h2Params runtime parity with Xray-core v26.12.22

- Preserve `xhttpSettings.h2Params` (and `splithttpSettings`/`extra`
  replacement/independent `downloadSettings`) as raw JSON text at config
  check, including duplicate keys inside the raw value, without rejecting
  invalid field shapes there. The H2 dial decoder processes duplicate object
  keys in Go order (for example `CountError:false` followed by a null still
  fails before dialing).
- Added a Go-compatible `http.HTTP2Config` decoder run at H2/auto dial:
  case-insensitive Go field names, unknown-field ignore, scalar null as zero,
  int/int32/uint32 wrapping and overflow errors, `time.Duration` nanoseconds,
  `CountError` null-only func handling, Chromium defaults, and dial-time
  `failed to parse HTTP2Config` errors; H1 and H3 ignore `h2Params`.
- Applied Chromium v26.12.22 HTTP/2 client defaults and overrides: opening
  SETTINGS (header table 64 KiB, push off, stream window 6 MiB, max frame
  omitted at 16 KiB, header list 256 KiB), 15 MiB connection window, decoder/
  encoder header table limits, max frame size clipping, stream/connection
  windows, ping timeouts, write byte timeout, and strict max-concurrent-request
  waiting across an existing connection.
- Kept the Rust-only `h2StreamReceiveWindow` extension and constrained-host
  adaptive read gate; explicit overrides take precedence. Documented the
  remaining Chromium arrival-time connection-credit hold/refund nuance.
- Added parser, decoder, wire SETTINGS/WINDOW_UPDATE, dial-error, H1/H3 ignore
  and strict-concurrency tests and updated the published config contract/docs.
