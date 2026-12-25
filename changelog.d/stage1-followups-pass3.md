# Stage 1 follow-ups: XMC background tick, H2 refund, Drive pacing, TURN rebind

- XMC: moved the 50 ms tick and wire writer to a background task. Writes
  without Flush/reader stay queued and leave on the tick in <=24 KiB data
  frames; idle ticks send a one-byte padding frame; Flush/answers drain
  immediately. Added a paused-time test for two writes, no Flush/reader,
  no data at 49 ms and one data packet plus padding at 50 ms.
- XHTTP H2: vendored h2 now implements Chromium `refundOnArrival`
  (`Builder::refund_on_arrival(hold)`), returning connection credit on DATA
  arrival and holding WINDOW_UPDATE at `window/2 - window/64`; stream credit
  is still returned on consumption and not double-refunded. Explicit
  `MaxReceiveBufferPerConnection >= 65535` disables it. `XRAY-PATCH.diff`
  was regenerated and verified with zero fuzz against the crates.io h2 0.4.20
  archive; vendor h2 tests pass (skipping missing upstream HPACK fixtures).
- XDRIVE Drive: added metadata/priority/media lanes (48/8/16 permits), moved
  slot media reads/writes to the media lane, honored Retry-After (seconds or
  HTTP date, preferring server Date) with growing 2 s..30 s cooldown and
  token-endpoint throttle cooldown; template lifetime cap matches pinned Go.
- TURN: network-change signal added to TurnConfig; a change opens a fresh
  protected socket, re-Allocates on the same server, clears stale relay/auth
  state, recreates permissions and channel bindings for active peers, and
  closes the allocation on failure (fail-closed). Tested with FakeTurn.
- Unknown fields: removed unknown-key rejection from VLESS/VMess/SOCKS/HTTP
  user objects, matching Go JSON decoding; other unknown-field surfaces remain
  strict and documented as the remaining parity gap.
