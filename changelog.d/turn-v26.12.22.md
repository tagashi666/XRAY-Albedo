# TURN finalmask client parity with Xray-core v26.12.22

- Added `turn` to the stream configuration model and parser: `servers`
  (`server` normalized by `ParseServer`, required `username`/`password`),
  `timeout`, `lifetime`, `idle`, `noChannelBind`, ordering as the last UDP
  mask, carrier checks and incompatibility checks.
- Implemented the client-only TURN UDP runtime: STUN framing, long-term
  MD5/HMAC-SHA1 MESSAGE-INTEGRITY, FINGERPRINT, XOR addresses, 401/438
  challenge and stale-nonce retry, allocation with server failover, shared
  allocations per config with refcounts and idle deallocation, permission
  renewal, channel binding after four sends, Send/Data Indication and
  ChannelData, 2 s refresh loop with failure stop, and timeout/lifetime/idle
  clamping.
- Integrated TURN with Hysteria, mKCP, XHTTP H3, MASQUE H3, XDRIVE H3,
  freedom and WireGuard, keeping `noise`, `header-custom`, `salamander`,
  `sudoku` and `mkcp-legacy` masks outside the relayed payload.
- Added parser vectors from `tools/turn-oracle`, pinned config verdicts,
  scripted TURN tests and live Pion TURN interop through
  `scripts/check-turn-interop.sh` (masked freedom-style UDP and masked mKCP).
  Xray-core has no TURN server mask, so wire tests use an independent Pion
  TURN server; this boundary is documented.
- Added a non-ignored masked-mKCP-over-TURN test over the in-process scripted
  TURN server and, for the live Pion test, an event-by-event normalized
  STUN/TURN wire-trace comparison (`tools/turn-trace`,
  `tests/fixtures/turn/wire-trace.jsonl`) between pinned Xray-core
  v26.12.22's own `finalmask/turn` client and xray-rust's client.
