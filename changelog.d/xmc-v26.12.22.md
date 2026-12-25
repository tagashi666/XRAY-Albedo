# XMC client parity with Xray-core v26.12.22

- Added the 1.21.1 through 26.3 protocol table (767..=777), the cached
  Minecraft status probe used when `protocolVersion` is unset, fallback to the
  newest row, and probe-cache invalidation on protocol-rejection disconnects.
- Reworked the client login into the protocol loop: Encryption Request,
  optional Set Compression framing, login custom query and cookie answers,
  disconnect diagnostics, Login Finished property parsing and the 26.2+
  connection session id. The stream uses the compressed framing when
  negotiated and answers configuration keep-alives, pings and cookies and
  reports disconnect reasons.
- Implemented `dataChannel`, `paddingChannel` and `paddings` runtime behavior:
  framed startup padding as configuration-state custom payload packets, the
  built-in preset and configured schedules with bounded turns, delays and
  totals; channels are validated as resource locations.
- Implemented Yggdrasil authentication: authenticate/refresh/join, token cache
  and forbidden retry, metadata public-key retrieval, RSA-SHA1 texture
  verification, and session join using the handshake digest.
- Added regression tests for protocol rows/probe/fallback, compression across
  both directions, custom channels, padding frame sizing/bounds, query/cookie/
  ping/disconnect handling, Yggdrasil HTTP and login, and extended the pinned
  v26.12.22 live interop checks with custom channels, configured and default
  padding and status probing.
- Remaining follow-up: client write-side 50 ms tick coalescing/idle padding
  frame timing; frames remain format-compatible with the upstream server.
