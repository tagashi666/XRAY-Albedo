# Stage 1 follow-up pass: XMC ticks, TURN sockopt, template singleflight

- XMC: added a 50 ms tick batching path (4 MiB queued bound, 24 KiB
  data frames, 1-byte padding frame per tick, Flush immediate) with tests for
  coalescing/idle padding; immediate flush is retained when no reader polls
  the stream, so a standalone background tick task remains a follow-up.
- TURN: TurnConfig now accepts optional SocketOptions, applies them to the
  allocation UDP socket and receives them from carrier sockopt compilation.
- XDRIVE template: added shared token refresh singleflight with permanent
  error propagation (4xx except 408/429, malformed token, response cap) via
  StorageError::Permanent.
- Still open from the requested list: XHTTP H2 refundOnArrival, XDRIVE
  metadata/priority/media lane pacing and server-date/Retry-After retry, TURN
  allocation rebind on network change, and unknown-field parity with Go.
