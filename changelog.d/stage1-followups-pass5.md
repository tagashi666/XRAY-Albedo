# Stage 1 follow-ups: default Go unknown-key parity, XDRIVE pacing, Hysteria TURN rebind

- xray-config default strict mode now follows Go's `encoding/json` and ignores
  unknown object keys across root, outbound/inbound settings, stream/TLS/xhttp,
  finalmask, routing, DNS, observatory and related objects; explicit removed
  legacy forms, wrong types and missing required fields still fail. Explicit
  `ParseOptions::legacy()` keeps the published strict surface contract used by
  the legacy differential/tooling corpus.
- Updated config verdict fixtures and tests where unknown keys were previously
  a documented Rust-only rejection (MASQUE, XDRIVE, VLESS reverse, XHTTP
  download tooling, blackhole, freedom, HTTP inbound, loopback, Shadowsocks,
  Trojan URI and WireGuard).
- XDRIVE: GET requests share a 1/80 s pacing clock; timed-out/failed requests
  rotate to the next metadata/priority/media lane before retry; Retry-After
  seconds/HTTP-date tests cover server Date precedence.
- Hysteria with `carrier.turn` now keeps its carrier socket on network change
  when the TURN config follows `NetworkChanges` (the TURN allocation rebinds
  its own socket); without that signal it still fails closed.
- Converted CRLF to LF in `crates/xray-ffi/include/xray_ffi.h` and the Android
  reference `XrayVpnService.kt` so FFI header/Android artifact tests run on WSL.
