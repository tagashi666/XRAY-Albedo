# Xray-core v26.12.22 migration

Source baseline: Xray-core v26.11.9
(`676eaf66f8f05d4d558ee7a74b4736623d3feeb9`, Go 1.27.3).
Target: v26.12.22 (`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`), Go 1.27.3.
The range has 97 commits, 640 files and `+35519/-28506` lines. Dated benchmark
and device-result reports keep their original source identities; the active
oracle and CI pins now name the new tag and commit.

## Rust changes in this sync

- **`settings.multiplex` for VLESS and VMess** (`infra/conf/vless.go`,
  `vmess.go`): `maxInnerConns`, `xudpMaxInnerConns`, `maxReuseTimes`,
  `xudpMaxReuseTimes` and `xudpProxyUDP443`. Both zero disables multiplexing,
  reuse limits default to 1024 and negative values/policy typos fail. The
  runtime uses the exact `maxInnerConns` (no longer normalizing 0..128 to 128)
  and honors separate TCP/UDP reuse limits. The legacy top-level outbound
  `mux` is accepted with Xray's warning and ignored for every JSON value
  (including `42`, null and objects); only VLESS/VMess `settings.multiplex`
  enables Mux, and XDRIVE gets a default 128-child pool when it is absent.
  The previous Vision/XHTTP UDP-only Mux restrictions were removed.
- **Freedom `firewall` and `reply`** (`infra/conf/freedom.go`): `firewall`
  replaces deprecated `finalRules` (warned, with `firewall` taking precedence
  even when empty). Block rules accept `reply` (`none`, `http`, `custom`
  standard base64); `BlockedStream` now delivers the configured HTTP 403 or
  custom bytes before holding and discarding traffic. `proxyProtocol` is
  documented as deprecated in favor of the TCP mask.
- **TCP `proxy-protocol` finalmask**: settings accept `version` 1 or 2 with 0
  defaulting to 2 and reject other values or malformed shapes. The runtime
  now writes the v1/v2 TCP header on direct and chained carriers before the
  other masks (freedom's legacy `proxyProtocol` remains supported, avoiding a
  duplicate mask).
- **XMC additions** (`infra/conf/transport_finalmask.go`): `paddings`,
  `noPadding`, `dataChannel`, `paddingChannel`, `protocolVersion` (0 or
  767..=777) and `yggdrasil` (`api`, `username`/`password`, `player`, `allow`
  UUIDs) are parsed and validated. The client runtime now covers protocol rows
  767..=777 with a cached status probe and fallback, the login loop
  (compression, custom query, cookie request and disconnect), the 26.2+
  session id and profile properties, configured and built-in padding as
  custom payload frames on the padding channel, configured channels, and
  Yggdrasil authenticate/refresh/join/texture-signature verification. Live
  checks cover custom channels, configured/default padding, status probing and
  every TCP carrier against pinned v26.12.22. Client write-side 50 ms tick
  batching is implemented.
- **TURN finalmask** (`infra/conf/transport_finalmask.go`,
  `transport/internet/finalmask/turn`): `servers` (`server` normalized by
  `ParseServer`, `username`, `password`), `timeout` (ms), `lifetime` (s),
  `idle` (s) and `noChannelBind` are parsed and validated. The client runtime
  now executes the TURN mask on every UDP carrier: shared allocations per
  config with refcount and idle deallocation, server failover, long-term
  credential auth with stale-nonce retry, permissions, channel binds after
  four sends, Send/Data Indications and ChannelData, refresh/failure stop and
  configured timeout/lifetime/idle clamps. Xray-core v26.12.22 has no TURN
  server mask; wire behavior is verified against an independent Pion TURN
  server (`tools/turn-server`), the normalized exchange of pinned Xray-core's
  own TURN client is compared event-by-event with xray-rust's client through
  `tools/turn-trace` (`tests/fixtures/turn/wire-trace.jsonl`), and config
  verdicts against pinned Xray. mKCP over TURN is covered by both a
  non-ignored scripted-server test and the Pion live test.
- **XDNS `alphabet`**: a custom 32-character lower-case base32 alphabet is
  validated, stored from config into transport, and used by the runtime
  encoder/decoder for query names.
- **Browser masquerade defaults**: ported Xray-core v26.12.22's 16-day
  Chrome/Firefox version cadence (anchors 153/155, seven-day rollout and
  42-day late-update spread) and the `Edg/` separator space; refreshed the
  masquerade headers and version-distribution Go-oracle fixtures.
- **Documentation/tooling**: `docs/config-contract.json` was regenerated,
  tooling fixtures cover `settings.multiplex` and firewall `reply`, and active
  oracle/CI version pins were moved to `v26.12.22` / `cb0b20ee...`.

## Verification performed

- `cargo test --locked -p xray-config --tests`: all suites pass, including
  new tests for embedded `settings.multiplex`, firewall reply parsing,
  XMC/XDNS additions, XDNS custom alphabet, TCP `proxy-protocol`, TUN `guid`,
  decimal bandwidth units and the Shadowsocks `settings.servers` verdict
  corpus.
- `cargo test --locked -p xray-transport --lib`: **865 passed, 0 failed**,
  including the new custom-XDNS-alphabet and resolved-carrier PROXY-header
  tests; `stream_http_headers_tests` **23 passed**.
- `scripts/verify-oracle-fixtures.sh`: **55 of 55 fixtures reproduced** with
  Xray-core v26.12.22, including refreshed masquerade and gRPC fixtures.
- `python3 scripts/check-config-verdicts.py /root/xray-real/xray-26.12.22`
  recorded fresh v26.12.22 verdicts for the mux, masque and xdrive corpora and
  rechecked the Shadowsocks corpus (6 of 6).
- `cargo test --locked -p xray-core-rs --lib`: **987 passed, 0 failed, 4
  ignored**. `cargo check --locked --workspace --exclude xray-rust-fuzz` and
  strict clippy (`-D warnings -W clippy::perf -W clippy::suspicious`) and
  `cargo fmt --all -- --check` pass.
- Full workspace tests ran locally with all code suites passing; two
  xray-ffi mobile artifact checks require LF checkouts and fail only on a
  Windows CRLF working copy. The Stage 1 follow-up live gates for TURN, XMC,
  ChromeParrot, XDRIVE, XDNS DoH and realm were run against the pinned
  Xray-core v26.12.22 checkout (`check-turn-interop.sh`,
  `check-xmc-interop.sh`, `check-chrome-parrot-interop.sh`,
  `check-xdrive-interop.sh`, `check-xdns-interop.sh`,
  `check-realm-interop.sh`); see `docs/parity-matrix.md` for their evidence.
  The wider optional/ignored protocol live matrix remains as documented in
  `docs/verification.md`.

## Upstream v26.12.22 behaviour ported in this sync

- **VLESS encryption's 0-RTT ticket** (#7692) runs out on the wall clock, as
  the server's copy does. The monotonic clock stops while a phone sleeps, so
  the first connection after a long sleep offered a ticket the server had
  dropped, and failed. The client keeps the monotonic limit as well.
- **Vision** (#7452) follows the inner TLS records across writes and ends its
  padding on the last record boundary in a write. An upload whose writes never
  end on a boundary used to stay padded and encrypted twice to its end.
- **`random`** (#7432) draws from the five browsers that send an
  X25519MLKEM768 key share, on plain TLS as REALITY already did.
- **ALPS** (#7539): a hello that offers `http/1.1` alone goes without the
  `application_settings` extension `0x44cd`.
- Strict config validation now matches Xray-core v26.12.22 by default:
  Shadowsocks `settings.servers`, VLESS/VMess `settings.vnext`,
  Trojan/HTTP/SOCKS `settings.servers`, and outbound `proxySettings` are
  rejected with the reference removed-feature diagnostics. Supported legacy
  forms are accepted only with explicit opt-in (`ParseOptions::legacy()` /
  CLI `--legacy-config`); Shadowsocks `settings.servers` remains rejected even
  then. `tests/fixtures/strict-contract/config-verdicts.json` and
  `scripts/check-strict-config-parity.sh` are the Stage 0 differential gate.
  Top-level `mux` matches v26.12.22 (warning and ignore). XHTTP `h2Params`
  is preserved at config check and applied at H2/auto dial with Go
  `HTTP2Config`/Chromium v26.12.22 rules; see the [parity matrix](parity-matrix.md).
- Vision record boundaries and XHTTP `h2Params` runtime handling are now
  synchronized: the Vision writer tracks partial inner TLS records across
  writes, switches padding at the last complete application-data record
  boundary, chunks to 8 KiB with the pinned padding clamp, and forwards
  trailing bytes unpadded/direct, matching pinned `tlsRecordEnd`,
  `ReshapeMultiBuffer` and `VisionWriter` behavior (ports of all pinned
  record-end and back-to-back-record cases). Chromium TLS/QUIC/uTLS defaults
  are verified against pinned v26.12.22: every plain-TLS ClientHello in the
  fingerprint table is compared with the pinned uTLS oracle (random aliases
  against the modern pool; all three 360 profiles included), and ChromeParrot
  first flight/QUIC defaults pass the regenerated pinned oracle and live
  interop. Every legacy TLS 1.2 suite Go's crypto/tls implements is negotiated
  through the vendored shaped-rustls static-RSA patch and
  `xray-transport/src/tls12_legacy.rs`. The v26.12.22 decimal bandwidth
  units, `scMaxEachPostBytes` range checks, TUN `guid` validation, top-level
  `mux` ignoring, MASQUE AnyIP address defaults, browser masquerade header
  defaults and TCP `proxy-protocol` / XDNS `alphabet` runtime support are
  synchronized.
- XMC v26.12.22 padding/channel/protocol/Yggdrasil runtime behavior is
  implemented, including the client 50 ms tick batching. TURN finalmask
  parsing and the client UDP runtime are
  implemented and checked against pinned config verdicts, an independent
  Pion TURN server and a normalized wire-trace comparison with pinned
  Xray-core's own TURN client; pinned Xray-core has no TURN server mask for
  live comparison. Vision record boundaries are synchronized with pinned
  v26.12.22: partial inner TLS records span writes and padding switches at
  the last complete application-data record boundary, forwarding trailing
  bytes unpadded/direct; all pinned record-end and back-to-back-record cases
  are covered. XHTTP `h2Params` runtime is implemented with Chromium
  HTTP/2 defaults, Go JSON dial-time decoding, SETTINGS/window/timeout/strict
  concurrency and independent download settings; Chromium's arrival-time
  connection-credit hold/refund is implemented in the vendored `h2` fork.
  XDNS `alphabet`, proxy-protocol TCP headers, decimal bandwidth
  units, TUN `guid` validation and `scMaxEachPostBytes` range checks are
  applied.
