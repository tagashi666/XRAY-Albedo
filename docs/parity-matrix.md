# Client parity matrix (Linux first)

Reference frozen at **Xray-core v26.12.22**
(`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`, Go 1.27.3); see
[ADR 0001](adr/0001-frozen-xray-core-reference.md). This matrix tracks the
current client-parity program and keeps deferred work explicit. It describes
the supported client subset and known gaps; it does not claim full replacement
of Xray-core.

| Area | Stage | State | Evidence / remaining boundary |
| --- | --- | --- | --- |
| Reference pin & freeze | 0 | Done | Pin in `scripts/verify-oracle-fixtures.py`, CI checkouts and oracle modules; reference upgrades only in separate sync cycles |
| Strict config acceptance | 0 | Done | `crates/xray-config/src/parser.rs` (`ParseOptions`, default strict); removed VLESS/VMess `vnext`, Trojan/HTTP/SOCKS `servers`, and `proxySettings` rejected with pinned errors; Shadowsocks `servers` always rejected |
| Legacy compatibility opt-in | 0 | Done | Explicit `ParseOptions::legacy()` and CLI `--legacy-config` only; tested in `crates/xray-config/tests/strict_contract_tests.rs`, `crates/xray-cli/tests/config_tooling_tests.rs` and `cli_args_tests.rs` |
| Differential strict contract gate | 0 | Done | `tests/fixtures/strict-contract/config-verdicts.json`, `scripts/check-config-verdicts.py`, `scripts/check-strict-config-parity.sh`, CI `go-oracles` step |
| Canonical examples/importers | 0 | Done | `configuration_examples()` and VLESS profile importer emit flat v26.12.22 settings; config fixtures transformed to flat form |
| Unknown-field acceptance differences | Known gap | Not parity | Xray-core's Go decoders accept some unknown fields under `settings`; this parser rejects them at its grammar boundary (`docs/xray-core-differences.md`). Strict removed-feature contract does not change this |
| XDRIVE wire format | 1 | Done for client protocol | `XDRVSL07/08` frames, lazy rings, `generateIds`, tagged media bodies, Google Drive HTTP/2/HTTP/3 slots, S3 delete ordering and template pagination are ported. Live Drive tests in `scripts/check-xdrive-interop.sh` pass against pinned Xray v26.12.22; broader HTTP/2 Chromium tuning and Drive retry pacing remain shared client-layer follow-ups |
| XMC runtime | 1 | Gap | `protocolVersion`, `noPadding`, padding/channel/Yggdrasil settings parsed/validated but runtime uses legacy login |
| TURN finalmask | 1 | Gap | Parsed configuration; wire execution not yet implemented |
| XHTTP `h2Params` runtime | 1 | Gap | Accepted config surface; full wire semantics not synchronized |
| Vision record boundaries | 1 | Gap | Not synchronized with v26.12.22 |
| Chromium TLS/QUIC impersonation defaults & uTLS profiles | 1 | Gap | ChromeParrot/QUIC defaults partly synced (`quic-go` pin, trust anchors) but full Chromium TLS/QUIC and uTLS profile set not synchronized |
| Client data plane (local inbounds/outbounds) | 2 | Partial / planned | Existing SOCKS/HTTP/TUN/TPROXY/dokodemo/loopback and client outbounds; remaining full client parity for v26.12.22 to be completed in Stage 2 |
| CLI & local control plane | 3 | Partial / planned | `run`, `config check/contract/example` exist; full Xray-compatible CLI/control surface planned in Stage 3 |
| Certification, performance, hardening, release | 4 | Planned | Linux first; device evidence and release gates remain separate |
| Server-side proxy protocols/inbounds, reverse portal/response commands, server APIs | Deferred | Out of scope now | User decision: defer server parity to a later program; repository has client-side compatibility only |
| Windows/macOS/Android host integration | Deferred | Out of scope now | Linux x86_64 then arm64 client parity first; existing cross builds remain best-effort |
| Reference upgrades beyond v26.12.22 | Separate cycles | Out of scope now | No partial version chasing during this program |
