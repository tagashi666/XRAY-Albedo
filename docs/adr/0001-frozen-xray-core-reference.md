# ADR 0001: Freeze Xray-core v26.12.22 and make config validation strict

- Status: Accepted
- Date: 2026-12-24
- Reference: Xray-core `v26.12.22`, commit
  `cb0b20ee851d7fd68a903756b0c6ae3cd6486349`, Go 1.27.3

## Context

`xray-rust` is a Rust core with Xray-style JSON configuration and an
embeddable client runtime. Its historical compatibility surface accepted
several nested outbound forms that Xray-core v26.12.22 removed, so the same
profile could pass this parser while the pinned reference rejected it. A
client-parity program needs one frozen, reproducible acceptance baseline before
runtime work expands.

## Decision

1. Freeze **Xray-core v26.12.22** (`cb0b20ee...`) as the sole reference for
   configuration acceptance and client behavior. Reference upgrades happen
   only in separate synchronization cycles, never incidentally during parity
   work.
2. Use **strict configuration validation by default**. Dropped legacy forms
   (`VLESS`/`VMess` `settings.vnext`, `Trojan`/`HTTP`/`SOCKS`
   `settings.servers`, and outbound `proxySettings`) are rejected with the
   pinned reference's removed-feature error. Shadowsocks
   `settings.servers` remains rejected in both modes.
3. Keep legacy parsing behind an explicit opt-in only:
   `ParseOptions { legacy_config: true }` / `ParseOptions::legacy()` in Rust,
   `--legacy-config` on `xray-rust run` and `xray-rust config check`. Default
   `parse_xray_json`, tooling validation, FFI loading after profile import,
   and CLI checks use strict mode.
4. Pin strict behavior with the differential corpus
   `tests/fixtures/strict-contract/config-verdicts.json`. The CI gate
   `scripts/check-strict-config-parity.sh` compares its recorded verdicts
   with the pinned reference binary and requires Rust tests to match strict
   verdicts while proving legacy acceptance requires the explicit opt-in.
5. Prioritize **Linux x86_64 (then arm64)** client-core, config, CLI and
   certification work. Server-side proxy protocols/inbounds/control APIs and
   Windows/macOS host integration are deferred to later programs; existing
   cross-platform builds remain best-effort and are not the parity target.

## Consequences

- Existing profiles using removed forms now fail default validation; users
  must migrate to the flat settings shape or explicitly opt in to legacy
  mode.
- New compatibility work is measured against one pinned source revision and
  one executable differential fixture.
- Known non-blocking differences (unknown-field acceptance and runtime wire
  semantics not yet ported) are tracked in
  [the parity matrix](../parity-matrix.md), not hidden by parser leniency.
