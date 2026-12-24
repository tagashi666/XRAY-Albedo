- Strict configuration validation is now the default against the frozen
  Xray-core v26.12.22 reference: removed VLESS/VMess `settings.vnext`,
  Trojan/HTTP/SOCKS `settings.servers`, and outbound `proxySettings` fail with
  the reference removed-feature diagnostics. Existing profiles can opt in
  explicitly with `ParseOptions::legacy()` or CLI `--legacy-config`;
  Shadowsocks `settings.servers` remains rejected in every mode. Canonical
  examples, VLESS profile import, and config fixtures now emit flat settings.
  A differential strict-contract fixture and CI gate
  (`scripts/check-strict-config-parity.sh`) recheck verdicts against the
  pinned Xray-core v26.12.22 binary.
