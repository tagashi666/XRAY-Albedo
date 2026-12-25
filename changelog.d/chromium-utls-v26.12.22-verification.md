# Chromium TLS/QUIC and uTLS profile verification against v26.12.22

- Added `every_profile_plain_client_hello_matches_pinned_v26_12_22_oracle`
  (requires Go uTLS oracle) comparing every `XRAY_UTLS_FINGERPRINTS` entry's
  plain-TLS ClientHello shape with pinned Xray-core v26.12.22's uTLS oracle
  (`a13c59ffe98b`, same module in workspace and pinned checkout). Per-process
  `random`/`randomized` shapes must match a pinned modern fingerprint; the
  three 360 profiles remain explicitly refused with their oracle hellos
  readable; TLS 1.2-era profiles compare with the documented appended
  supported_versions exception.
- Added `quic_defaults_and_chrome_parrot_match_pinned_v26_12_22` pinning
  H3QuicConfig defaults (2/3 MiB initial, 6/15 MiB maxima, 300 s idle) and
  ChromeParrot populated defaults (30 s idle, 6/15 MiB windows, 100
  bidirectional/103 unidirectional streams, 1250-byte initial packets).
- Re-ran `scripts/check-chrome-parrot-interop.sh` against pinned v26.12.22:
  35 config verdicts match, oracle first-flight/transport parameters and live
  Hysteria/XHTTP H3 interop pass.
- Updated parity matrix and v26.12.22 migration notes.
