# XRAY-PATCH: legacy TLS 1.2 client support

This is `shaped-rustls` 0.23.4600 (rustls 0.23.46 plus the ClientHello shaping
API) with the following local patch, applied by `XRAY-PATCH.diff`:

- `KeyExchangeAlgorithm::RSA` for static-RSA TLS 1.2 client key exchange.
  `client/tls12.rs` handles a missing `ServerKeyExchange` after the
  certificate, parses the leaf certificate's SubjectPublicKeyInfo, encrypts
  the 48-byte premaster secret with PKCS#1 v1.5 through `aws-lc-rs`, and
  derives the master secret through the suite PRF. This is used only with
  the `aws_lc_rs` feature; other backends return an error for RSA suites.
- `ConnectionSecrets::from_premaster` for that premaster-derived handshake.
- `Prf::for_key_block` (defaulting to `for_secret`) is called by the TLS 1.2
  key-block derivation, so a custom PRF can lay out the handshake key block
  without changing exported keying material (`export_keying_material` still
  calls `for_secret` with the standard PRF).
- `builder.rs` accepts RSA-key-exchange cipher suites without an ECDHE/DHE
  key-exchange group (they authenticate with the server certificate key).
- `crypto/aws_lc_rs/tls12.rs` exposes the existing `AES128_GCM` and
  `AES256_GCM` record ciphers for the static-RSA AES-GCM suites, exported only
  with the `tls12` feature.

Everything else is the 0.23.4600 release unchanged. The patch is verified
by `scripts/check-vendored-sources.sh` against the crates.io archive with
SHA-256 `bca996193e4d5b1769d8518203ab6b77d3d28599b42779a38778595dc2ab33cf`.
The workspace takes it through `[patch.crates-io]` in the root `Cargo.toml`
and the legacy suite definitions live in
`crates/xray-transport/src/tls12_legacy.rs`.
