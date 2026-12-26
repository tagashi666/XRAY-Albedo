- TLS 1.2 client handshakes now negotiate every legacy cipher suite Go's
  `crypto/tls` implements (CBC, static RSA, AES-GCM, 3DES, RC4), including
  the three `360` fingerprint profiles. Static RSA key exchange is provided
  by `vendor/shaped-rustls/XRAY-PATCH.diff`; CBC/3DES/RC4 record protection
  is in `crates/xray-transport/src/tls12_legacy.rs`.
- CBC record decryption checks padding without early exit before running the
  MAC, and CBC/RC4 enforce the 2^14-byte TLSPlaintext limit; 3DES key setup
  failures become TLS errors instead of panics.
