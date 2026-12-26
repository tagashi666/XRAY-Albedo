- Accept `tlsSettings.fingerprint: "hellogolang"` for plain TLS as the same
  unshaped handshake as `unsafe`, matching Xray-core's accepted name set;
  REALITY still rejects it like Xray.
- DNS over HTTPS resolvers follow redirects with Go `http.Client` semantics:
  up to ten requests, 301/302/303 changing POST to GET without the body,
  307/308 replaying POST, with Go's cross-host header stripping.
- Realm `portMapping` renewal on QUIC carriers is owned by the endpoint's
  socket wrapper, so closing the QUIC connection removes the mapping instead
  of leaving a detached renewal task.
- Documentation: TURN socket options are applied to the allocation socket;
  the stale DoH redirect and detached port-mapping notes are removed, and
  the uTLS cipher-suite note no longer lists `hellogolang` as a divergence.
