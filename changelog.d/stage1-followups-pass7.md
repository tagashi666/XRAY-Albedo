# Stage 1 close-out: XDNS resolver names and DoH, realm port mapping

- XDNS resolvers accept named `udp`/`tcp` addresses (resolved at dial) and
  `https://` DNS-over-HTTPS URLs with `tlsConfig`, `quicConfig` and `worker`
  (default 32). DoH sends `application/dns-message` POSTs over Chromium
  HTTP/2, HTTP/1.1 when ALPN selects it, or HTTP/3 for exact `alpn: ["h3"]`,
  with worker queues, 429 `Retry-After` cooldown and 4096-byte responses.
- Realm `portMapping` is applied through UPnP IGD (SSDP + SOAP) and NAT-PMP:
  discovery, mapping creation, external-address lookup and insertion into the
  STUN local set, half-lifetime renewal and removal on close.
- Config contract, tooling fixture and docs updated for resolver names, DoH
  and portMapping; documentation also drops the stale XMC tick and H2 refund
  follow-up notes.
