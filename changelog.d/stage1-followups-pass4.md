# Stage 1 follow-ups: TURN network-change wiring

- Core now threads its `TransportDialer::network_changes()` signal through
  `OutboundGraph`/`OutboundFactory` into every compiled client outbound and
  all TURN config builders: stream carriers (VLESS/VMess/Trojan/SOCKS/HTTP/
  Shadowsocks, XHTTP H3, XDRIVE H3, mKCP), Hysteria, MASQUE, WireGuard and
  freedom/WireGuard direct UDP masks, including XHTTP download legs.
- Added unit tests proving the factory passes the same signal to TURN on
  stream carriers and direct masks, and that `Core` passes its dialer's
  signal to the outbound factory.
- Unknown-field audit against pinned Xray-core v26.12.22: Go's
  `infra/conf` decodes with standard `encoding/json` (and one wrapper per
  primitive/custom type) and ignores unknown object keys across root,
  outbound, settings, stream, TLS, xhttp, finalmask, routing, DNS and
  observatory. The xray-config strict contract keeps rejecting unknown keys
  as documented acceptance criteria except for VLESS/VMess/SOCKS/HTTP user
  objects; full unknown-field relaxation would require revising the
  config-contract/tooling fixtures and is left as the remaining gap.
