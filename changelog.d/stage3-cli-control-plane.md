- Added Xray-compatible local CLI utilities: `version`, `help`, `uuid`,
  `x25519`, `wg`, `mldsa65`, `mlkem768`, `vlessenc`, `base64`, and
  `tls cert/hash/ping/ech`, with deterministic key/hash/ECH formats and
  Xray-compatible certificate hashes.
- Extended `run` with repeatable `-c/-config`, `-confdir`, `-format`, `-test`,
  `-dump`, default command/flag-first handling and exit code 23 on startup
  failures; multiple JSON/JSONC configs merge with Xray's override semantics.
- Added a host-owned local control plane over a mode-0600 Unix socket
  (`--control-socket` / `XRAY_CONTROL_SOCKET`) and `api` client commands for
  status, stats, inbound/outbound inventory, selector/health snapshots and
  overrides, connections/close, routing, network-changed, rebind and probe.
- Deliberate boundaries documented: Xray gRPC API/mutable server-management
  commands, protobuf config conversion, YAML/TOML input, and stock-rustls
  diagnostic `tls ping`.
