# Stage 3 CLI and local control-plane audit

Reference: Xray-core **v26.12.22**
(`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`, Go 1.27.3). Scope: the
client-first CLI and a host-owned local control plane for a running
`xray-rust`. Server-side gRPC APIs, mutable inbound/outbound/user/routing
management and Xray protobuf configuration conversion remain outside this
stage.

## Delivered CLI surface

| Command | State | Behaviour / verification |
| --- | --- | --- |
| `run` | Done | `-c`/`-config`/`--config` (repeatable), `-confdir`, `-format`, `-test`, `-dump`, `--legacy-config`, `--control-socket`; default command and flag-first compatibility. Multiple JSON/JSONC docs merge like Xray's config override: top-level members replace, `env` maps merge, same-tag inbounds/outbounds update, new inbounds append, new outbounds prepend unless the overriding file name contains `tail`. Config/start failures exit 23, usage errors exit 2. |
| `version` | Done | Prints `xray-rust` version and the pinned Xray-core reference; `--version`/`-version` accepted. |
| `help` | Done | Top-level and nested topics for implemented commands; unknown topics exit 2. |
| `config` | Done | Existing `config check`, `config contract`, `config example` retained unchanged. |
| `uuid` | Done | UUIDv4 or Xray UUIDv5 (`-i` 1..=30 bytes; longer input prints the reference message). Deterministic vectors match `xray uuid -i example` and `xray uuid -i a`. |
| `x25519`, `wg` | Done | X25519 key generation with reference clamping, public key and BLAKE3 `Hash32`; raw-URL and standard Base64 modes; deterministic vectors match the reference binary. |
| `mldsa65` | Done | ML-DSA-65 key pair from random or 32-byte seed; full seed/verify output matches the reference deterministic vector. |
| `mlkem768` | Done | FIPS 203 ML-KEM-768 public key and BLAKE3 hash from random or 64-byte seed; output matches the reference binary byte for byte. |
| `vlessenc` | Done | Prints both X25519 and ML-KEM-768 `mlkem768x25519plus.native.{600s,0rtt}` pairs. |
| `base64 encode/decode` | Done | `base64:`/`base64+gzip:` prefixes, stdin (`-`/`stdin:`), output files, `-gzip`; decoded gzip streams interoperate with Xray-core. Compressed bytes are valid gzip and are not required to match Go's deflate byte stream. |
| `tls cert` | Done | ECDSA P-256 certificate/key generation with `-ca`, `-domain` (repeatable), `-name`, `-org`, `-json`, `-file`, `-expire`; JSON layout and PEM labels match Xray's cert helper. |
| `tls hash` | Done | PEM/DER chain parsing and SHA-256 leaf/CA hashes; output matches `xray tls hash` for the same certificate. |
| `tls ping` | Done (diagnostic subset) | Performs no-SNI and SNI handshakes and prints TLS version and certificate chain hashes. Uses stock rustls rather than Chrome uTLS shaping, so diagnostic text/curve reporting is not byte-identical. |
| `tls ech` | Done | Generates X25519 ECH config-list/server-key payloads and `--pem`; generated keys are accepted by `xray tls ech -i`; `-i` re-encodes a supplied key set. |
| `convert pb/json` | Unsupported boundary | Fails closed with a clear message: protobuf configuration conversion is outside the client CLI subset; JSON/JSONC is consumed directly. |
| `api` | Done for local subset | JSON-lines client for the local Unix control socket; commands below. Server-management commands (`adi`, `ado`, `rmi`, `rmo`, `adu`, `rmu`, inbound-user/query, routing-rule add/remove, source-IP block, online-user statistics, logger restart, gRPC/StatsService protocol) are not implemented. |

## Local control plane

`xray-rust run -c config.json --control-socket /path.sock` (or
`XRAY_CONTROL_SOCKET=/path.sock`) creates a Unix domain socket with mode
`0600`, removes stale non-directory paths before bind, and removes the socket
on graceful shutdown. There is no TCP listener and no in-core web/gRPC API
server. Requests and responses are one JSON object per line, bounded to
64 KiB requests, with a 30-second idle timeout and at most 32 concurrent
client handlers. Each request receives `{"ok":true,"result":...}` or
`{"ok":false,"error":"..."}`.

Implemented commands map to the existing typed core APIs:

- `status` — state, pid, version and reference;
- `stats [--name <counter>]` — combined outbound accounting + TUN counters, or
  an Xray-style `outbound>>>TAG>>>traffic>>>{uplink,downlink}` /
  `outbound>>>TAG>>>connections>>>{opened,completed,hostClosed}` counter
  (zero for a configured outbound with no traffic yet); `--reset` is refused;
- `statssys` — process state and all typed TUN counters;
- `lsi [--isOnlyTags]` — configured inbound metadata and bound addresses;
- `lso` — outbound graph nodes (protocols and balancer groups);
- `bi [tag]...` — selector/override state and outbound health snapshots;
- `bo -b <balancer> <outbound>` / `bo -b <balancer> -r` — set/clear a selector
  override through the core's immutable-graph selector;
- `connections` — bounded active/opening inventory;
- `routing` — active routing-policy revision, rule count and domain strategy;
- `close-connection <id>` — host-requested cancellation of one inventory id;
- `network-changed` — the host's one OS network-change report;
- `rebind wireguard|hysteria|quic` — explicit carrier rebind request;
- `probe <url> [--outbound tag] [--timeout-ms ms]` — one bounded on-demand URL
  probe, returning typed reachable/failed outcome without changing health.

The client CLI selects the socket with `--server` / `--control-socket` or
`XRAY_CONTROL_SOCKET`; `-t/--timeout` bounds the RPC wait (the probe request's
own timeout extends the wait up to the probe limit).

## Verification

`crates/xray-cli/tests/stage3_tests.rs` covers parser/subcommand coverage,
deterministic key vectors against pinned Xray-core, Base64, TLS cert/hash/ECH,
multi-config merge/test/dump, legacy opt-in, version/help exit codes, the
running-core local control plane (permissions, status, lsi/lso, stats/named
stats, bi/bo, routing, network-changed, probe, malformed request, socket
removal on SIGTERM) and fail-closed `convert`/`ech`. Existing CLI suites
(`cli_args_tests`, `config_tooling_tests`, `process_interop_tests`,
`shutdown_signal_tests`) remain green.

## Deliberate boundaries

- Only JSON/JSONC configuration input and merge semantics are implemented;
  YAML, TOML and protobuf config files fail with an explicit unsupported
  format message. `-dump` emits the merged JSON value, not Xray's
  protobuf-reflect JSON with every default materialized.
- The Xray gRPC API server, StatsService wire protocol, handler/router/user
  mutation commands, and server-side observability are not part of the
  client-first local control plane.
- `tls ping` is a diagnostic helper and does not reproduce uTLS shaping or
  Xray's exact post-quantum keystroke report.
- The local control protocol is a JSON-lines protocol over Unix sockets, not
  a gRPC-compatible `xray api` transport; commands and fields are documented
  above rather than claiming wire compatibility with Xray's API.
