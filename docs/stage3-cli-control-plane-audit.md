# Stage 3 CLI and local control-plane audit

Reference: Xray-core **v26.12.22**
(`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`, Go 1.27.3).

**Full compatibility is in progress.** The original client subset is the
baseline at b3fe57dd. The pinned help catalog includes all 43 commands and
subcommands, including entries whose execution still requires protobuf,
gRPC or mutable runtime handlers. Use `xray-rust help local` for Albedo's
Unix control protocol and `xray-rust help config` for Rust config tools.

## Differential verification

Build with `cargo build -p xray-cli --locked` and run
`python3 scripts/check-cli-oracle.py /path/to/xray-26.12.22 target/debug/xray-rust`.
The script checks the reference version and compares the embedded catalog
with live help. It compares process exit status, stdout and stderr, allowing
the executable name to differ in usage text. Generated material is checked
by structure and gzip by decompression. No Go binary is needed at runtime.
Regenerate the catalog from the pinned executable with the script's
`--refresh` option. Help text comes from XTLS/Xray-core at the revision
above (MPL-2.0).

The current cases cover command discovery, nested help, invalid flags,
selected missing values, seeded generators, random output shapes and
local config fixtures. They do not certify every flag combination,
gRPC operations or complete certificate semantics.

The binary interop check builds a mixed YAML/TOML config with both
executables, compares bytes and debug output and runs each binary's
`run -test` on the other file. Additional fixtures cover HTTP/SOCKS accounts, log, policy, DNS, flat proxy outbounds, routing rules and client streams. The streams fixture includes nine outbounds with TLS, REALITY, Vision, VLESS encryption, multiplexing and five transport families. These checks cover serialization and startup validation. Live handshakes require separate interop tests. Maps and routing oneofs are compared through decoded output because serialization order varies. The registry includes 92 protobuf file
descriptors. To regenerate it, set `root` to this repository's absolute
path and, from the pinned Go checkout, run
`go run "$root/scripts/xray-descriptors.go" "$root/crates/xray-cli/src/xray-descriptors.bin"`.
Generate the separate configuration field catalog for `run -dump` with
`go run "$root/scripts/xray-dump-schema.go" > "$root/crates/xray-cli/src/xray-dump-schema.json"`.
The Go checkout and toolchain are only needed for regeneration.

On Linux, run `python3 -B scripts/check-cli-sources.py /path/to/xray-26.12.22 target/debug/xray-rust`
with OpenSSL to exercise loopback HTTP, HTTPS, Unix sockets, abstract
names, redirects, gzip, strict JSON and error paths. The comparison strips
the Go warning on the deprecated URL form. The size limit and query
redaction are Albedo-specific checks.

## Reference flag inventory

The following defaults come from the Go flag declarations at cb0b20e.
Unspecified strings default to empty, lists start empty and switches
default to false unless indicated. Aliases separated by a slash share
one value. These describe the target CLI. See the implementation table
below before using commands against Albedo.

| Command | Value flags | Switches |
| --- | --- | --- |
| Flag-first invocation | | version |
| run | c/config (repeatable), confdir, format=auto | dump, test |
| version, vlessenc | | |
| uuid, wg, mldsa65, mlkem768 | i | |
| x25519 | i | std-encoding |
| base64 encode, decode | | gzip |
| tls cert | domain (repeatable), name=Xray Inc, org=Xray Inc, file, expire=2160h | ca, json=true |
| tls hash | cert=fullchain.pem | |
| tls ping | ip | |
| tls ech | i, serverName=cloudflare-ech.com | pem |
| convert pb | o/outpbfile | d/debug, t/type |
| convert json | | t/type |
| All api commands | s/server=127.0.0.1:8080, t/timeout=3 seconds | json |
| api stats | name | reset |
| api statsquery | pattern | reset |
| api statsonline | email | |
| api statsonlineiplist | email | all, include-traffic, reset |
| api bo | b/balancer | r/remove |
| api lsi | isOnlyTags (string) | |
| api inbounduser | tag, email | |
| api inboundusercount, rmu | tag | |
| api adrules | | append |
| api sib | inbound, outbound, ruletag=sourceIpBlock | reset |

Other api commands have only shared flags. Positional arguments and
examples are recorded in the help catalog. Albedo extensions include
`--legacy-config`, `--control-socket`, `config` and `help local`.

## Delivered CLI surface

| Command | State | Behaviour / verification |
| --- | --- | --- |
| `run` | Partial | `-c`/`-config`/`--config` (repeatable), `-confdir`, `-format`, `-test`, `-dump`, `--legacy-config`, `--control-socket`; default command and flag-first compatibility. Multiple JSON, JSONC, YAML and TOML documents merge like Xray's config override: top-level members replace, `env` maps merge, same-tag inbounds/outbounds update, new inbounds append, new outbounds prepend unless the overriding file name contains `tail`. Config/start failures exit 23, usage errors exit 2. |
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
| `convert pb/json` | Partial | TypedMessage JSON and binary debug rendering use pinned descriptors. See [config tooling](config-tooling.md) for supported authentication, endpoints, policy and routing fields. |
| `api` | Partial | Unix JSON-lines control and loopback gRPC monitoring. [Live handler, account and routing updates](albedo-management.md) for the client subset. |

## Local control plane

`xray-rust run -c config.json --control-socket /path.sock` (or
`XRAY_CONTROL_SOCKET=/path.sock`) creates a Unix domain socket with mode
`0600`, removes stale non-directory paths before bind, and removes the socket
on graceful shutdown. This transport is independent of the optional
loopback gRPC listener. Requests and responses are one JSON object per line, bounded to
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
removal on SIGTERM) and protobuf round trips. Existing CLI suites
(`cli_args_tests`, `config_tooling_tests`, `process_interop_tests`,
`shutdown_signal_tests`) remain green.

## Remaining compatibility work

- The binary fixtures cover outbound socket settings, all four balancing
  strategies and both observatory configurations. They check conversion
  and startup validation in both directions. Live probes and traffic
  selection are outside this check.
- DNS fixtures cover static hosts, client IP, server filters and policy IDs.
  The oracle generates small GeoIP and GeoSite databases in a temporary
  directory and checks both binary startup and rejection of missing codes.
- The protocols fixture covers Blackhole replies, DNS rewrite and legacy
  policy, Shadowsocks AEAD and Shadowsocks 2022. The protocols-extended
  fixture covers extended Freedom (redirect, firewall, fragment, noises,
  proxy protocol), WireGuard, Hysteria 2, loopback, MASQUE, HTTP headers,
  sniffing, and `mixed`/`dokodemo-door`/`tunnel`/`tun` inbounds.
  Negative tests reject malformed Freedom, WireGuard, Hysteria, MASQUE and
  TUN settings; conditional Freedom rules stay conditional after binary
  loading.
- The streams-extended fixture covers mKCP, XDrive, XHTTP session IDs,
  raw HTTP headers, ordered TCP/UDP masks and QUIC parameters. The oracle
  checks both loaders and compares decoded messages from both encoders.
  Negative cases cover invalid ranges, services, mask types and bandwidth.
- The dns-system and dns-script fixtures cover system host snapshots,
  explicit host collisions, DNS server IDs, cache presence bits and Lua
  file paths. The oracle checks missing files, bad syntax, non-execution
  and six conflicting options. Live script dispatch and independent
  per-server caches are outside the CLI checks.
- Protobuf gaps include XMC Yggdrasil and scripted noise.
- The oracle compares complete merged dumps byte for byte, including
  typed defaults, aliases, raw JSON, tag replacement, directory ordering,
  YAML merge keys, plain scalars and TOML timestamps. Error wording,
  uncommon YAML tags and deeply nested configurations can still differ.
- Stage 5 includes the Stage 4 gRPC prerequisite. The earlier fourth
  implementation pass covered merged dumps. Run
  `python3 scripts/check-cli-grpc.py /path/to/xray target/debug/xray-rust`
  to exchange binary configs, relay real SOCKS5 traffic, query all seven
  StatsService methods, race resets and rotate logs in both directions.
  Rust tests cover GetOutboundStatus, disabled services and shutdown.
  See [monitoring setup and limits](config-tooling.md#xray-grpc-monitoring).
- Stage 6 implements dynamic inbound and outbound management. Stage 7 implements
  users, routing and balancing. Stages 8 through 10 cover compatibility,
  hardening, platform performance and release validation.
- `tls ping` is a diagnostic helper and does not reproduce uTLS shaping or
  Xray's exact post-quantum keystroke report.
- API routing via an inbound tag, remote listeners and streaming RPCs
  remain unsupported. The Unix protocol remains JSON-lines.
