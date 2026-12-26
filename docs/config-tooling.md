# Configuration tooling

Milestone E publishes an **executable configuration contract**: the generated
[machine-readable document](config-contract.json), the exact `xray-config`
parser, and CLI discovery/validation commands. This is the roadmap's permitted
equivalent to JSON Schema. It is not a standalone JSON Schema and must not be
registered with an editor as one. Key validity, external geodata, alias
precedence, conditional settings and aggregate budgets use the actual parser.
No second implementation of those rules is maintained.

## CLI

From this development checkout, build `cargo build --locked -p xray-cli` and use
`target/debug/xray-rust`. The commands below use `xray-rust` as shorthand for
that binary:

```sh
xray-rust config contract > config-contract.json
xray-rust config example vless-tls > client.json
xray-rust config check --config client.json
xray-rust config check --config client.json --json
cat client.json | xray-rust config check --config - --json
```

Examples are `socks-direct`, `vless-tls`, `hysteria2`, `wireguard`, `wireguard-psk`, `wireguard-multi-peer`, `xhttp-download` and `dns-routing`.
Their `.example` names, documentation addresses, UUID, WireGuard keys and Hysteria authentication are synthetic; supply
your own endpoints and credentials before use. Example export never rewrites
an existing profile unless you explicitly redirect output to that file.

`check` accepts `-config` and `--config`. A path of `-` reads UTF-8 JSON from
stdin. It uses no TUN descriptor, changes no fd limits, starts no core, binds
no listeners, performs no DNS lookup and sends no network traffic. Local
geodata files are read on demand when the configuration references them.
Runtime environment variables such as `XRAY_TUN_FD` and `XRAY_TUN_PROFILE` do
not affect a parser check.

Validation is **strict by default** against the frozen Xray-core v26.12.22
contract: removed legacy fields (`VLESS`/`VMess` `settings.vnext`,
`Trojan`/`HTTP`/`SOCKS` `settings.servers`, outbound `proxySettings`) fail with
the reference removed-feature diagnostic. Shadowsocks `settings.servers` is
always rejected, including under legacy opt-in. Pass `--legacy-config`
explicitly to accept the supported removed forms for old profiles; the same
choice is available to embedders through `ParseOptions::legacy()` or
`validate_xray_json*_and_options`. Without that option, legacy profiles fail:

```sh
xray-rust config check --config old-profile.json --json
# exit 1 with the removed-feature diagnostic
xray-rust config check --config old-profile.json --json --legacy-config
# explicit legacy opt-in for supported removed forms
```

Resource lookup defaults match `run`: the config directory, working directory,
then executable directory, with duplicates removed. Stdin has no config
directory. To isolate validation from ambient databases, supply one or more
`--geodata-dir` flags; these form an exclusive, ordered search list:

```sh
xray-rust config check --config client.json --json \
  --geodata-dir ./profile-resources --geodata-dir ./shared-resources
```

A missing database/category fails with the original parser diagnostic and JSON
path. The tool does not download or substitute databases. Prefix filenames
beginning with `-` with `./` to distinguish them from options.

## Local CLI utilities and control plane

`xray-rust` also implements the local Xray-compatible utility commands:
`version`, `help`, `uuid`, `x25519`, `wg`, `mldsa65`, `mlkem768`, `vlessenc`,
`base64 encode/decode`, `tls cert/hash/ping/ech`, and `run -test` / `run -dump`
with repeatable `-c`/`-config`, `-confdir`, `-format` and explicit
`--legacy-config`. See the [Stage 3 audit](stage3-cli-control-plane-audit.md)
for verified commands and remaining gaps.

The `run` loader accepts JSON, JSONC, YAML, YML and TOML. For example,
`xray-rust run -test -format yaml -c stdin:` reads YAML from stdin.
Files named by `-c` precede sorted files from `-confdir` or
`XRAY_LOCATION_CONFDIR`. With no files, discovery checks the working
directory for `config.json`, `config.jsonc`, `config.toml`, `config.yaml`,
then `config.yml`. It next tries `config.json` in `XRAY_LOCATION_CONFIG`
(defaulting to the executable directory), then piped stdin. Dotted
`xray.location.config` and `xray.location.confdir` take precedence over
their uppercase equivalents. The separate `config check` tool retains
its JSON/JSONC contract.

### Merged configuration display

`run -dump` projects each document onto the configuration structs from
Xray-core 26.12.22 before applying overrides. It displays numeric and
boolean defaults, canonical field names, normalized ports and durations,
and skips unknown struct fields. Protocol settings and routing rules
stored as raw JSON retain key order, repeated keys and number spelling.
The output uses four spaces per level and a final newline.

Later documents replace entire sections except for `env` and handlers.
Environment maps merge by key. A matching handler tag replaces the
previous entry in place. New inbounds append. New outbounds go first
in their original order unless the override path contains `tail`
(case insensitive), in which case they append. Null sections and empty
handler overrides leave previous values intact.

Use the dump for inspection. It can contain credentials. Go reflection
hides some values such as DNS host targets and FakeDNS pools, and adds
defaults that may change the meaning of the file when parsed again.
Keep the source files for startup and use `run -test` for validation.

`xray-rust run --control-socket /path/to/sock` (or `XRAY_CONTROL_SOCKET`)
opens a local Unix-socket JSON-lines control plane. `xray-rust api status`,
`stats`, `statssys`, `lsi`, `lso`, `bi`, `bo`, `connections`, `routing`,
`close-connection`, `network-changed`, `rebind` and `probe` call it with
`--server <socket>`. The socket is mode 0600, local-only, and removed on
graceful shutdown. The Unix control socket can run alongside gRPC.

### Xray gRPC monitoring

See [live management](albedo-management.md) for HandlerService and RoutingService.

Add the following sections to a local configuration with tagged handlers.
This listener is plaintext and unauthenticated. Any process able to
connect can read traffic and peer information, reset counters and reopen
the configured logs. The CLI accepts only loopback IP literals for
`api.listen` and rejects remote configuration sources for this listener.

```json
{
  "api": {
    "tag": "api",
    "listen": "127.0.0.1:8080",
    "services": ["StatsService", "LoggerService", "ObservatoryService"]
  },
  "stats": {},
  "policy": {
    "system": {
      "statsInboundUplink": true, "statsInboundDownlink": true,
      "statsOutboundUplink": true, "statsOutboundDownlink": true
    },
    "levels": {
      "0": {"statsUserUplink": true, "statsUserDownlink": true, "statsUserOnline": true}
    }
  }
}
```

Use either CLI to query a running server.

```sh
xray-rust api statsquery --server=127.0.0.1:8080 --pattern=traffic
xray-rust api stats --server=127.0.0.1:8080 --name='outbound>>>direct>>>traffic>>>uplink' --reset
xray-rust api statsonlineiplist --server=127.0.0.1:8080 --all --include-traffic
xray-rust api restartlogger --server=127.0.0.1:8080
```

The client also accepts `statssys`, `statsonline` and `statsgetallonlineusers`.
The default TCP target is 127.0.0.1:8080 and the default timeout is three
seconds. An explicit Unix path selects the original local protocol.
The gRPC service allows 64 connections, 32 simultaneous requests, a 4 MiB
uncompressed unary message and a ten-second request deadline.

The live CLI counts registered relay payloads, plus SOCKS5 negotiation
and HTTP CONNECT headers on the inbound side. Active authenticated
sessions supply user names, peer IPs and connection start times.
Resetting an API counter leaves lifetime Unix accounting intact.
`GetSysStats` reports uptime and, on Linux, resident and virtual bytes in
Alloc and Sys. Go-specific garbage collector fields are unavailable.
`GetOutboundStatus` reads the existing health snapshot without starting
a probe. With LoggerService enabled, explicit access and error file paths
use the Rust runtime logger. RestartLogger reopens both destinations on
the writer thread, keeping the previous files if opening fails.

## Report contract

JSON mode writes exactly one report to stdout for accepted inputs, rejected
inputs and read/UTF-8 failures. These outcomes leave stderr empty. Usage and
output failures go to stderr. Exit codes are:

| Code | Meaning |
| --- | --- |
| `0` | Accepted by the parser; warnings may be present |
| `1` | Rejected by the parser |
| `2` | Invalid command arguments or input/output failure |

An accepted report has this shape (the core version follows the binary):

```json
{
  "schemaVersion": 1,
  "coreVersion": "0.6.0",
  "scope": "parser",
  "valid": true,
  "diagnostics": []
}
```

Each diagnostic contains `severity` (`warning` or `error`), `path` (a JSON-path
string or null), and `message`. Read failures use `scope: "input"`,
`valid: false` and an error at `$`. Consumers must check `schemaVersion` and
`scope`; human-readable messages are not stable error codes. Warnings preserve
compatibility decisions such as deprecated `qtype` and removed
`scMaxConcurrentPosts`, and do not change the success exit code.

Reports contain no normalized config/model dump. They preserve existing parser
diagnostics, including encryption-value redaction. Other diagnostic messages
and dynamic JSON paths can contain input such as tags, domains or unknown keys;
treat reports as profile-related data rather than public telemetry.

`valid` means **parser acceptance**, matching the same parser and resource
directories used by the embedding. Core graph/carrier compilation, socket
binding, host VPN policy and network availability are subsequent checks. For
example, missing outbound targets, cycles, some Vision/carrier combinations,
and nonempty XHTTP H3 UDP hopping are rejected later by core compilation. An empty
model is currently parser-valid. Tooling preserves this behavior rather than
silently changing load semantics.

## Machine-readable discovery

`config contract` emits `kind: "xray-rust-executable-config-contract"`, tooling
version, linked core version, validation instructions, recognized grammar
objects, additional dynamic/compatibility surfaces and canonical examples.
The checked-in [document](config-contract.json) is generated by:

```sh
cargo run --locked -p xray-config --example config_contract > docs/config-contract.json
```

`objects[].fields` lists recognized keys, including restricted and ignored
keys. It is not an unconditional allowlist. Each grammar node is shared with
the parser's unknown-field check; its `context` identifies the consuming
location, and `notes` describes the main restrictions. The executable checker
decides whether that node is active and whether its values and combinations
are accepted. `additionalSurfaces` records maps, XHTTP download composition and
existing ignored input such as `log`, extra TUN settings and additional REALITY
fields. Ignored input is not advertised as working runtime behavior.

An editor can use the document for discovery and starting examples, then invoke
the stdin JSON checker for authoritative diagnostics. Use a binary and contract
from the same core release. Future field/value changes update the generated
document and fixtures with the parser; tooling-envelope versioning is separate
from the stable C ABI.

Rust integrations can call `xray_config::tooling::configuration_contract()` and
`validate_xray_json`, `validate_xray_json_with_geodata_dirs`, or
`validate_xray_json_with_exclusive_geodata_dirs` for strict validation. The
`*_and_options` variants take `ParseOptions` (`ParseOptions::strict()` by
default, `ParseOptions::legacy()` explicit opt-in). An empty exclusive directory
list disables geodata search. These APIs return diagnostics and dispose of the
parsed model without exposing it in a report.

## Maintenance and verification

`surface.rs` owns the recognized object-key sets used by parser rejection
and contract generation. `parser/dns.rs` owns DNS clients, hosts, fake IP and
DNS outbound rules; `parser/stream.rs` owns stream/carrier/security selection.
They join the previously extracted routing, VLESS and XHTTP modules. This
increment preserves parsing behavior and changes no C ABI symbols, layouts,
minor version, capability bits or Swift/Kotlin projection.

Ordinary CI runs the contract snapshot guard, shared accepted/rejected fixtures,
an unknown-key mutation at every registered grammar node, existing VLESS/XHTTP
oracle fixtures, process-level CLI tests including geodata isolation and exit
codes, and `scripts/check-strict-config-parity.sh` which builds the pinned
Xray-core v26.12.22 and `xray-rust` binaries, compares every strict-contract
fixture against live `xray run -test`, and runs the same fixture through
`xray-rust config check` with and without explicit `--legacy-config`. Its
differential log prints per-fixture strict matches and the legacy opt-in
transition (`rust-default=error rust-legacy-opt-in=ok`). It publishes the validated contract and this guide as an artifact;
both also ship in source archives. Reproduce the focused checks with:

```sh
cargo test --locked -p xray-config -p xray-cli --all-targets
cargo clippy --locked -p xray-config -p xray-cli --all-targets -- -D warnings
```

The existing CLI runtime tests need permission to bind loopback sockets; the
configuration commands themselves do not. Broader TUN, runtime DNS and FFI
module splits follow their next feature as required by the roadmap. Final
candidate device/performance evidence and release review remain separate gates.

## Remote sources and protobuf

`run -c` accepts HTTP and HTTPS URLs, Unix socket paths such as
`/run/example.sock:/config.json`, Linux abstract names such as
`@example:/config.json` and padded `@@example:/config.json`. A bare Unix
socket requests `/`. The legacy `http+unix:///run/example.sock/config.json`
form remains accepted. HTTPS uses native trust roots. Use trusted sources
only. A configuration can select listeners and change traffic routing.
Each fetch has a 30-second deadline, requires HTTP 200 after redirects,
and allows at most 16 MiB after gzip decoding. The limit is specific to
Albedo. Set `XRAY_JSON_STRICT=true` or `xray.json.strict=true` to reject
comments in JSON inputs. This is separate from schema validation.

```sh
xray-rust convert json -type message.tmsg
xray-rust convert pb -o client.pb inbound.yaml outbound.toml
xray-rust convert pb -debug -type client.pb
xray-rust run -test -c client.pb
```

The first command reads a JSON envelope with a protobuf type name in
`type` and Base64 data in `value`. Debug output may contain credentials.
Only one binary input is accepted by `run` (`.pb`, `.protobuf`, or explicit
`-format protobuf`). Text conversion and runtime loading cover the following
parts of the pinned schema.

- HTTP and SOCKS listeners support single-port accounts, users and
  user levels, HTTP transparent mode, SOCKS password auth, IP and UDP
  settings, the `mixed` alias and inbound `sniffing` settings.
  `dokodemo-door` and its `tunnel` alias support fixed-destination
  forwarding with `network`, address/port rewrites, `portMap`, user level
  and TPROXY (`followRedirect` + sockopt); `tun` covers the Xray tun
  inbound fields, GUID validation, defaults and Windows-style
  `autoSystemWfpBlockLeak` expansion.
- Outbounds include flat HTTP (with headers), SOCKS, Trojan,
  Shadowsocks AEAD, Shadowsocks 2022, VLESS and VMess endpoints. VLESS
  supports Vision flow and the core's validated encryption strings.
  VLESS and VMess accept `settings.multiplex` with the pinned reuse and
  UDP/443 defaults. Public endpoint restrictions still apply.
- Extended Freedom covers `redirect`, `userLevel`, `domainStrategy` /
  `targetStrategy` migration to `sockopt`, legacy `fragment`, `noises`,
  `firewall` / `finalRules` (networks, ports, IP rules, delay, log level
  and replies), and `proxyProtocol` as a TCP proxy-protocol mask.
- WireGuard covers client keys, local addresses, MTU, `reserved`,
  `noKernelTun`, `remoteDNS` and peers (public/pre-shared keys, endpoint,
  keep-alive and allowed IPs), including Xray defaults.
- Hysteria 2 covers the client endpoint, transport auth and default
  `udpIdleTimeout`. MASQUE covers the client endpoint, remote DNS, TLS
  transport settings, host/path, headers, Basic auth, xmux and WARP
  keys, with WARP private keys normalized to PKCS#8. Loopback covers
  `inboundTag` and sniffing.
- Blackhole uses Xray's unconditional Freedom block rule, including
  HTTP and custom replies. Conditional Freedom rules are serialized in
  place and remain conditional when loaded; the shorthand is only used
  when the complete rule is Xray's unconditional blackhole block. The
  adapter verifies the rebuilt protobuf before startup.
- DNS outbounds support rewrite endpoints, user levels, ordered rules,
  domain filters, query type ranges and return codes. Legacy
  `nonIPQuery` and `blockTypes` become explicit rules. Conversion limits
  expanded query types to 1,048,576 entries per DNS outbound.
- Outbound `streamSettings` supports raw TCP, WebSocket, HTTPUpgrade,
  the gRPC transport, Hysteria and MASQUE (headers, auth, xmux, WARP),
  and common XHTTP configurations. The XHTTP adapter handles ranges,
  XMUX, `extra`, raw `h2Params` JSON and a separate download stream. It
  rejects nested download streams. XHTTP expands predefined session ID
  tables and accepts custom ASCII tables. Raw TCP supports the none and
  HTTP headers, including the ordered request and response defaults.
- mKCP accepts both network spellings and preserves ordered legacy masks.
  XDrive preserves the raw template JSON, S3 path style, XMUX settings
  and the implicit VLESS multiplex limit of 128.
- FinalMask conversion preserves TCP and UDP order, including filter,
  proxy-protocol, fragment, header-custom, noise, Salamander/Gecko,
  Sudoku, password-based XMC, UDP hopping, Realm, XDNS, XICMP and TURN.
  QUIC bandwidth is stored in bytes per second. XMC Yggdrasil generates
  per-process keys and cannot be rebuilt deterministically. It and Lua
  noise scripts are rejected by the binary adapter. Treat binary files
  and debug output as secrets, including the XMC private key.
- Outbound `sockopt` supports TCP Fast Open, keepalive, domain and
  address/port strategies, Happy Eyeballs and socket options accepted by
  the client parser. The wire encoding distinguishes omitted TCP Fast
  Open from explicit disablement. Xray ignores `tcpNoDelay`.
- TLS settings include SNI, ALPN, fingerprints, certificate pins and
  verification names. REALITY client settings include the public key,
  short ID, fingerprint and spider ranges. Conversion preserves fields
  independently of which ones the selected TLS profile applies. Check
  runtime warnings for ignored settings.
- Log settings, stats configuration, level and system policy can round
  trip. Enable StatsService and the relevant policy flags for live CLI counters.
- DNS supports string and object servers, global and per-server
  query strategies, cache and fallback switches, tags, timeout and
  stale-response controls. Host overrides support address lists and
  aliases. Global and per-server client IPs, domain rules, expected
  and unexpected IPs and the wildcard priority flags round trip.
  The converter groups servers by normalized filter lists and policy.
  Server IDs and explicit per-server cache values, including false and
  zero, survive binary conversion. The live core shares one cache.
  Strict startup rejects differing per-server policies. Legacy mode
  warns and keeps the global settings.
- `dns.useSystemHosts` appends a snapshot of the system hosts file after
  explicit mappings. The binary contains the addresses and names, so
  loading it on another machine does not read that machine's hosts file.
  Review the snapshot before sharing a converted configuration.
- `dns.script` stores a Lua file path. Conversion checks conflicts with
  fallback, parallel queries, server domains, skipFallback and finalQuery.
  `run -test` compiles the file as Lua 5.1 text without executing it.
  The CLI limits input to 4 MiB and compiler memory to 32 MiB. It searches
  the configuration directory from XRAY_LOCATION_CONFDIR, then
  XRAY_LOCATION_CONFIG, the working directory and the executable directory.
  The live Rust resolver rejects scripted DNS. A passing syntax check
  does not verify HandleDNSQuery or the Xray Lua modules.
- Field rules support outbound tags, inbound tags, users, protocols,
  TCP/UDP, ports, source ports, domain patterns and literal IP/CIDR
  matches. Rules can select a balancer by tag. Supported strategies
  include random, roundRobin, leastPing and leastLoad, with selectors,
  fallback tags, costs and RTT thresholds. Both `observatory` and
  `burstObservatory` round trip. When both are present the regular
  observatory drives selection.
- Routing and DNS use shared GeoSite and GeoIP references, including
  external files, site attributes and IP negation. The binary stores
  file names and codes. Keep the corresponding databases available
  when converting and running the configuration.

The loader rejects unsupported sections or settings. It compares rebuilt
envelopes and decoded application and handler messages to catch discarded
fields while allowing protobuf map entries to change order. Debug inspection
can decode more types than runtime loading.
