# Managing a running Albedo client

Start a local instance with the [example configuration](../examples/albedo-management.json).
This example exposes an unauthenticated management endpoint to local processes.
Only use it on a trusted host. A process with access to the port can change routes
and credentials, add listeners, inspect handler settings including secrets and
reset counters. Keep the listener on loopback and disable unused services.
Albedo rejects non-loopback management addresses and remote API configurations.

```sh
xray-rust run -c examples/albedo-management.json
```

From another terminal, use either Xray or Albedo to list handlers. A TCP target
selects gRPC. A Unix socket path still selects Albedo's JSON-lines protocol.

```sh
xray-rust api lsi --server=127.0.0.1:8080 -isOnlyTags=true
xray-rust api lso --server=127.0.0.1:8080
xray-rust api statsquery --server=127.0.0.1:8080 -pattern=traffic
```

## Handlers

`adi` and `ado` take a document with an `inbounds` or `outbounds` array.
`rmi` and `rmo` accept tags or configuration files. For example, save this
as `extra.json` and use the commands below.

```json
{
  "inbounds": [
    {"tag": "web", "protocol": "http", "listen": "127.0.0.1", "port": 1081}
  ],
  "outbounds": [{"tag": "discard", "protocol": "blackhole"}]
}
```

```sh
xray-rust api adi --server=127.0.0.1:8080 extra.json
xray-rust api ado --server=127.0.0.1:8080 extra.json
xray-rust api rmi --server=127.0.0.1:8080 web
xray-rust api rmo --server=127.0.0.1:8080 discard
```

Handler mutations currently require a SOCKS/HTTP listener set and no reverse
bridges. They stage listener binds and graph validation before publication.
Existing tunnels retain their router. New connections use the new graph.
A pending handshake or another HTTP keep-alive request may be closed after an
authentication or graph change. Changes remain in memory until shutdown.

## Users and routing

| Commands | Input and scope |
|---|---|
| `adu`, `rmu` | Albedo accepts HTTP/SOCKS inbound accounts. Supply a document with inbound tag, protocol and `settings.accounts` entries containing `user` and `pass`. Remove with `rmu -tag=web alice`. |
| `inbounduser`, `inboundusercount` | Supply `-tag` and optionally `-email` for one user. Names act as emails. Passwords are excluded from user-query results. |
| `adrules`, `rmrules`, `lsrules` | Add a routing document with `-append` or replace the rules and balancers. Remove by rule tag. |
| `sib` | Add a source-IP rule, e.g. `sib -inbound=local -outbound=blocked 192.0.2.1`. |
| `bi`, `bo` | Inspect with `bi -json pool`. Select a member with `bo -b=pool direct`. Clear with `bo -b=pool -remove`. |

Use `--server=127.0.0.1:8080` before positional arguments. Mutations are
serialized and atomic per RPC. A multi-file batch and `sib -reset` consist
of multiple RPCs. A successful earlier call remains effective if a later
call fails. Removing the last account is refused to avoid silently enabling
anonymous access. An already authenticated tunnel can finish after revocation.
The CLI can also manage supported server-side accounts on a Go server.
Albedo does not implement server-side VLESS, VMess or Trojan listeners.

## Verification

Run the following checks on Linux with the pinned Go executable and the Rust
CLI. They use ephemeral loopback ports and temporary profiles.

```sh
python3 scripts/check-cli-management.py "$GO_XRAY" "$ALBEDO"
python3 scripts/check-albedo-management.py "$GO_XRAY" "$ALBEDO"
python3 scripts/check-cli-grpc.py "$GO_XRAY" "$ALBEDO"
python3 scripts/check-albedo-load.py "$GO_XRAY" "$ALBEDO" --output /tmp/albedo-perf.json
```

See [monitoring](config-tooling.md#xray-grpc-monitoring) for limits and
[platform checks](albedo-platform-verification.md) for native builds.
