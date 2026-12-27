# XRAY Albedo · v0.13.0 release notes

This release uses the 0.13.0 crate version and Xray-core 26.12.22
(`cb0b20ee851d7fd68a903756b0c6ae3cd6486349`) as its compatibility reference.
Packaging is local. Tagging and publication are separate steps.

## Changes

- HandlerService and RoutingService support live changes to SOCKS/HTTP
  listeners, client outbounds, local accounts, rules and balancer pins.
  An edit is transactional within one RPC. Client tunnels already in use
  may finish on the retired graph.
- Statistics, log rotation and health reporting work over loopback gRPC
  alongside the Unix control socket. Management requires a trusted local
  machine. See [configuration and access](albedo-management.md).
- Android and Apple now import VLESS links with the address, port and user
  fields directly in `settings`. If a saved profile contains `settings.vnext`,
  reimport its link before connecting. Existing profiles are not rewritten.
- Merged config dumps, JSON and binary conversion, XDrive, mKCP, FinalMask
  and DNS settings use the pinned schemas. [Configuration tooling](config-tooling.md)
  lists exceptions, including live Lua dispatch and separate upstream caches.
- The upstream review compared Xray-core with the reference and xray-rust
  through `e89fde7d`. The client already carries the Hysteria 1024-stream
  option. Applied the paused XHTTP download fix from `8831b716` and the
  DNS burst queue from `24a9ae94`. This is a selective port. Fork-specific
  transport code and platform changes remain in place.
- GotaTun no longer refers to a disabled Wintun dependency when compiling
  the Windows device adapter. The patch can be reproduced from the pinned
  archive. The Linux and Windows CLI names remain `xray-rust` and
  `xray-rust.exe`.

The local H2 0.4.2002 fork carries stream-credit changes beyond the
published 0.4.2001. GotaTun 0.9.102 adds the Wintun build guard. These
versions apply to local path dependencies. No crates.io publication
is part of this binary release.

## Validation and packaging

Run the five CLI comparison scripts in the Go-oracles job with Xray-core
26.12.22 and the release candidate. Run the independent load harness on
an idle Linux host to measure the local path. Use the same binaries and
worker counts for repeat runs. The benchmark verifies received bytes and
records the executable hashes, connection latency, throughput, CPU,
resident memory and descriptor counts. An idle RSS increase alone cannot
establish a leak.

```sh
cargo build --locked --release -p xray-cli
python3 scripts/package-albedo.py --linux target/release/xray-rust --out target/candidate
(cd target/candidate && sha256sum -c SHA256SUMS)
```

For Windows add `--windows target/release/xray-rust.exe` to the same
invocation. Use `--windows-ffi target/release/xray_ffi.dll` to include the
matching Windows DLL and C header. The packager compares two archives produced from identical
input bytes and checks the contents after reopening each archive.
The pre-version-bump Linux CLI was also recompiled and linked in a second target directory
using cached dependencies. Both executables had SHA-256
`1a37ec56e241078ac0de23e678051eb55bc246851ee9f16c51e6252c6cd66bdf`.
This check reused the host and dependency cache. A clean-room build and
native mobile testing need separate evidence.

## Local evidence

The 0.13.0 Linux CLI was built with Rust 1.96 under Ubuntu 24.04 on WSL2. Its
release checks covered 43 commands and subcommands, 243 comparison cases,
28 byte-identical dumps, 17 input-source checks and 14 binary fixture groups.
The Xray CLI exercised the running Rust API and the Rust CLI exercised
Xray-core. The management suite added and removed listeners, changed
authentication and routing during an established tunnel, rejected a busy
port, and accepted only one of four competing adds of the same tag.

Across runs, 113 local cases in the Xray interoperability suite passed.
Some timed out under concurrent compilation and were repeated separately.
The 168-profile encrypted VLESS matrix completed all 504 application flows
after the REALITY fixture warmed the detector with a separate echo client.
The external profile case was not run.

### Loopback load

The two proxies each ran with two workers on the same host. The Python
echo client sent 128 TCP blocks of 64 KiB or 256 UDP datagrams of 1200
bytes per session. The table shows medians across five waves of 24 clients.
Setup time is measured through the SOCKS reply. Peak RSS comes from procfs.
Other builds were running, so these results describe this run only.

| Engine and protocol | MiB/s | Setup, ms | CPU, % of one core | Peak RSS, KiB |
|---|---:|---:|---:|---:|
| Albedo TCP | 307.71 | 7.71 | 38.7 | 14608 |
| Xray TCP | 321.72 | 8.66 | 64.6 | 34264 |
| Albedo UDP | 8.70 | 6.08 | 40.5 | 17520 |
| Xray UDP | 10.11 | 5.79 | 106.4 | 35700 |

A separate run used 96 clients and 12 waves of 12 TCP or 24 UDP exchanges.
Albedo verified 905969664 TCP bytes and 33177600 UDP bytes, with zero
net descriptor growth for both. The Go UDP run timed out after eight waves at this load.
Before the fix, Albedo dropped initial datagrams when 64 pending opens
were occupied. Idle associations may now wait up to 100 ms for a permit,
with at most 64 such waiters per process. Established flows keep immediate
admission and the limit on concurrent opens remains 64.

The simulated TUN echoed 100 packets of 512 bytes for each protocol with
the release CLI. Median TCP and UDP latencies were 356 and 2477 microseconds.
The Go Linux TUN did not accept the same inherited socket as a device.
There is no head-to-head TUN result. The workload harness used a debug build.

## Scope of certification

Server-side proxy protocols, cloud credentials, remote user-owned profiles,
signed Apple builds and real-device VPN validation are outside this local
candidate. Do not treat Linux loopback timing, a simulated TUN descriptor
or mobile header checks as device throughput measurements.
