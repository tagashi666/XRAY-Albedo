# XRAY Albedo 0.13.0

[Русский](README.md) · **English**

> **Builds from `main`** · [Windows and Linux](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/desktop-sdk.yml?query=branch%3Amain) · [Apple and Android SDKs](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush) · [phone test kits (RU)](TESTING.md)

**A Rust client core with an Xray-compatible JSON configuration and SDKs for
Windows, Linux, macOS, iOS, tvOS and Android.**

[![CI](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tagashi666/XRAY-Albedo/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tagashi666/XRAY-Albedo?sort=semver)](https://github.com/tagashi666/XRAY-Albedo/releases/latest)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue)](LICENSE)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20iOS%20%7C%20tvOS%20%7C%20Android-lightgrey)
![Rust](https://img.shields.io/badge/rust-1.96-orange)

> **About this fork.** XRAY Albedo is an open-source fork of
> [`aimalygin/xray-rust`](https://github.com/aimalygin/xray-rust) (fork base
> `0fdcc10`, upstream release `v0.12.0`; synced with `c3a5886d`, PR #473,
> ABI 1.20). The compatibility reference is
> **Xray-core v26.12.22** (`cb0b20ee`); see the
> [v26.12.22 migration](docs/xray-core-v26.12.22-migration.md). The fork is distributed under the Mozilla Public
> License 2.0; upstream copyrights and notices are retained. This fork is not
> affiliated with XTLS/Xray-core or the author of the original project.

## Download a build

Sign in to GitHub and open **Artifacts** on the run for your `main` commit.
Builds expire after 30 days. Match the full SHA in `BUILD.json` or `BUILD.txt`
to the run. Multiple builds share the version number 0.13.0.

| Platform | Artifact | Contents |
|---|---|---|
| Windows x64, Linux x64 and ARM64 | `albedo-desktop-*` | [CLI, shared library, C header, C++, C# and Rust examples](platform/desktop/README.md) |
| macOS Intel and Apple Silicon, iOS, tvOS | `albedo-apple-*` | Universal Mac CLI, [XCFramework, Swift package and Xcode project](platform/apple/README.md) |
| Android | `albedo-android-*` | [Release AAR](platform/android/README.md) for arm64-v8a, armeabi-v7a, x86 and x86_64 |

## Live management

The optional Xray gRPC endpoint manages handlers, SOCKS/HTTP accounts,
routing and statistics on loopback. Changes last for the lifetime of the
process. Enable this unauthenticated endpoint only on a trusted host.

[Example configuration](examples/albedo-management.json) · [Commands and limits](docs/albedo-management.md)

## Sponsors

[![Sponsor: xbmproject.cc](https://img.shields.io/badge/sponsor-xbmproject.cc-2ea44f?style=for-the-badge)](https://xbmproject.cc)
[![Sponsor: krak.host](https://img.shields.io/badge/sponsor-krak.host-1e90ff?style=for-the-badge)](https://krak.host)

Development of the fork is supported by **[xbmproject.cc](https://xbmproject.cc)**
and **[krak.host](https://krak.host)**.

## Why XRAY Albedo

- **Rust core with bounded resources.** Flow budgets, bounded queues, timeouts and
  backpressure for the TUN path and relays; configuration, wire formats and
  FFI lifecycle are covered by fuzz targets.
- **Xray-compatible configurations.** VLESS with REALITY, `xtls-rprx-vision`,
  XHTTP and Mux, plus VMess AEAD, Trojan, Shadowsocks (2022 and classic AEAD),
  Hysteria 2 and WireGuard. The parser accepts a
  [documented subset](docs/config-compatibility.md) and rejects unsupported
  fields with their JSON path.
- **Built for mobile.** A stable [C ABI](docs/ffi.md) with a static
  `XrayRust.xcframework`, a Swift Package and Android AAR, reference
  `XrayPacketTunnelProvider` and `XrayVpnService`, link import, live connection
  inventory, traffic counters and diagnostics.
- **Checked against the reference.** CI replays Go-oracle fixtures and runs
  interoperability against a pinned Xray-core (see
  [verification](docs/verification.md)).
- **Measured characteristics.** Reproducible upstream benchmarks are
  published; see [Benchmarks](#benchmarks).

> [!NOTE]
> XRAY Albedo is a client-side core. It has not had an independent security
> audit; "supported" means implemented and covered by tests, not full
> behavioural parity with every Xray-core release. See [status](docs/status.md)
> and [Xray-core differences](docs/xray-core-differences.md).

## Supported protocols

| Outbound | Transports | TLS | REALITY | Vision | UDP | Mux / XUDP |
| --- | --- | :---: | :---: | :---: | :---: | :---: |
| **VLESS** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP (H1/H2/H3) | ✅ | ✅ RAW, gRPC, XHTTP | ✅ RAW¹ | ✅ | ✅² |
| **VMess AEAD** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ✅² |
| **Trojan** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **Shadowsocks** 2022, classic AEAD³ | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **Hysteria 2** | Own QUIC carrier, Salamander, port hopping | QUIC | ➖ | ➖ | ✅ | ➖ |
| **WireGuard** | Own UDP carrier | ➖ | ➖ | ➖ | ✅ | ➖ |
| **SOCKS5** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ✅ | ❌ |
| **HTTP `CONNECT`** | RAW, WebSocket, HTTPUpgrade, gRPC, XHTTP | ✅ | ✅ RAW, gRPC, XHTTP | ➖ | ❌ | ❌ |
| **Freedom, blackhole, DNS** | Direct | ➖ | ➖ | ➖ | ✅ | ➖ |

✅ supported subset · ❌ not supported · ➖ not applicable.

¹ Direct mode over RAW with TLS or REALITY; on other transports Vision
requires VLESS encryption, as in Xray. ² Enabled through `settings.multiplex`
on VLESS and VMess outbounds; the legacy top-level `mux` is accepted with a
warning and ignored, as in Xray-core v26.12.22. ³ `aes-128-gcm`, `aes-256-gcm`,
`chacha20-poly1305` and `xchacha20-poly1305` with Xray aliases; no stream
ciphers or `none`.

**Inbounds:** SOCKS5 (no-auth or RFC 1929 password, `CONNECT` and `UDP
ASSOCIATE`), HTTP `CONNECT`, TUN via a packet API or file descriptor with a
userspace TCP/UDP stack, and Linux TPROXY.

**Routing and DNS:** Xray field rules with `geosite`/`geoip`, balancers with
`observatory` health checks, DoT/DoH/DoQ, fake IP and hot-swappable routing
policy.

**Security extras:** uTLS-shaped ClientHellos, VLESS encryption
(ML-KEM-768/X25519), ClientHello fragmentation, UDP noise, and UDP port
hopping for Hysteria 2 and XHTTP over HTTP/3.

### Not supported yet

- Shadowsocks stream ciphers and `none`, legacy VMess authentication, and
  server-side proxy protocols.
- Generic HTTP/2, QUIC and KCP transports beyond the documented ones, and
  stream transports outside raw, WebSocket, HTTPUpgrade, gRPC, XHTTP and mKCP.
- The server side of the reverse proxy, `observatory` command/API services,
  regex `leastLoad` costs, and outbound chaining outside the documented
  transport-layer TCP subset.
- Full Xray DNS, policy/statistics, sniffing and routing semantics.

## Quick start

### CLI

Build the `xray-rust` binary, export an example profile, validate it and run it:

```sh
cargo build --locked -p xray-cli          # produces target/debug/xray-rust
target/debug/xray-rust config example vless-tls > client.json
target/debug/xray-rust config check --config client.json --json
target/debug/xray-rust run -config client.json
```

`config check` parses the profile without starting the core or touching the
network and reports problems with their JSON path. The exported examples
(`socks-direct`, `vless-tls`, `hysteria2`, `wireguard`, `xhttp-download`,
`dns-routing`, …) use synthetic endpoints and credentials: supply your own
before running. See [configuration tooling](docs/config-tooling.md).

For a credential-free smoke run, `examples/freedom.json` starts a SOCKS5
listener at `127.0.0.1:1080`, routes directly through the host network and
runs until `Ctrl-C`; on Unix, SIGTERM also stops it gracefully:

```sh
cargo run --locked -p xray-cli -- run \
  -config examples/freedom.json
```

For VLESS, copy a synthetic fixture from `tests/fixtures/configs/` outside the
repository and replace every placeholder. Never commit a live UUID, key, short
ID, endpoint, or subscription URL.

Xray-compatible local CLI utilities (`version`, `uuid`, `x25519`, `wg`,
`mldsa65`, `mlkem768`, `vlessenc`, `base64`, `tls cert/hash/ping/ech`) and the
local control plane (`run --control-socket <path>` plus `api status/stats/lsi/lso/bi/bo/...`)
are documented in the [Stage 3 audit](docs/stage3-cli-control-plane-audit.md).

## Mobile SDKs

### Building from source

Prerequisites: Rust via `rustup` (exact version in
[`rust-toolchain.toml`](rust-toolchain.toml)), a C toolchain, Go (oracles and
interop tests only), Xcode for Apple artifacts, or JDK 17+ / Android SDK 35 /
CMake 3.22.1 / NDK 26.3.11579264 for Android.

Apple:

```sh
scripts/check-mobile-toolchains.sh --apple
scripts/build-apple-xcframework.sh
scripts/fetch-geodata.sh
open platform/apple/XrayClient/XrayClient.xcodeproj
```

The Xcode project consumes `target/mobile/apple/XrayRust.xcframework` through
the local Swift Package. Schemes: `XrayClient`, `XrayClientTv`,
`XrayClientMac`. For signing, copy
`platform/apple/XrayClient/Config/Local.xcconfig.example` to `Local.xcconfig`
and set your bundle prefix and Team ID. The project builds unsigned under
`org.example` by default; the tunnel target needs the `packet-tunnel-provider`
entitlement.

The Swift Package (`platform/apple/Package.swift`) provides
`XrayMobileAdapter`, `XrayAppleShared`, `XrayAppleClient` and
`XrayAppleTunnel` products; the reference provider is
`XrayPacketTunnelProvider`.

Android:

```sh
scripts/check-mobile-toolchains.sh --android
scripts/build-android-adapter.sh
```

Output: `platform/android/xraymobile/build/outputs/aar/xraymobile-debug.aar`.
Kotlin API: `XrayVpnService`, `startXrayTunnel`, `XrayTunRuntimeProfile`,
package `org.xrayrust.mobile`. See
[Android integration](platform/android/README.md).

The fork does not publish prebuilt Maven/SPM packages yet: build the SDKs from
this repository. Upstream packages from `aimalygin/xray-rust-mobile` and
`aimalygin/xray-rust-kmp` do not belong to this fork and may have a different
API.

## Architecture

```mermaid
flowchart TB
    subgraph Host["Host application"]
        App["iOS / tvOS / macOS / Android"]
        SDK["SDK<br/>Swift: XrayMobileAdapter, XrayAppleTunnel<br/>Kotlin: XrayCore, XrayVpnService"]
        App --> SDK
    end

    SDK -->|"JSON config, packets or TUN fd,<br/>socket protection"| FFI["xray-ffi<br/>C ABI + Tokio"]
    CLI["xray-cli<br/>xray-rust run"]
    FFI --> Config["xray-config<br/>Xray JSON subset, geodata"]
    CLI --> Config
    Config --> Core
    FFI -->|"lifecycle, packets"| Core
    CLI --> Core

    subgraph Core["xray-core-rs"]
        Inbounds["Inbounds<br/>SOCKS5 · HTTP · TUN (smoltcp)"]
        Routing["xray-routing<br/>rules, balancers"]
        DNS["DNS<br/>DoT · DoH · DoQ · fake IP"]
        Outbounds["Outbounds · xray-proxy<br/>VLESS · VMess · Trojan · Shadowsocks<br/>Hysteria 2 · WireGuard"]
        Transports["xray-transport<br/>TCP · TLS/uTLS · REALITY<br/>WS · gRPC · XHTTP · QUIC"]
        Inbounds --> Routing
        Routing --> DNS
        Routing --> Outbounds
        Outbounds --> Transports
    end

    Transports --> Net(("Network"))
```

The C ABI is declared in
[`crates/xray-ffi/include/xray_ffi.h`](crates/xray-ffi/include/xray_ffi.h);
public symbols use prefixes `xray_core_*`, `xray_tun_*`, `xray_ffi_*`,
`xray_error_*`. C ABI types are `XrayStatus`, `XrayError`, `XrayCoreHandle`,
`XrayTunStats` and others with the `Xray` prefix. Lifecycle and threading
contract: [docs/ffi.md](docs/ffi.md).

The host owns the VPN interface, user consent and profile storage. The core
parses a profile once per handle, routes each flow and dials the selected
outbound. In Android with `VpnService`, every outbound socket passes through
`VpnService.protect(fd)`. See [architecture](docs/architecture.md).

## Benchmarks

The numbers below are published upstream `xray-rust` measurements dated
2026-12-17: a comparison with Xray-core `v26.11.9` and sing-box `v1.14.4` on an
Apple M6 (32 GB RAM, macOS 27.2.1), median of five localhost runs, memory as
peak RSS. These are not measurements of this fork and not of an iOS extension;
a mobile client needs its own `phys_footprint` measurement on a phone.

| Scenario (↑ means higher is better) | xray-rust (upstream) | Xray-core | sing-box |
| --- | ---: | ---: | ---: |
| Idle RSS, MiB | **5.2** | 27.9 | 30.8 |
| 1,000 idle SOCKS flows, MiB | **17.4** | 79.1 | 76.0 |
| RSS with real geodata, MiB | **8.9** | 34.5 | unsupported |
| VLESS + REALITY + Vision bulk, Gbps ↑ | **17.5** | 16.1 | — |
| VLESS + REALITY + Vision CPU, ms/GiB | **470** | 640 | — |
| UDP round trip, µs | **28** | 40 | 29 |
| Plain TCP bulk through SOCKS, Gbps ↑ | 71.6 | 57.6 | **78.4** |
| Reconnect burst setup, µs | 1,203 | **954** | 1,235 |

Methodology and historical reports: [benchmarks](docs/benchmarks.md),
[results](docs/benchmarks/results.md),
[2026-12-17 report](docs/benchmarks/results/2026-12-17-v26.11.9-three-engine/README.md).
Mobile-network and TUN results depend on the device, path and application
workload.

## Limitations and security

- Pre-1.0 repository: API and behaviour may change without compatibility.
- No independent security audit has been performed.
- Configuration is a documented subset of Xray JSON, not a full Xray-core
  replacement; unsupported fields are rejected.
- iOS extension memory and performance have not been measured. Upstream
  numbers from their test application do not prove savings in a different
  client.
- Secrets (UUIDs, keys, subscription URLs) must never enter the repository,
  logs or reports.

## Project layout

```text
crates/
├── xray-cli               CLI: run, config check/example/contract
├── xray-config            Xray JSON subset parser and geodata
├── xray-core-rs           lifecycle, inbounds, routing, DNS, TUN
├── xray-ffi               C ABI and embedded Tokio runtime
├── xray-proxy             wire formats: SOCKS/HTTP, VLESS, VMess,
│                          Trojan, Shadowsocks, Hysteria 2, WireGuard, Mux
├── xray-transport         TCP, TLS, REALITY, DNS, ClientHello shaping
├── xray-routing           rule matchers and policy evaluation
├── xray-tun               bounded packet queues and TUN
├── xray-utls              uTLS ClientHello profiles
├── xray-vless-encryption  VLESS encryption client
├── xray-wireguard         WireGuard with a userspace TCP/UDP interface
├── xray-runtime           shutdown coordination
└── xray-bench             benchmark harness against Xray-core and sing-box
platform/
├── android                Kotlin wrapper, JNI, XrayVpnService, AAR
└── apple                  Swift Package, XrayPacketTunnelProvider, XrayClient
tools/                     Go oracles and reference builds
tests/                     shared fixtures and compatibility data
fuzz/                      cargo-fuzz targets
scripts/                   build, interop, benchmark and release checks
docs/                      status, compatibility, architecture, evidence
vendor/                    forks of crates the workspace builds on
website/                   project website source
```

## Documentation

- [Status and features](docs/status.md)
- [Configuration compatibility](docs/config-compatibility.md)
- [Xray-core differences](docs/xray-core-differences.md)
- [Architecture](docs/architecture.md)
- [C ABI and ownership](docs/ffi.md)
- [Configuration tooling](docs/config-tooling.md)
- [Verification](docs/verification.md)
- [Mobile testing](docs/mobile-testing.md)
- [Benchmark methodology](docs/benchmarks.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Third-party notices](THIRD_PARTY_NOTICES.md)

> Historical reports under `docs/device-results/`, `docs/benchmarks/results/`,
> `docs/superpowers/` and release records keep upstream names and were not
> rewritten for the fork brand.

## Development and testing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- \
  -D warnings -W clippy::perf -W clippy::suspicious
cargo test --workspace --exclude xray-rust-fuzz --all-targets --locked
```

A self-contained data-path test without an external server:

```sh
cargo test --locked -p xray-core-rs \
  --test runtime_data_path_tests \
  socks_client_reaches_echo_target_through_freedom_outbound
```

Read [mobile testing](docs/mobile-testing.md) before building mobile SDKs or
running live tests. Report security issues privately as described in
[SECURITY.md](SECURITY.md).

## License, fork rights and third-party components

- **Upstream project.** XRAY Albedo 26.11.9 is based on
  [`aimalygin/xray-rust`](https://github.com/aimalygin/xray-rust), distributed
  under the [Mozilla Public License 2.0](LICENSE). Upstream copyrights, licence
  and notices are retained.
- **Fork.** Changes, the XRAY Albedo 26.11.9 branding, this README and the
  fork's repository organisation belong to the fork owner and fork
  contributors. The fork is an independent project and is not affiliated with
  XTLS/Xray-core or the author of `xray-rust`; Xray-core and XTLS mentions only
  identify compatibility, and their trademarks belong to their owners.
- **MPL-2.0 is file-level copyleft.** Code under MPL-2.0 may be used, modified,
  distributed and embedded in closed products (Larger Work). For Covered
  Software and modified files, MPL obligations apply: keep notices and licence
  text, publish source of modified MPL files and tell binary recipients where
  to obtain it; contributor patent licence applies; no trademark rights are
  granted; there is no warranty.
- **Fork source is public.** All fork source is available in this public
  repository; changes to MPL-covered files are also distributed under
  MPL-2.0. Separate fork materials (name, README, presentation) are not
  automatically relicensed, but do not restrict rights to MPL-covered code.
- **Third-party components.** uTLS profile data is BSD-3-Clause; V2Fly/DB-IP
  GeoIP is CC BY-SA 4.0 (attribution and share-alike for the databases and
  derivatives); Gradle Wrapper is Apache-2.0; vendored h2/h3/quinn/gotatun/
  smoltcp and Rust/npm dependencies keep their authors' licences. Full texts
  and attribution are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). When
  distributing builds with GeoData, retain the notices and comply with those
  licences.
- **No warranty.** The software is provided "as is", without express or
  implied warranties. This description is not legal advice.

## Star history

[![Star History Chart for XRAY Albedo 26.11.9](https://api.star-history.com/svg?repos=tagashi666/XRAY-Albedo&type=Date)](https://star-history.com/#tagashi666/XRAY-Albedo&Date)

[Русская версия](README.md)
