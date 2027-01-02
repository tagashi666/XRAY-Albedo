# Quinn 0.11.12: bounded transmit quantum, receive batch and the socket before a rebind

Canonical archive: https://static.crates.io/crates/quinn/quinn-0.11.12.crate

SHA256: `4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11`. Upstream licenses and complete source are retained.

## Package

The copy is the package `xray-quinn` 0.11.1201: quinn 0.11.12, fork release 1
(`docs/vendored-forks.md`). The library is still named `quinn`.
`XRAY-PATCH.diff` carries that in the manifest, the lockfile and a notice
above upstream's README. The manifest changes the name, version, description
and `repository`, and excludes `Cargo.toml.orig` and `.cargo_vcs_info.json`:
both came with upstream's archive, and cargo writes its own into every
package. It names quinn-proto as the package `xray-quinn-proto`, by the path
`../quinn-proto` in this repository and by version when published; upstream's
manifest asks for quinn-proto 0.11.18, and this copy has always been built on
the vendored 0.11.19. The lockfile is the published one brought in line with
the manifest.

## Changes

Rebased from 0.11.9 with the vendored quinn-proto's move to 0.11.19; the
patch applied without conflicts. 0.11.12 also bounds `read_to_end` by the
cumulative size of what it reads, fixes the connection and endpoint handle
reference counts, and handles a timer whose deadline has passed without
polling it.

The connection driver yields after its datagram counter reaches 64 instead of 20.
A final GSO group may exceed that threshold by up to nine datagrams.
The quantum remains finite; socket backpressure and the congestion controller
still bound sends. This reduces connection-lock and task scheduling handoffs.
`Connection::set_stream_receive_window` forwards to quinn-proto's setter of the
same name, which sets the default receive window for streams.

Unpublished 0.11.1201 adds `RecvStream::set_receive_window` for mobile
Hysteria 2 (Hy2). It checks 0-RTT acceptance, forwards the override to
`xray-quinn-proto` 0.11.1903 and wakes the connection driver. The protocol
queues `MAX_STREAM_DATA` immediately for that stream, so a blocked sender
can resume without a further read. Sibling streams keep their own windows.

Albedo also exposes this operation as `Connection::set_bidi_receive_window`
for HTTP/3 requests whose receive halves are owned by the HTTP library.
The setter accepts a stream ID on an established connection, rejects
unidirectional and peer-initiated streams and leaves the connection default unchanged.

`Connection::notify_on_bidi_capacity` lets HTTP/3 pools subscribe once to
the peer granting more bidirectional streams. The connection driver keeps
Quinn's regular stream notifications and wakes the pool waiters after
releasing its lock. Only `StreamEvent::Available` for `Dir::Bi` triggers
this hook. Several grants in one driver turn can share a wakeup. A pool
arms its waiter before probing and rechecks capacity after each wakeup.
No probe stream, timer or task is created. The subscriber list is allocated
on first registration. Subscriptions are weak, deduplicated and pruned on
registration and dispatch.

Single-slot endpoints prepare only one metadata entry and one input
descriptor on each poll. The GRO buffer and wire limits are unchanged.

The endpoint now hands off a run of up to eight consecutive protocol events
for one connection in a single channel message. A mobile client usually
offers one receive slot, so a run can span successive ready socket reads
within the same driver turn. It never waits for more packets. A handle
change, a stateless response, a new connection, the work limit, Pending
or a socket error flushes the run. Rebind and Close retain their own channel
messages. The connection driver counts the original events and yields for
transmit and timers at 128, completing a final run of at most seven more.
Empty reads and ignored connection resets also count toward the receive
work limit.

A single event needs no batch allocation. Under sustained traffic one empty
event vector per endpoint can be reused without waiting on the other driver.
Every decoded packet owns its storage independently of the UDP scratch.
The final GRO segment, including a plain datagram, moves intact into the
protocol decoder. This avoids splitting off a redundant empty handle.
The receive tests check single events, run boundaries and order, buffer
reuse under contention, and GRO with a shorter final segment.

`AsyncUdpSocket::max_receive_batch` lets a socket ask its endpoint for fewer
receive slots than quinn-udp's `BATCH_SIZE`, 32 on Linux and Android. The
endpoint sizes its receive buffer for that many datagrams, clamped to
`1..=BATCH_SIZE`, and offers the socket only those slots; the default keeps
upstream's batch. With GRO each slot holds 64 segments, so the upstream buffer
takes 2.9 MiB per endpoint, and XHTTP H3 opens an endpoint for every
connection.

The Tokio UDP implementation offers a private-constructor `SharedReceiver`
handle. Transparent wrappers such as Albedo's batch cap can forward this
handle. Quinn then reads directly through the built-in receiver. A worker
keeps at most one temporary receive allocation of up to 128 KiB. It offers
the socket exactly the original number of slots and bytes per slot even if
the cached allocation is larger. Custom receivers and larger batches use
private endpoint storage. Selection is per socket, including across a rebind.

Transmit scratch is bounded separately to one vector of up to 32 KiB per
thread. A write that blocks keeps the complete datagram group with its
connection until it can be retried, including across worker migration.
Both paths remove the allocation from thread-local storage before calling
any other code. Nested calls use independent storage. The existing GRO
and GSO segment limits, packet sizes and work limits are unchanged.

After `Endpoint::rebind`, the previous socket goes on receiving for three
seconds after the first packet on the new one, where upstream closes it on
that packet; and the endpoint driver comes back to it when the work limiter
ended its poll with datagrams left, where upstream ignored that and left the
socket without a wake-up. A peer's datagrams for the old path arrive after
its first one for the new path whenever the old path is the slower one:
upstream dropped those with the socket, and read what had arrived earlier
only at the next packet on the new socket. QUIC sends a DATAGRAM frame once,
so a tunnel over datagrams lost its packets of that moment.

## The rustls dependency

The `rustls` dependency is the crates.io package `shaped-rustls` (the
ClientHello-shaping fork of rustls 0.23.46, whose library is still named
`rustls`), version `0.23.4600`, where upstream's manifest names the `rustls`
package. The workspace builds its TLS and QUIC client
configurations on that fork's types, and it no longer puts the fork under the
name `rustls` with `[patch.crates-io]`. No source file changes for this.
The copy's lockfile names the fork release it was locked on, and
`scripts/check-vendored-sources.sh` moves it to the release the workspace
builds before the locked test, so the crate's own tests run on that one.

## No `platform-verifier` feature

`platform-verifier`, one of upstream's default features, builds a client
configuration with the rustls-platform-verifier crate, whose verifier and
builder extension are made for upstream's rustls. On `shaped-rustls` they are
types and traits of another crate, and the feature does not compile. It is
removed from this crate's features and from `xray-quinn-proto`, which held
the code. The workspace never enabled it: it builds its own
`rustls::ClientConfig` and hands it to quinn.

No source file of this crate changes for the two sections above. Apply
XRAY-PATCH.diff with zero fuzz.

The connection driver owns the receiving end of its event channel.
Terminating or cancelling the driver releases undelivered event batches
even if an application still holds a connection or stream handle.
