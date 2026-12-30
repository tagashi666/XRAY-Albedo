#!/usr/bin/env python3
"""Compare Linux raw-IP TUN paths on loopback. Python 3.11+, iproute2 and /dev/net/tun.

This uses the Mobile profile of the same Rust core as the SDK. It does not
simulate an iOS kernel, Network Extension or the tester's modified Go stack.
Each engine gets a new TUN fd with identical MTU and no segmentation offload.
Requires permission for an isolated network namespace. No external traffic.
"""
import argparse
import asyncio
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import termios
import time

from desktop_stress import load, proxy
from run_mobile_loopback import make_graph

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platform/desktop"))
import test_linux_tun as tun

BLOCK = bytes(range(256)) * 128
MODES = ("direct", "reality", "grpc", "hy2", "h3", "h2", "h1", "ws", "ws-mux")


def block(index, seq):
    return struct.pack("!II", index, seq) + BLOCK[8:]


async def receive(reader, index, blocks):
    for seq in range(blocks):
        if await reader.readexactly(len(BLOCK)) != block(index, seq):
            raise RuntimeError(f"payload mismatch at connection {index}, block {seq}")


async def send(writer, index, blocks):
    for seq in range(blocks):
        writer.write(block(index, seq))
        await writer.drain()


async def peer(reader, writer):
    try:
        mode, index, count = struct.unpack("!cII", await reader.readexactly(9))
        if count > 2048:
            raise ValueError("unexpected transfer size")
        if mode == b"D":
            await send(writer, index, count)
        elif mode == b"U":
            await receive(reader, index, count)
        else:
            raise ValueError("bad direction")
        writer.write(b"done")
        await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        # Paused readers are explicitly closed before their response completes.
        pass
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


async def transfer(port, index, blocks, upload):
    reader, writer = await asyncio.open_connection(tun.PEER, port, local_addr=(tun.SOURCE, 0))
    try:
        writer.write(struct.pack("!cII", b"U" if upload else b"D", index, blocks))
        await writer.drain()
        if upload:
            await send(writer, index, blocks)
        else:
            await receive(reader, index, blocks)
        if await reader.readexactly(4) != b"done":
            raise RuntimeError("no verification from test server")
    finally:
        writer.close()
        await writer.wait_closed()


async def control(port):
    start = time.perf_counter()
    async with asyncio.timeout(3):
        await transfer(port, 0, 0, False)
    return 1000 * (time.perf_counter() - start)


async def resume(sock, index, unread):
    """Verify a prefix beyond the bytes that were already in the TCP queue."""
    loop = asyncio.get_running_loop()
    data = b""
    try:
        async with asyncio.timeout(8):
            for seq in range((unread + len(BLOCK) - 1) // len(BLOCK) + 1):
                while len(data) < len(BLOCK):
                    chunk = await loop.sock_recv(sock, len(BLOCK) - len(data))
                    if not chunk:
                        return "early_eof"
                    data += chunk
                if data != block(index, seq):
                    return "mismatch"
                data = b""
    except (TimeoutError, OSError) as exc:
        return type(exc).__name__
    finally:
        sock.close()
    return "ok"


async def paused(port, pid, count):
    # Raw sockets only: asyncio.StreamReader would drain the kernel receive
    # queue before the test could sample it. Always close pending sockets.
    loop = asyncio.get_running_loop()
    clients = []
    async with asyncio.timeout(24):
        with contextlib.ExitStack() as cleanup:
            start = time.monotonic()
            for index in range(count):
                await asyncio.sleep(max(0, start + .1 * index - time.monotonic()))
                sock = cleanup.enter_context(socket.socket())
                sock.setblocking(False)
                sock.bind((tun.SOURCE, 0))
                await loop.sock_connect(sock, (tun.PEER, port))
                await loop.sock_sendall(sock, struct.pack("!cII", b"D", index, 2048))
                clients.append(sock)
            opened = time.monotonic() - start
            if opened >= 5:
                raise RuntimeError("late opens, cannot compare this sample")
            await asyncio.sleep(max(0, start + 5 - time.monotonic()))
            info = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104) for s in clients]
            sizes = [struct.unpack("=I", fcntl.ioctl(s, termios.FIONREAD, bytes(4)))[0]
                     for s in clients]
            row = dict(opened_ms=1000 * opened, sample_ms=1000 * (time.monotonic() - start),
                       receive_buffers=[s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
                                        for s in clients], unread_bytes=sum(sizes),
                       unread_by_socket=sizes,
                       max_bytes=max(sizes), timestamps=sum(bool(i[5] & 1) for i in info),
                       established=sum(i[0] == 1 for i in info), sample=load.sample(pid))
            for name, at in (("during", 5), ("late", opened + 5)):
                await asyncio.sleep(max(0, start + at - time.monotonic()))
                try:
                    row[name + "_ms"] = await control(port)
                except (TimeoutError, OSError, asyncio.IncompleteReadError) as error:
                    row[name + "_error"] = type(error).__name__
            row["late_unread"] = [struct.unpack("=I", fcntl.ioctl(s, termios.FIONREAD, bytes(4)))[0]
                                  for s in clients]
            row["late_established"] = sum(s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)[0] == 1
                                          for s in clients)
            row["resume"] = await asyncio.gather(*(
                resume(sock, index, row["late_unread"][index]) for index, sock in enumerate(clients)
            ))
    try:
        row["after_ms"] = await control(port)
    except (TimeoutError, OSError, asyncio.IncompleteReadError) as error:
        row["after_error"] = type(error).__name__
    return row


@contextlib.contextmanager
def process(command, **kwargs):
    proc = subprocess.Popen(command, **kwargs)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextlib.asynccontextmanager
async def client(binary, cfg, directory, profile):
    path = directory / "client.json"
    path.write_text(json.dumps(cfg))
    with open("/dev/net/tun", "r+b", buffering=0) as device, (directory / "client.log").open("w+b") as log:
        fd = device.fileno()
        tun.configure_tun(fd)
        env = dict(os.environ, XRAY_TUN_FD=str(fd), XRAY_TUN_PROFILE=profile)
        env.pop("XRAY_TUN_COLLECT_TCP_TIMINGS", None)
        env.pop("xray.tun.collect_tcp_timings", None)
        env["xray.tun.profile"] = profile
        env["xray.tun.fd"] = str(fd)
        with process([binary, "run", "-c", path], pass_fds=(fd,), env=env, cwd=directory,
                     stdout=log, stderr=log) as proc:
            await asyncio.sleep(.2)
            if proc.poll() is not None:
                log.seek(0)
                raise RuntimeError(f"client startup failed with exit {proc.returncode}")
            yield proc.pid
            if proc.poll() is not None:
                raise RuntimeError("unexpected proxy exit")


def reality(root, args, stack):
    origin = stack.enter_context(process([args.origin, "origin"], stdout=subprocess.PIPE))
    address = json.loads(origin.stdout.readline())["address"]
    if not address.startswith("127.0.0.1:"):
        raise ValueError("expected local TLS origin")
    server, graph = make_graph(root, "tcp", 1, None, False)
    node = graph["outbounds"][0]
    inbound = server["inbounds"][0]
    keys = subprocess.check_output([args.go, "x25519"], text=True).splitlines()
    private, public = [line.split(": ", 1)[1] for line in keys[:2]]
    short = secrets.token_hex(8)
    host = "encryption-oracle.test"
    node["settings"]["flow"] = inbound["settings"]["clients"][0]["flow"] = "xtls-rprx-vision"
    node["streamSettings"] = dict(network="tcp", security="reality",
                                  realitySettings=dict(serverName=host, fingerprint="chrome",
                                                       publicKey=public, shortId=short))
    inbound["streamSettings"] = dict(network="tcp", security="reality",
                                     realitySettings=dict(dest=address, serverNames=[host],
                                                          privateKey=private, shortIds=[short]))
    return server, graph


@contextlib.contextmanager
def relay(port, *, lte=False):
    """Approximate the tester's path only between the two proxy processes."""
    def tc(*args):
        subprocess.run(["tc", *args], check=True)

    tc("qdisc", "add", "dev", "lo", "root", "handle", "1:", "prio", "bands", "3",
       "priomap", *(["0"] * 16))
    try:
        rates = ("8mbit", "40mbit") if lte else ("300mbit", "900mbit")
        for band, field, rate in ((2, "dport", rates[0]), (3, "sport", rates[1])):
            tc("qdisc", "add", "dev", "lo", "parent", f"1:{band}", "handle", f"{band}0:",
               "netem", "delay", "60ms" if lte else "20ms", "rate", rate, "limit",
               "192" if lte else "8192", *(("loss", "1%") if lte else ()))
            for number in port if isinstance(port, list) else [port]:
                tc("filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:", "prio",
                   str(band), "u32", "match", "ip", field, str(number), "0xffff", "flowid", f"1:{band}")
        yield
    finally:
        tc("qdisc", "del", "dev", "lo", "root")


@contextlib.asynccontextmanager
async def fixture(mode, args, root):
    local = {"tag": "local", "protocol": "freedom", "settings": {"redirect": f"{tun.LOOPBACK}:0"}}
    graph = {"log": {"loglevel": "none"}, "inbounds": [
        {"protocol": "tun", "tag": "app", "settings": {"name": tun.DEVICE, "mtu": 1500}}],
        "outbounds": [local]}
    async with contextlib.AsyncExitStack() as stack:
        if mode != "direct":
            if mode == "reality":
                server, routes = reality(root, args, stack)
            else:
                server, routes = make_graph(root, mode, 1, None, False)
            # Keep the fixture's loopback-only firewall on the server. Its
            # redirect needs the port from the TUN peer's original target.
            server["routing"]["rules"][0]["ip"] = [tun.PEER]
            server["outbounds"][1]["settings"]["redirect"] = f"{tun.LOOPBACK}:0"
            graph["outbounds"] = routes["outbounds"]
            ready = None if mode in ("hy2", "h3") else server["inbounds"][0]["port"]
            await stack.enter_async_context(proxy(args.go, server, root, "server", ready))
            if args.relay:
                stack.enter_context(relay(server["inbounds"][0]["port"]))
        yield graph


async def run_client(args, binary, config, root, port, row):
    async with client(binary, config, root, args.profile) as pid:
        row["start"] = load.sample(pid)
        row["cold_ms"] = await control(port)
        row["control_ms"] = [await control(port) for _ in range(5)]
        row["warm_ms"] = statistics.median(row["control_ms"])
        row["waves"] = {}
        for label, count, upload in (("down1", 1, False), ("down8", 8, False), ("up8", 8, True)):
            rates = row["waves"][label] = []
            n = args.mib * 32
            for wave in range(args.waves + 1):
                before = load.sample(pid)
                t0 = time.perf_counter()
                async with asyncio.timeout(60):
                    async with asyncio.TaskGroup() as group:
                        for i in range(count):
                            group.create_task(transfer(port, i, n, upload))
                elapsed = time.perf_counter() - t0
                end = load.sample(pid)
                if wave:
                    rates.append(dict(seconds=elapsed, verified_mib=args.mib * count,
                                      mib_s=args.mib * count / elapsed,
                                      cpu_s=end["cpu_s"]-before["cpu_s"],
                                      rss_kib=end["rss_kib"]))
        row["before_pause"] = load.sample(pid)
        if args.paused:
            row["paused"] = await paused(port, pid, args.readers)
        row["end"] = load.sample(pid)
        if args.paused:
            p = row["paused"]
            if (p["established"] != args.readers or p["late_established"] != args.readers or
                    min(p["unread_by_socket"]) == 0 or min(p["late_unread"]) == 0 or
                    any(status != "ok" for status in p["resume"]) or
                    "during_error" in p or "late_error" in p or "after_error" in p):
                raise RuntimeError(f"incomplete paused scene, data on "
                                   f"{sum(bool(n) for n in p['unread_by_socket'])}/{args.readers}, "
                                   f"resumed {p['resume'].count('ok')}/{args.readers}")


async def bench(args):
    binaries = {"go": args.go, "candidate": args.candidate}
    if args.baseline:
        binaries["baseline"] = args.baseline
    manifest = {}
    for k, binary in binaries.items():
        manifest[k] = {"sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                       "version": subprocess.check_output([binary, "version"], text=True).splitlines()[0]}
    if not (manifest["go"]["version"].startswith("Xray 26.12.22 ") and
            "cb0b20e" in manifest["go"]["version"]):
        raise SystemExit("use Xray-core 26.12.22 cb0b20e as reference")
    failed = False
    with args.output.open("x", encoding="utf-8") as output:
        print(json.dumps(dict(binaries=manifest, workers=args.workers, waves=args.waves,
                              mib=args.mib, rounds=args.rounds, modes=args.modes,
                              kernel=os.uname().release, mtu=1500, profile=args.profile,
                              paused=args.paused, readers=args.readers, disable_chrome_parrot=True,
                              relay=args.relay,
                              clock_ticks=os.sysconf("SC_CLK_TCK"),
                              harness_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                              origin_sha256=hashlib.sha256(args.origin.read_bytes()).hexdigest()
                              if args.origin else None)), file=output, flush=True)
        for mode in args.modes:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                async with fixture(mode, args, root) as config:
                    order = list(binaries)
                    for rep in range(args.rounds):
                        for position, name in enumerate(order):
                            row = dict(mode=mode, round=rep, engine=name, position=position)
                            offset = time.time() - time.monotonic()
                            try:
                                async with receiver() as port:
                                    await run_client(args, binaries[name], config, root, port, row)
                                rates = [round(statistics.median(w["mib_s"] for w in series), 2)
                                         for series in row["waves"].values()]
                                print(mode, rep, name, rates, "MiB/s", flush=True)
                            except Exception as exc:
                                failed = True
                                row["error"] = type(exc).__name__
                                print(mode, rep, name, repr(exc)[:400], file=sys.stderr, flush=True)
                            row["clock_delta_s"] = time.time() - time.monotonic() - offset
                            print(json.dumps(row), file=output, flush=True)
                        order = order[1:] + order[:1]
    if failed:
        raise SystemExit(1)


@contextlib.asynccontextmanager
async def receiver():
    # A previous paused scene must not supply data to the next engine.
    # Use a fresh listener and own every accepted task until cancellation.
    tasks = {}

    def accept(reader, writer):
        task = asyncio.create_task(peer(reader, writer))
        tasks[task] = writer
        task.add_done_callback(tasks.pop)

    server = await asyncio.start_server(accept, tun.LOOPBACK, 0)
    try:
        yield server.sockets[0].getsockname()[1]
    finally:
        # On Python 3.12+ wait_closed may also wait for existing peers.
        # Terminate blocked sends before waiting for the listener.
        server.close()
        for task, writer in tasks.items():
            writer.transport.abort()
            task.cancel()
        async with asyncio.timeout(5):
            await asyncio.gather(*tasks, return_exceptions=True)
            await server.wait_closed()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--origin", type=Path, help="local encryption-oracle built by the pinned suite")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--modes", nargs="+", choices=MODES, default=["direct", "grpc", "hy2", "h3"])
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--waves", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--mib", type=int, default=4, choices=range(1, 65))
    parser.add_argument("--paused", action="store_true")
    parser.add_argument("--relay", action="store_true",
                        help="shape the proxy hop with netem (20 ms each way, 900/300 Mbit/s)")
    parser.add_argument("--readers", type=int, choices=range(1, 41), default=16)
    parser.add_argument("--profile", choices=["mobile", "low-memory"], default="mobile")
    args = parser.parse_args()
    if args.workers < 1 or args.rounds < 1 or args.waves < 1:
        parser.error("workers, rounds and waves must be positive")
    if "reality" in args.modes and not args.origin:
        parser.error("--origin is required for REALITY")
    if "direct" in args.modes and args.relay:
        parser.error("direct mode has no proxy hop to shape")
    for attr in ("go", "candidate", "baseline", "origin"):
        if getattr(args, attr):
            setattr(args, attr, getattr(args, attr).resolve(strict=True))
    tun.isolate()
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    os.environ.update(GOMAXPROCS=str(args.workers), TOKIO_WORKER_THREADS=str(args.workers))
    asyncio.run(bench(args))
