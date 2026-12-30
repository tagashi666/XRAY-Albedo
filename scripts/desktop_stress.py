#!/usr/bin/env python3
"""Linux loopback capacity and soak test for Albedo and Xray-core (Python 3.11+).

Only loopback routes are generated. Fault injection is limited to a child
network namespace. The normal host's interfaces and qdiscs are never modified.
"""
import argparse
import asyncio
from collections import Counter
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import socket
import statistics
import struct
import subprocess
import tempfile
import time

from run_mobile_loopback import make_graph

spec = importlib.util.spec_from_file_location("load", Path(__file__).with_name("check-albedo-load.py"))
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)
HOST = load.HOST
BLOCK = bytes(range(256)) * 64


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


async def echo(reader, writer):
    try:
        # A special first byte simulates an upstream that accepts but
        # never responds. Reading to EOF lets cancellation clean it up.
        first = await reader.readexactly(1)
        while data := await reader.read(65536):
            if first == b"L":
                await asyncio.sleep(.15)
            if first != b"S":
                writer.write(data)
                await writer.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


def inbound(number, tag):
    return {"protocol": "socks", "tag": tag, "listen": HOST, "port": number,
            "settings": {"auth": "noauth", "udp": True, "ip": HOST}}


@contextlib.asynccontextmanager
async def proxy(binary, config, root, name, ready):
    path = root / (name + ".json")
    path.write_text(json.dumps(config))
    with (root / (name + ".log")).open("w+b") as log:
        proc = subprocess.Popen([binary, "run", "-c", path], stdout=log, stderr=log, cwd=root)
        try:
            async with asyncio.timeout(15):
                while proc.poll() is None:
                    if ready is None:  # UDP-only XHTTP server
                        await asyncio.sleep(.5)
                        if proc.poll() is None:
                            break
                        continue
                    try:
                        _, writer = await asyncio.open_connection(HOST, ready)
                    except ConnectionRefusedError:
                        await asyncio.sleep(.03)
                        continue
                    writer.close()
                    await writer.wait_closed()
                    break
                else:
                    log.seek(0)
                    raise RuntimeError(log.read(4096).decode(errors="replace"))
            yield proc.pid
            if proc.poll() is not None:
                raise RuntimeError(f"{name} exited with {proc.returncode}")
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


async def exchange(pair, token):
    reader, writer = pair
    writer.write(token)
    await writer.drain()
    if await reader.readexactly(len(token)) != token:
        raise ValueError("echo data mismatch")


async def open_flow(number, target, key, stall=False, slow=False):
    reader, writer, _ = await load.connect(number, target, False)
    try:
        writer.write(b"S" if stall else b"L" if slow else b"E")
        if stall:
            writer.write(BLOCK)
            await writer.drain()
        else:
            await exchange((reader, writer), key)
        return reader, writer
    except BaseException:
        writer.close()
        raise


def reason(error):
    if isinstance(error, (asyncio.CancelledError, ValueError)):
        raise error
    return type(error).__name__


def reset(writer):
    sock = writer.get_extra_info("socket")
    if sock is None:
        raise ConnectionError("client had no socket to reset")
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    writer.transport.abort()


async def capacity(pid, number, target, count, timeout):
    held, latency, failures = [], [], Counter()

    async def dial(i):
        start = time.monotonic()
        try:
            async with asyncio.timeout(timeout):
                pair = await open_flow(number, target, i.to_bytes(8, "big"))
            latency.append(1000 * (time.monotonic() - start))
            held.append(pair)
        except Exception as error:
            failures[reason(error)] += 1

    async def verify(i, pair):
        try:
            async with asyncio.timeout(timeout):
                await exchange(pair, b"live" + i.to_bytes(8, "big"))
            return 1
        except Exception as error:
            failures[reason(error)] += 1
            return 0

    before = load.sample(pid)
    start = time.monotonic()
    try:
        # Ramp in batches to measure held capacity without overflowing the
        # accept queue or counting its length as the limit of the engine.
        for offset in range(0, count, 100):
            await asyncio.gather(*(dial(i) for i in range(offset, min(offset + 100, count))))
        elapsed = time.monotonic() - start
        await asyncio.sleep(1)
        live = sum(await asyncio.gather(*(verify(i, pair) for i, pair in enumerate(held))))
        peak = load.sample(pid)
    finally:
        for _, writer in held:
            writer.close()
    await asyncio.sleep(2)
    return dict(requested=count, opened=len(held), live=live, errors=failures, ramp_s=elapsed,
                first_echo_median_ms=statistics.median(latency) if latency else None,
                first_echo_p95_ms=sorted(latency)[(95 * len(latency)-1)//100] if latency else None,
                before=before, held=peak, after=load.sample(pid))


async def soak(pid, ports, target, seconds, emit):
    start = time.monotonic()
    totals = Counter()
    held = []
    try:
        async with asyncio.timeout(30):
            for number in ports:
                for i in range(4):
                    held.append(await open_flow(number, target, bytes([i])))
        emit(phase="ready", held=len(held), sample=load.sample(pid))
        cycle = 0
        while time.monotonic() - start < seconds:
            tick = time.monotonic()
            async with asyncio.timeout(30):
                async def churn(number, i):
                    key = cycle.to_bytes(8, "big") + i.to_bytes(4, "big")
                    reader, writer = await open_flow(number, target, key, stall=i == 0, slow=i == 1)
                    try:
                        if i == 0:
                            await asyncio.sleep(.25)
                            reset(writer)
                            totals["stalls_cancelled"] += 1
                        else:
                            await exchange((reader, writer), key + BLOCK)
                            totals["fresh"] += 1
                            if i == 1:
                                totals["slow"] += 1
                            if i % 3 == 0:
                                reset(writer)
                                totals["aborts"] += 1
                    finally:
                        writer.close()

                async with asyncio.TaskGroup() as group:
                    for i, pair in enumerate(held):
                        group.create_task(exchange(pair, cycle.to_bytes(8, "big") +
                                                   i.to_bytes(4, "big") + BLOCK))
                    for number in ports:
                        for i in range(6):
                            group.create_task(churn(number, i))
            cycle += 1
            totals["heartbeats"] += len(held)
            if cycle % 10 == 1:
                emit(phase="traffic", seconds=time.monotonic()-start, cycle=cycle,
                     sample=load.sample(pid), **totals)
            await asyncio.sleep(max(0, 1 - (time.monotonic()-tick)))
    finally:
        for _, writer in held:
            writer.close()
    emit(phase="drain", seconds=time.monotonic()-start, sample=load.sample(pid), **totals)
    await asyncio.sleep(35)
    for number in ports:
        async with asyncio.timeout(15):
            _, writer = await open_flow(number, target, b"recovered")
            writer.close()
    emit(phase="recovered", routes=len(ports), sample=load.sample(pid), **totals)


async def run(args):
    with args.output.open("x", encoding="utf-8") as output, tempfile.TemporaryDirectory() as tmp:
        def emit(**fields):
            print(json.dumps(fields), file=output, flush=True)

        root = Path(tmp)
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        need = 2 * max(args.connections) + 512
        if soft < need:
            resource.setrlimit(resource.RLIMIT_NOFILE, (need, hard))
        emit(phase="start", seconds=args.seconds, loss=args.loss, modes=args.modes,
             binaries={str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                       for p in (args.server, args.engine)})
        async with await asyncio.start_server(echo, HOST, 0, backlog=1024) as listener, \
                contextlib.AsyncExitStack() as stack:
            target = listener.sockets[0].getsockname()[1]
            config = {"log": {"loglevel": "none"}, "inbounds": [], "outbounds": [],
                      "routing": {"rules": []}}
            ports = []
            for mode in args.modes:
                number = port()
                ports.append(number)
                config["inbounds"].append(inbound(number, mode))
                if mode == "direct":
                    outbound = {"protocol": "freedom"}
                else:
                    directory = root / mode
                    directory.mkdir()
                    server, graph = make_graph(directory, mode, 1, None, False)
                    ready = server["inbounds"][0]["port"] if mode != "h3" else None
                    await stack.enter_async_context(proxy(args.server, server, directory, mode, ready))
                    outbound = graph["outbounds"][0]
                config["outbounds"].append(dict(outbound, tag=mode))
                config["routing"]["rules"].append({"type": "field", "inboundTag": [mode],
                                                   "outboundTag": mode})
            pid = await stack.enter_async_context(proxy(args.engine, config, root, "client", ports[0]))
            if args.seconds:
                await soak(pid, ports, target, args.seconds, emit)
            else:
                failed = False
                for count in args.connections:
                    if args.loss:
                        subprocess.run(["tc", "qdisc", "add", "dev", "lo", "root", "netem",
                                        "loss", f"{args.loss}%"], check=True)
                    try:
                        row = await capacity(pid, ports[0], target, count, args.timeout)
                    finally:
                        if args.loss:
                            drops = subprocess.check_output(["tc", "-s", "qdisc", "show",
                                                            "dev", "lo"], text=True)
                            subprocess.run(["tc", "qdisc", "del", "dev", "lo", "root"], check=True)
                            emit(phase="netem", stats=drops)
                    async with asyncio.timeout(args.timeout):
                        _, writer = await open_flow(ports[0], target, b"recovered")
                        writer.close()
                    emit(phase="capacity", recovered=True, **row)
                    failed |= row["live"] != count
                if args.idle_seconds:
                    start = time.monotonic()
                    checkpoints = [0, 2, 10, 30, 60, 120, 180, 300, 330]
                    for second in sorted(set(checkpoints + [args.idle_seconds])):
                        if second > args.idle_seconds:
                            break
                        await asyncio.sleep(max(0, start + second - time.monotonic()))
                        emit(phase="idle", seconds=second, sample=load.sample(pid))
                    async with asyncio.timeout(args.timeout):
                        _, writer = await open_flow(ports[0], target, b"after-idle")
                        writer.close()
                    emit(phase="recovered", routes=1, sample=load.sample(pid))
                if failed:
                    raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--connections", type=int, nargs="+", default=[100, 500, 1000, 5000])
    parser.add_argument("--modes", nargs="+", choices=["direct", "h3", "grpc", "ws-mux", "h2", "h1"],
                        default=["direct"])
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--idle-seconds", type=int, default=0,
                        help="observe idle descriptors after the final capacity probe")
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument("--loss", type=int, choices=range(31), default=0)
    args = parser.parse_args()
    if min(args.connections) < 1 or args.timeout < 1 or min(args.seconds, args.idle_seconds) < 0:
        parser.error("invalid count or timeout")
    if len(set(args.modes)) != len(args.modes) or (not args.seconds and len(args.modes) != 1):
        parser.error("use distinct modes and only one for capacity")
    if (args.loss or args.idle_seconds) and args.seconds:
        parser.error("use --loss and --idle-seconds with capacity only")
    for attribute in ("engine", "server"):
        setattr(args, attribute, getattr(args, attribute).resolve(strict=True))
    if args.loss:
        # A fresh namespace is mandatory. Do not rely on an environment
        # variable or an external caller to isolate qdisc changes.
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.unshare(0x40000000) != 0:  # CLONE_NEWNET
            raise OSError(ctypes.get_errno(), "cannot create a private network namespace")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    asyncio.run(run(args))
