#!/usr/bin/env python3
"""Reproduce the sequence of iOS stress loads on a private Linux TUN.

Use the same server and shaping for all clients. Deterministic source-port
routing exercises 40 tags without depending on leastLoad probe timing. Count
only complete, validated blocks at the receiver before the timed cutoff.
Requires the same environment as compare_mobile_tun.py. No external traffic.
"""
import argparse
import asyncio
from contextlib import nullcontext
import hashlib
import itertools
import json
import os
import socket
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from compare_mobile_tun import BLOCK, block, client, load, make_graph, proxy, relay, tun


class Scene:
    def __init__(self, exchange):
        self.exchange = exchange
        self.counter = itertools.count(10000)
        self.writers = set()
        self.peers = set()
        self.errors = []
        self.bytes = {}

    async def accept(self, reader, writer):
        self.peers.add(asyncio.current_task())
        try:
            kind, index = struct.unpack("!cI", await reader.readexactly(5))
            if kind == b"C":
                writer.write((await reader.readexactly(8)) * 2560)
                await writer.drain()
                await reader.read()
            elif kind == b"H":
                while True:
                    writer.write((await reader.readexactly(8)) * (self.exchange // 8))
                    await writer.drain()
            elif kind == b"D":
                await self.write(writer, index)
            elif kind == b"U":
                await self.read(reader, index)
            else:
                self.errors.append("unknown header")
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.transport.abort()
            self.peers.discard(asyncio.current_task())

    @staticmethod
    async def write(writer, index):
        for seq in itertools.count():
            writer.write(block(index, seq))
            await writer.drain()

    async def read(self, reader, index, paced=False):
        start = time.monotonic()
        for seq in itertools.count():
            if await reader.readexactly(len(BLOCK)) != block(index, seq):
                self.errors.append(f"corrupt block {index}/{seq}")
                return
            self.bytes[index] = (seq + 1) * len(BLOCK)
            if paced:
                await asyncio.sleep(start + self.bytes[index] / 625000 - time.monotonic())

    async def connect(self, kind, index):
        reader, writer = await asyncio.open_connection(tun.PEER, self.port, local_addr=(tun.SOURCE, index))
        self.writers.add(writer)
        writer.write(struct.pack("!cI", kind, index))
        return reader, writer

    async def ping(self, pair=None):
        async with asyncio.timeout(6):
            if pair is None:
                pair = await self.connect(b"H", next(self.counter))
            reader, writer = pair
            data = os.urandom(8)
            writer.write(data)
            await writer.drain()
            if await reader.readexactly(self.exchange) != data * (self.exchange // 8):
                raise RuntimeError("echo failed")
            return pair

    async def burst(self, count):
        results = await asyncio.gather(*(self.ping() for _ in range(count)), return_exceptions=True)
        return [r for r in results if isinstance(r, tuple)]

    async def chat(self, when):
        await asyncio.sleep(when - time.monotonic())
        opened = time.monotonic()
        writer = None
        try:
            async with asyncio.timeout(3):
                reader, writer = await self.connect(b"C", next(self.counter))
                token = os.urandom(8)
                writer.write(token)
                await writer.drain()
                if await reader.readexactly(20480) != token * 2560:
                    self.errors.append("bad chat response")
                    return False
                return (time.monotonic() - opened) * 1000
        except (OSError, asyncio.IncompleteReadError):
            return False
        finally:
            if writer:
                writer.transport.abort()

    async def loaded(self, seconds, down, up):
        start = time.monotonic()
        data, *chats = await asyncio.gather(self.wave(seconds, down, up),
            *(self.chat(start + i / 5) for i in range(5 * seconds)))
        latencies = sorted(round(ms, 2) for ms in chats if ms is not False)
        data.update(chat=len(latencies), requested_chat=len(chats), chat_ms=latencies)
        return data

    async def stream(self, index, kind, paced):
        reader, writer = await self.connect(kind, index)
        try:
            if kind == b"D":
                await self.read(reader, index, paced)
            else:
                await self.write(writer, index)
        finally:
            writer.transport.abort()

    async def ask(self, port, index):
        loop = asyncio.get_running_loop()
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.bind((tun.SOURCE, index))
            token = os.urandom(24)
            try:
                async with asyncio.timeout(2):
                    await loop.sock_sendto(sock, token, (tun.PEER, port))
                    reply, addr = await loop.sock_recvfrom(sock, 128)
                    if addr != (tun.PEER, port) or reply != token:
                        self.errors.append("bad UDP reply")
                        return False
                    return True
            except OSError:
                return False

    async def questions(self, seconds):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

            def datagram_received(self, data, addr):
                self.transport.sendto(data, addr)

        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(Echo, local_addr=(tun.LOOPBACK, 0))
        try:
            port = transport.get_extra_info("sockname")[1]
            start = loop.time()
            async with asyncio.TaskGroup() as group:
                tasks = []
                for i in range(seconds * 100):
                    await asyncio.sleep(start + i / 100 - loop.time())
                    tasks.append(group.create_task(self.ask(port, next(self.counter))))
            return sum(t.result() for t in tasks)
        finally:
            transport.close()

    async def wave(self, seconds, down, up, paced=False):
        before = load.sample(self.pid)
        start = time.monotonic()
        jobs = {(kind, next(self.counter)): None for kind in (b"D", b"U") for _ in range(down if kind == b"D" else up)}
        for kind, i in jobs:
            jobs[kind, i] = asyncio.create_task(self.stream(i, kind, paced))
        try:
            await asyncio.sleep(seconds)
            elapsed = time.monotonic() - start
            after = load.sample(self.pid)
            row = dict(cpu_s=after["cpu_s"] - before["cpu_s"], rss_kib=after["rss_kib"],
                       peak_kib=after["hwm_kib"], seconds=elapsed,
                       broken=sum(t.done() for t in jobs.values()))
            for kind, label in ((b"D", "down"), (b"U", "up")):
                counts = [self.bytes.get(i, 0) for k, i in jobs if k == kind]
                if counts:
                    row[label] = dict(mbps=round(8 * sum(counts) / elapsed / 1e6, 2),
                                      active=sum(n > 0 for n in counts), total=len(counts),
                                      verified_bytes=sum(counts), bytes_per_stream=counts)
            return row
        finally:
            for task in jobs.values():
                task.cancel()
            await asyncio.gather(*jobs.values(), return_exceptions=True)

    async def run(self, args, cfg, directory):
        listener = await asyncio.start_server(self.accept, tun.LOOPBACK, 0)
        self.port = listener.sockets[0].getsockname()[1]
        try:
            async with client(args.engine, cfg, directory, args.profile) as self.pid:
                count = dict(single=0, speed=100, torrent=200, big=150, uplink=100, both=100)[args.scene]
                held = []
                for i in range(0, count, 25):
                    held.extend(await self.burst(min(25, count-i)))
                result = dict(held=len(held), requested=count, idle=load.sample(self.pid))
                if args.scene == "torrent":
                    result["mixed"], result["answers"] = await asyncio.gather(
                        self.wave(args.seconds, 80, 24, True), self.questions(args.seconds))
                    result["questions"] = args.seconds * 100
                elif args.scene == "uplink":
                    result["upload"] = await self.loaded(args.seconds, 0, 48)
                elif args.scene == "both":
                    result["mixed"] = await self.loaded(args.seconds, 16, 16)
                elif args.scene == "big":
                    result["download"] = await self.loaded(args.seconds, 24, 0)
                    await asyncio.sleep(5)
                else:
                    if args.scene == "single":
                        result["warm"] = await self.wave(2, 8, 0)
                        result["one"] = await self.wave(args.seconds, 1, 0)
                    width = 8 if args.scene == "single" else 24
                    wave = self.wave if args.scene == "single" else self.loaded
                    result["download"] = await wave(args.seconds, width, 0)
                    result["upload"] = await wave(args.seconds, 0, width)
                result["rush"] = len(await self.burst(20))
                live = await asyncio.gather(*(self.ping(p) for p in held), return_exceptions=True)
                result["live"] = sum(isinstance(p, tuple) for p in live)
                result["end"] = load.sample(self.pid)
                result["errors"] = self.errors
                return result
        finally:
            listener.close()
            for writer in self.writers:
                writer.transport.abort()
            tasks = list(self.peers)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await listener.wait_closed()


async def run(args):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        nodes = dict(single=1, speed=40, torrent=40, big=150, uplink=40, both=40)[args.scene]
        cycles = (args.seconds * (100 if args.scene == "torrent" else 10) + 900) // 512
        server, graph = make_graph(root, args.mode, nodes, None, not args.disable_parrot, cycles=cycles)
        for rule in graph.get("routing", {}).get("rules", []):
            rule["sourcePort"] = ",".join(str(int(port) - 30000) for port in rule["sourcePort"].split(","))
        # Keep the original xmux settings for single-node tests. Pin the
        # protocol on both sides when comparing XHTTP transfer modes.
        for node in graph["outbounds"] + server["inbounds"]:
            stream = node["streamSettings"]
            if stream["network"] != "xhttp":
                continue
            if args.scene != "single":
                stream["xhttpSettings"] = dict(path="/test", mode="auto")
            if getattr(args, "xhttp_mode", None):
                stream["xhttpSettings"]["mode"] = args.xhttp_mode
        server["routing"]["rules"][0]["ip"] = [tun.PEER]
        server["outbounds"][1]["settings"]["redirect"] = f"{tun.LOOPBACK}:0"
        graph["inbounds"][0].update(tag="app", settings=dict(name=tun.DEVICE, mtu=1500))
        graph["log"] = dict(loglevel="none")
        async with proxy(args.go, server, root, "server", None):
            path = nullcontext() if getattr(args, "unshaped", False) else relay(
                [n["port"] for n in server["inbounds"]], lte=args.scene == "uplink")
            with path:
                return await Scene(args.exchange).run(args, graph, root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", required=True, type=Path)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--mode", choices=["grpc", "h1", "h2", "h3", "hy2", "tcp", "ws", "kcp", "mix"], required=True)
    parser.add_argument("--xhttp-mode", choices=["packet-up", "stream-up", "stream-one", "auto"],
                        help="override XHTTP mode on both ends, preserving the scene's xmux settings")
    parser.add_argument("--unshaped", action="store_true", help="omit the private relay's rate, delay and loss limits")
    parser.add_argument("--scene", choices=["single", "speed", "torrent", "big", "uplink", "both"], required=True)
    parser.add_argument("--profile", choices=["mobile", "low-memory"], default="mobile")
    parser.add_argument("--exchange", type=int, default=16384, choices=(8, 1024, 16384, 20480))
    parser.add_argument("--seconds", type=int, default=8, choices=range(1, 61))
    parser.add_argument("--disable-parrot", action="store_true")
    parser.add_argument("--relay-mtu", type=int, choices=(1500, 65536), default=65536,
                        help="loopback MTU in the private namespace, independent of the TUN MTU")
    args = parser.parse_args()
    if args.xhttp_mode and args.mode not in ("h1", "h2", "h3"):
        parser.error("--xhttp-mode requires --mode h1, h2 or h3")
    args.engine = args.engine.resolve(strict=True)
    args.go = args.go.resolve(strict=True)
    tun.isolate()
    subprocess.run(["ip", "link", "set", "lo", "mtu", str(args.relay_mtu), "up"], check=True)
    os.environ.update(GOMAXPROCS="2", TOKIO_WORKER_THREADS="2")
    row = asyncio.run(run(args))
    row.update(exchange=args.exchange, scene=args.scene, mode=args.mode, profile=args.profile, engine=args.engine.name,
               xhttp_mode=args.xhttp_mode, unshaped=args.unshaped,
               disable_parrot=args.disable_parrot, server=args.go.name, relay_mtu=args.relay_mtu,
               sha256=hashlib.sha256(args.engine.read_bytes()).hexdigest(),
               server_sha256=hashlib.sha256(args.go.read_bytes()).hexdigest())
    print(json.dumps(row), flush=True)
    if (row["errors"] or row.get("questions") != row.get("answers")
            or row["held"] != row["requested"] or row["live"] != row["held"]
            or row["rush"] != 20 or any(w.get("broken") or w.get("chat") != w.get("requested_chat")
            or any(w[k]["active"] < w[k]["total"]
            for k in ("up", "down") if k in w) for w in row.values() if isinstance(w, dict))):
        raise SystemExit(1)
