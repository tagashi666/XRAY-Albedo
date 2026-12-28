#!/usr/bin/env python3
"""Measure verified, one-way TCP transfers and DNS over a local SOCKS5 path."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import socket
import statistics
import struct
import tempfile
import time

from desktop_stress import HOST, inbound, load, port, proxy

BLOCK = bytes(range(256)) * 256
ANSWER = socket.inet_aton("192.0.2.44")


async def payload(reader, writer, blocks, upload):
    for seq in range(blocks):
        data = seq.to_bytes(4, "big") + BLOCK[4:]
        if upload:
            writer.write(data)
            await writer.drain()
        elif await reader.readexactly(len(data)) != data:
            raise ValueError("invalid transfer")


async def peer(reader, writer):
    try:
        mode, blocks = struct.unpack("!cI", await reader.readexactly(5))
        await payload(reader, writer, blocks, mode == b"D")
        writer.write(b"verified")
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class Resolver(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport, self.queries = transport, 0

    def datagram_received(self, data, addr):
        self.queries += 1
        question = data[12:data.index(b"\0", 12) + 5]
        reply = data[:2] + bytes.fromhex("8180 0001 0001 0000 0000") + question
        self.transport.sendto(reply + bytes.fromhex("c00c 0001 0001 00000001 0004") + ANSWER, addr)


async def dns_query(number, index):
    start = time.perf_counter()
    reader, writer, _ = await load.connect(number, 53, False)
    try:
        label = f"q{index}".encode()
        query = (bytes.fromhex("4321 0100 0001 0000 0000 0000") +
                 bytes([len(label)]) + label + b"\x04test\x00\x00\x01\x00\x01")
        writer.write(len(query).to_bytes(2, "big") + query)
        await writer.drain()
        size = int.from_bytes(await reader.readexactly(2), "big")
        response = await reader.readexactly(size)
        if (response[:2] != query[:2] or response[3] & 15 or
                response[6:8] != b"\0\1" or not response.endswith(ANSWER)):
            raise ValueError("wrong DNS response")
        return (time.perf_counter() - start) * 1000
    finally:
        writer.close()
        await writer.wait_closed()


async def transfer(number, target, blocks, upload):
    reader, writer, _ = await load.connect(number, target, False)
    try:
        writer.write(struct.pack("!cI", b"U" if upload else b"D", blocks))
        await payload(reader, writer, blocks, upload)
        if await reader.readexactly(8) != b"verified":
            raise ValueError("verification not acknowledged")
    finally:
        writer.close()
        await writer.wait_closed()


async def measure(binary, target, dns, args):
    number = port()
    config = {"log": {"loglevel": "none"}, "inbounds": [inbound(number, "in")],
              "dns": {"servers": [{"address": HOST, "port": dns.transport.get_extra_info("sockname")[1]}],
                      "disableCache": True, "queryStrategy": "UseIPv4"},
              "outbounds": [{"protocol": "freedom", "tag": "direct"},
                            {"protocol": "dns", "tag": "resolver"}],
              "routing": {"rules": [{"type": "field", "network": "tcp", "port": 53,
                                     "outboundTag": "resolver"}]}}
    result = {"sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    with tempfile.TemporaryDirectory() as tmp:
        async with proxy(binary.resolve(), config, Path(tmp), "client", number) as pid:
            for direction in ("upload", "download"):
                rates = []
                for i in range(args.waves + 1):
                    start = time.perf_counter()
                    async with asyncio.timeout(60):
                        await asyncio.gather(*(transfer(number, target, args.blocks, direction == "upload")
                                               for _ in range(args.clients)))
                    elapsed = time.perf_counter() - start
                    if i:
                        rates.append(args.blocks * args.clients * len(BLOCK) / 2**20 / elapsed)
                result[direction] = {"mib_s": rates, "median_mib_s": statistics.median(rates)}
            times = []
            before = dns.queries
            for i in range(args.waves):
                async with asyncio.timeout(15):
                    times.extend(await asyncio.gather(*(dns_query(number, i * args.clients + j)
                                                        for j in range(args.clients))))
            if dns.queries - before < len(times):
                raise ValueError("missing upstream DNS requests")
            result["dns"] = {"answers": len(times), "requests": dns.queries - before,
                             "median_ms": statistics.median(times),
                             "p95_ms": sorted(times)[(95 * len(times)-1)//100]}
            result["end"] = load.sample(pid)
    return result


async def main(args):
    async with await asyncio.start_server(peer, HOST, 0) as listener:
        target = listener.sockets[0].getsockname()[1]
        transport, dns = await asyncio.get_running_loop().create_datagram_endpoint(
            Resolver, local_addr=(HOST, 0))
        report = {"clients": args.clients, "blocks": args.blocks, "waves": args.waves}
        try:
            for name in (("rust", "go") if args.reverse else ("go", "rust")):
                report[name] = await measure(getattr(args, name), target, dns, args)
                print(name, report[name], flush=True)
        finally:
            transport.close()
        args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--clients", type=int, default=24)
    parser.add_argument("--blocks", type=int, default=128)
    parser.add_argument("--waves", type=int, default=5)
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if min(args.clients, args.blocks, args.waves) < 1:
        parser.error("counts must be positive")
    asyncio.run(main(args))
