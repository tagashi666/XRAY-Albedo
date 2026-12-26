#!/usr/bin/env python3
"""Linux loopback SOCKS5 comparison. Requires Python 3.11+ and procfs.

    python3 scripts/check-albedo-load.py GO RUST --output /tmp/perf.json

Each protocol starts a fresh process. Throughput counts verified payload once
per completed round trip, including SOCKS setup. CPU is for the proxy alone,
with 100% representing one core. This measures the whole loopback path,
including Python client and echo overhead, not peak network capacity.
"""
import argparse
import asyncio
import contextlib
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import subprocess
import tempfile
import time

HOST = "127.0.0.1"
TICKS = os.sysconf("SC_CLK_TCK")


def sample(pid):
    proc = Path("/proc") / str(pid)
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    return {
        "cpu_s": (int(fields[11]) + int(fields[12])) / TICKS,
        "rss_kib": int(status["VmRSS"].split()[0]),
        "hwm_kib": int(status["VmHWM"].split()[0]),
        "fds": len(list((proc / "fd").iterdir())),
    }


async def tcp_echo(reader, writer):
    try:
        # Close the echo side after the last block so neither implementation
        # must wait for its default half-close timeout before releasing sockets.
        remaining = int.from_bytes(await reader.readexactly(4), "big") * 65536
        while remaining:
            data = await reader.read(min(remaining, 65536))
            if not data:
                break
            remaining -= len(data)
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()


class UdpEcho(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport
        # The single echo socket must accommodate an entire wave without
        # competing with the proxy for system-wide buffer settings.
        sock = transport.get_extra_info("socket")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)

    def datagram_received(self, data, addr):
        self.transport.sendto(data, addr)


def endpoint(port):
    return b"\x01" + socket.inet_aton(HOST) + port.to_bytes(2, "big")


async def connect(port, target, udp):
    reader, writer = await asyncio.open_connection(HOST, port)
    try:
        writer.write(b"\x05\x01\x00")
        if await reader.readexactly(2) != b"\x05\x00":
            raise RuntimeError("SOCKS negotiation failed")
        writer.write(bytes([5, 3 if udp else 1, 0]) + endpoint(target))
        reply = await reader.readexactly(10)
        if reply[:4] != b"\x05\x00\x00\x01":
            raise RuntimeError(f"SOCKS failure {reply!r}")
        return reader, writer, int.from_bytes(reply[-2:], "big")
    except BaseException:
        writer.close()
        raise


async def session(index, proxy, target, udp, rounds):
    loop = asyncio.get_running_loop()
    with contextlib.ExitStack() as stack:
        if udp:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.setblocking(False)
            sock.bind((HOST, 0))
        start = time.perf_counter()
        reader, writer, relay = await connect(proxy, sock.getsockname()[1] if udp else target, udp)
        setup_ms = (time.perf_counter() - start) * 1000
        try:
            if udp:
                sock.connect((HOST, relay))
                header = b"\x00\x00\x00" + endpoint(target)
            else:
                writer.write(rounds.to_bytes(4, "big"))
            payload = index.to_bytes(4, "big") + bytes((1200 if udp else 65536) - 8)
            for seq in range(rounds):
                block = seq.to_bytes(4, "big") + payload
                if udp:
                    packet = header + block
                    await loop.sock_sendall(sock, packet)
                    if await loop.sock_recv(sock, 65536) != packet:
                        raise RuntimeError("UDP echo mismatch")
                else:
                    writer.write(block)
                    await writer.drain()
                    if await reader.readexactly(len(block)) != block:
                        raise RuntimeError("TCP echo mismatch")
        finally:
            writer.close()
            await writer.wait_closed()
        return setup_ms


async def wave(pid, proxy, target, udp, count, rounds, idle):
    before = sample(pid)
    peak = before["rss_kib"]
    start = time.perf_counter()
    async with asyncio.timeout(60):
        async with asyncio.TaskGroup() as group:
            jobs = [group.create_task(session(i, proxy, target, udp, rounds)) for i in range(count)]
            while any(not job.done() for job in jobs):
                peak = max(peak, sample(pid)["rss_kib"])
                await asyncio.wait(jobs, timeout=.02)
    elapsed = time.perf_counter() - start
    end = sample(pid)
    cpu = end["cpu_s"] - before["cpu_s"]
    size = count * rounds * (1200 if udp else 65536)
    await asyncio.sleep(idle)
    return {
        "setup_ms": [job.result() for job in jobs],
        "seconds": elapsed, "verified_bytes": size, "mib_per_s": size / elapsed / 2**20,
        "round_trips_per_s": count * rounds / elapsed,
        "cpu_s": cpu, "cpu_pct": 100 * cpu / elapsed, "cpu_s_per_mib": cpu * 2**20 / size,
        "peak_sample_kib": max(peak, end["rss_kib"]), "end": end, "idle": sample(pid),
    }


async def measure(binary, udp, target, args, folder, report):
    with socket.socket() as reserve:
        reserve.bind((HOST, 0))
        port = reserve.getsockname()[1]
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "in", "listen": HOST, "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True, "ip": HOST}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }
    path = folder / "bench.json"
    path.write_text(json.dumps(config))
    report.update(config=config, waves=[])
    with (folder / "proxy.log").open("w+b") as log:
        proc = subprocess.Popen([binary, "run", "-c", path], cwd=folder, stdout=log, stderr=log)
        try:
            async with asyncio.timeout(15):
                while proc.poll() is None:
                    try:
                        _, writer = await asyncio.open_connection(HOST, port)
                        writer.close()
                        await writer.wait_closed()
                        break
                    except ConnectionRefusedError:
                        await asyncio.sleep(.03)
                else:
                    raise RuntimeError(f"startup failed: {proc.returncode}")
            report["startup"] = sample(proc.pid)
            rounds = args.udp_rounds if udp else args.tcp_rounds
            report["warmup"] = await wave(proc.pid, port, target, udp, args.clients,
                                          min(rounds, 8), args.idle)
            for _ in range(args.waves):
                report["waves"].append(await wave(proc.pid, port, target, udp, args.clients,
                                                  rounds, args.idle))
            await asyncio.sleep(args.recovery)
            report["recovered"] = recovered = sample(proc.pid)
            report["probe"] = await wave(proc.pid, port, target, udp, 1, 2, args.idle)
            baseline = report["warmup"]["idle"]
            times = sorted(sample for w in report["waves"] for sample in w["setup_ms"])
            report["summary"] = {
                "setup_median_ms": statistics.median(times),
                "setup_p95_ms": times[(95 * len(times) - 1) // 100],
                **{key: statistics.median(w[key] for w in report["waves"])
                   for key in ("mib_per_s", "round_trips_per_s", "cpu_pct", "cpu_s_per_mib")},
                "hwm_kib": recovered["hwm_kib"],
                "idle_rss_kib": [w["idle"]["rss_kib"] for w in report["waves"]],
                "rss_growth_kib": recovered["rss_kib"] - baseline["rss_kib"],
                "fd_growth": recovered["fds"] - baseline["fds"],
            }
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            log.seek(0)
            report["log"] = log.read(8192).decode(errors="replace")


async def main(args):
    results = {"system": platform.platform(), "cpus": len(os.sched_getaffinity(0)),
               "clock_ticks": TICKS, "args": vars(args), "binaries": {}, "runs": {}}
    binaries = {"go": Path(args.go).resolve(), "rust": Path(args.rust).resolve()}
    for name, binary in binaries.items():
        with binary.open("rb") as stream:
            results["binaries"][name] = {
                "version": subprocess.check_output([binary, "version"], text=True).splitlines()[0],
                "sha256": hashlib.file_digest(stream, "sha256").hexdigest(),
            }
    tcp = await asyncio.start_server(tcp_echo, HOST, 0)
    udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(UdpEcho, local_addr=(HOST, 0))
    results["echo_receive_buffer"] = udp.get_extra_info("socket").getsockopt(
        socket.SOL_SOCKET, socket.SO_RCVBUF)
    try:
        with tempfile.TemporaryDirectory() as folder:
            for protocol, target in [("tcp", tcp.sockets[0].getsockname()[1]),
                                     ("udp", udp.get_extra_info("sockname")[1])]:
                order = list(binaries) if protocol == "tcp" else list(reversed(binaries))
                for name in order:
                    key = f"{name}_{protocol}"
                    results["runs"][key] = report = {}
                    try:
                        await measure(binaries[name], protocol == "udp", target, args, Path(folder), report)
                        print(key, report["summary"], flush=True)
                    except Exception as error:
                        report["error"] = repr(error)
                        print(key, report.get("log", ""), flush=True)
                        raise
                    finally:
                        Path(args.output).write_text(json.dumps(results, indent=2) + "\n")
    finally:
        udp.close()
        tcp.close()
        await tcp.wait_closed()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go")
    parser.add_argument("rust")
    parser.add_argument("--output", required=True)
    parser.add_argument("--clients", type=int, default=24)
    parser.add_argument("--waves", type=int, default=5)
    parser.add_argument("--tcp-rounds", type=int, default=128)
    parser.add_argument("--udp-rounds", type=int, default=256)
    parser.add_argument("--idle", type=float, default=.5)
    parser.add_argument("--recovery", type=float, default=3)
    args = parser.parse_args()
    if min(args.clients, args.waves, args.tcp_rounds, args.udp_rounds) < 1 or min(args.idle, args.recovery) < 0:
        parser.error("counts must be positive and delays nonnegative")
    asyncio.run(main(args))
