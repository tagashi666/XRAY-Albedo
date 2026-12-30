#!/usr/bin/env python3
"""Measure the raw-IP TUN path with idle TCP connections on an isolated Linux host.

Run once per binary and load level. No proxy hop, shaping or external traffic.
Throughput counts only complete verified blocks. Keep failed attempts in JSONL.
"""

import argparse
import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from compare_mobile_fanout import Scene, client, load, tun


def cpu(pid):
    # /proc/PID/stat fields 14 and 15. The command field can contain spaces.
    fields = Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()
    return tuple(int(fields[i]) / os.sysconf("SC_CLK_TCK") for i in (11, 12))


async def run(args):
    config = {
        "log": {"loglevel": "none"},
        "inbounds": [{"protocol": "tun", "tag": "app", "settings": {"name": tun.DEVICE, "mtu": 1500}}],
        "outbounds": [{"protocol": "freedom", "tag": "local", "settings": {"redirect": f"{tun.LOOPBACK}:0"}}],
    }
    scene = Scene(16384)
    listener = await asyncio.start_server(scene.accept, tun.LOOPBACK, 0)
    scene.port = listener.sockets[0].getsockname()[1]
    result = dict(engine=args.engine.name, hash=hashlib.sha256(args.engine.read_bytes()).hexdigest(),
                  held=args.held, profile=args.profile, mtu=1500)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            async with client(args.engine, config, Path(tmp), args.profile) as pid:
                scene.pid = pid
                held = []
                for i in range(0, args.held, 20):
                    held.extend(await scene.burst(min(20, args.held - i)))
                result["established"] = len(held)
                await asyncio.sleep(.2)
                for label, down, up in (("down1", 1, 0), ("down8", 8, 0), ("up8", 0, 8)):
                    start = cpu(pid)
                    wave = await scene.wave(args.seconds, down, up)
                    end = cpu(pid)
                    size = wave["down" if down else "up"]["verified_bytes"]
                    wave.update(mib_s=size / 2**20 / wave["seconds"],
                                user_gib=(end[0] - start[0]) * 2**30 / size if size else None,
                                system_gib=(end[1] - start[1]) * 2**30 / size if size else None)
                    result[label] = wave
                    await asyncio.sleep(.15)
                replies = await asyncio.gather(*(scene.ping(p) for p in held), return_exceptions=True)
                result["live"] = sum(isinstance(p, tuple) for p in replies)
                result["errors"] = scene.errors
                result["end"] = load.sample(pid)
    finally:
        listener.close()
        for writer in scene.writers:
            writer.transport.abort()
        peers = list(scene.peers)
        for peer in peers:
            peer.cancel()
        await asyncio.gather(*peers, return_exceptions=True)
        await listener.wait_closed()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", type=Path)
    parser.add_argument("held", type=int, choices=range(301), metavar="HELD")
    parser.add_argument("seconds", type=int, choices=range(1, 61), metavar="SECONDS")
    parser.add_argument("--profile", choices=["mobile", "low-memory"], default="mobile")
    args = parser.parse_args()
    args.engine = args.engine.resolve(strict=True)
    tun.isolate()
    subprocess.run(["ip", "link", "set", "lo", "mtu", "1500", "up"], check=True)
    os.environ.update(GOMAXPROCS="2", TOKIO_WORKER_THREADS="2")
    row = asyncio.run(run(args))
    print(json.dumps(row), flush=True)
    if row["live"] != args.held or row["established"] != args.held or row["errors"]:
        raise SystemExit(1)
    for name in ("down1", "down8", "up8"):
        state = row[name]
        leg = state["up" if name == "up8" else "down"]
        if leg["active"] != leg["total"] or state["broken"]:
            raise SystemExit(1)
