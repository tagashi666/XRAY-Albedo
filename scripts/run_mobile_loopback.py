#!/usr/bin/env python3
"""Exercise the production Core + smoltcp TUN client against a loopback-only Xray."""
import argparse
import copy
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import uuid

LOCAL = "127.0.0.1"
MODES = ("h1", "h2", "h3", "kcp", "hy2", "grpc", "ws", "ws-mux", "mix", "leastLoad")
# hold, stall, download, upload, recovery burst, final burst, cancelled uploads
CASES = {
    "rest": (60, 0, 0, 0, 0, 0, 0),
    "hold": (60, 0, 0, 0, 0, 0, 0),
    "stall": (0, 24, 0, 0, 0, 0, 0),
    "upload": (0, 0, 0, 24, 0, 0, 0),
    "fresh": (0, 24, 0, 24, 0, 0, 0),
    "abandoned": (100, 16, 24, 0, 0, 20, 0),
    "big": (150, 0, 24, 0, 0, 20, 0),
    "storm": (100, 0, 0, 0, 200, 20, 0),
    "held200": (200, 0, 0, 0, 0, 20, 0),
    "capacity": (300, 0, 0, 0, 0, 20, 0),
    "sibling": (40, 4, 16, 0, 0, 20, 0),
    "uplink": (100, 0, 0, 48, 0, 20, 0),
    "speed": (100, 0, 24, 24, 0, 20, 0),
    "cancel": (60, 0, 0, 0, 0, 0, 16),
    "small": (4, 2, 0, 4, 0, 0, 0),
    "pressure": (4, 2, 4, 4, 0, 4, 0),
}
PHASES = ("hold", "stall", "down", "up", "drop-recovery", "rush", "cancel")


def port_rules(outbounds, cycles):
    # The Rust client rounds each cycle's stride up to a multiple of
    # node count. Cover the whole range instead of silently falling back
    # to node 0 once a run exceeds the first 512 source ports.
    nodes = len(outbounds)
    stride = ((512 + nodes - 1) // nodes) * nodes
    return [{"type": "field", "sourcePort": ",".join(
                str(40000 + j) for j in range(i, stride * cycles, nodes)),
             "outboundTag": node["tag"]} for i, node in enumerate(outbounds)]


def verify_output(text, case, cycles, nodes, mode):
    expected = []
    for cycle in range(cycles):
        for phase, count in zip(PHASES, CASES[case]):
            if count:
                expected.append((cycle, phase, count))
        if CASES[case][0] and case != "storm":
            expected.append((cycle, "live", CASES[case][0]))
        expected.append((cycle, "settled", None))
    actual = []
    rests = 0
    seen = set()
    for line in text.splitlines():
        if line.startswith('node=Some("node-'):
            seen.add(int(line.split("-")[1]))
        if not line.startswith("phase="):
            continue
        row = dict(item.split("=", 1) for item in line.split() if "=" in item)
        phase = row["phase"]
        if phase == "rest":
            rests += 1
            if int(row["duration_ms"]) != 20000 or int(row["active"]) != CASES[case][0]:
                raise RuntimeError("rest lost connections")
            continue
        n = None if phase == "settled" else int(row["completed"])
        actual.append((int(row["cycle"]), phase, n))
        if phase in ("rush", "drop-recovery", "down"):
            size = 512 if phase == "down" else 16
            if int(row.get("download_bytes", "0")) != n * size * 1024:
                raise RuntimeError("incomplete download: " + phase)
        if phase in ("up", "cancel"):
            size = 256 if phase == "up" else 64
            if int(row.get("upload_bytes", "0")) != n * size * 1024:
                raise RuntimeError("incomplete upload: " + phase)
    if rests != (cycles if case == "rest" else 0):
        raise RuntimeError("missing or unexpected idle interval")
    if actual != expected:
        raise RuntimeError(f"wrong phase sequence: {actual!r}, expected {expected!r}")
    if mode != "leastLoad" and seen != set(range(min(nodes, sum(CASES[case])))):
        raise RuntimeError(f"expected traffic on the configured routes, saw {len(seen)}")
    if mode == "leastLoad" and not seen:
        raise RuntimeError("no selected outbound")


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def make_graph(root, mode, nodes, ping_port, parrot, cycles=1):
    cert, key = str(root / "cert.pem"), str(root / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=mobile.test", "-addext", "subjectAltName=DNS:mobile.test",
                    "-keyout", key, "-out", cert], check=True, stderr=subprocess.DEVNULL)
    der = subprocess.check_output(["openssl", "x509", "-in", cert, "-outform", "DER"])
    pin = hashlib.sha256(der).hexdigest()
    server = {"log": {"loglevel": "warning", "access": "none"}, "inbounds": [],
              "outbounds": [{"protocol": "blackhole"},
                            {"tag": "local", "protocol": "freedom", "sendThrough": LOCAL,
                             "settings": {"finalRules": [{"action": "allow", "ip": [LOCAL]}],
                                          "firewall": [{"action": "allow", "ip": [LOCAL]}]}}],
              "routing": {"rules": [{"type": "field", "ip": [LOCAL], "outboundTag": "local"}]}}
    choices = []
    used = set()
    # Local TLS/TCP substitutes for REALITY so the fixture never needs a public destination.
    for name in (("tcp", "grpc", "h2", "hy2", "ws") if mode in ("mix", "leastLoad") else (mode,)):
        while True:
            with socket.socket() as sock, socket.socket(type=socket.SOCK_DGRAM) as udp:
                sock.bind((LOCAL, 0))
                port = sock.getsockname()[1]
                try:
                    udp.bind((LOCAL, port))
                except OSError:
                    continue
                if port not in used:
                    used.add(port)
                    break
        uid = str(uuid.uuid4())
        outbound = {"protocol": "vless", "settings": {"address": LOCAL, "port": port,
                                                   "id": uid, "encryption": "none"}}
        inbound = {"listen": LOCAL, "port": port, "protocol": "vless",
                   "settings": {"clients": [{"id": uid}], "decryption": "none"}}
        network = {"h1": "xhttp", "h2": "xhttp", "h3": "xhttp", "ws-mux": "ws", "hy2": "hysteria"}.get(name, name)
        alpn = "h3" if name in ("hy2", "h3") else "h2" if name in ("grpc", "h2") else "http/1.1"
        stream = {"network": network}
        if name != "kcp":
            stream["security"] = "tls"
        if network == "xhttp":
            stream["xhttpSettings"] = {"path": "/test", "mode": "packet-up", "xmux": {"maxConcurrency": 24}}
        if name == "grpc":
            stream["grpcSettings"] = {"serviceName": "test"}
        if name == "ws-mux":
            outbound["settings"]["multiplex"] = {"maxInnerConns": 8}
        if name == "hy2":
            auth = secrets.token_hex(24)
            inbound.update(protocol="hysteria", settings={"version": 2, "users": [{"auth": auth}]})
            outbound.update(protocol="hysteria", settings={"version": 2, "address": LOCAL, "port": port})
            stream["hysteriaSettings"] = {"version": 2}
        ins = copy.deepcopy(stream)
        if name != "kcp":
            ins["tlsSettings"] = {"alpn": [alpn], "certificates": [{"certificateFile": cert, "keyFile": key}]}
            stream["tlsSettings"] = {"serverName": "mobile.test", "alpn": [alpn], "pinnedPeerCertSha256": pin}
        if name == "hy2":
            stream["hysteriaSettings"]["auth"] = auth
        if name in ("h3", "hy2") and not parrot:
            stream["finalmask"] = {"quicParams": {"disableChromeParrot": True}}
        inbound["streamSettings"] = ins
        outbound["streamSettings"] = stream
        choices.append(outbound)
        server["inbounds"].append(inbound)
    graph = {"inbounds": [{"protocol": "tun"}], "outbounds": []}
    for i in range(nodes):
        out = copy.deepcopy(choices[i % len(choices)])
        graph["outbounds"].append(dict(out, tag=f"node-{i}-{out['streamSettings']['network']}"))
    if mode == "leastLoad":
        graph["routing"] = {"balancers": [{"tag": "auto", "selector": ["node-"],
                             "fallbackTag": graph["outbounds"][0]["tag"],
                             "strategy": {"type": "leastLoad", "settings": {"expected": 1, "baselines": ["1s"]}}}],
                            "rules": [{"type": "field", "network": "tcp", "balancerTag": "auto"}]}
        graph["burstObservatory"] = {"subjectSelector": ["node-"], "pingConfig": {
            "destination": f"http://{LOCAL}:{ping_port}/", "interval": "10s", "sampling": 2, "timeout": "5s"}}
    elif nodes > 1:
        graph["routing"] = {"rules": port_rules(graph["outbounds"], cycles)}
    return server, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", required=True, type=Path)
    parser.add_argument("--binary", type=Path, help="already built tun_flow_memory test executable")
    parser.add_argument("--modes", nargs="+", choices=MODES, default=["h2"])
    parser.add_argument("--cases", nargs="+", choices=CASES, default=["hold", "stall", "upload", "fresh"])
    parser.add_argument("--profile", choices=["mobile", "low-memory", "desktop"], default="mobile")
    parser.add_argument("--nodes", type=int, help="defaults to 150 for big, 40 for mix/leastLoad, otherwise 1")
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--quiet-ms", type=int, default=250)
    parser.add_argument("--disable-chrome-parrot", action="store_true")
    args = parser.parse_args()
    if "pressure" in args.cases and args.profile == "desktop":
        parser.error("the pressure case requires a mobile profile")
    if args.nodes is None:
        args.nodes = 150 if "big" in args.cases else 40 if set(args.modes) & {"mix", "leastLoad"} else 1
    if args.nodes < 5 and set(args.modes) & {"mix", "leastLoad"}:
        parser.error("mixed runs require at least five nodes")
    if not (1 <= args.nodes <= 150 and 1 <= args.cycles <= 20 and 0 <= args.quiet_ms <= 60000):
        parser.error("nodes 1..150, cycles 1..20, quiet-ms 0..60000")
    if not args.binary:
        build = subprocess.check_output(["cargo", "test", "--locked", "-p", "xray-core-rs", "--test",
                                         "tun_flow_memory", "--no-run", "--message-format=json"], text=True)
        args.binary = next(r["executable"] for r in map(json.loads, build.splitlines())
                           if r.get("executable") and r["target"]["name"] == "tun_flow_memory")
    with ThreadingHTTPServer((LOCAL, 0), Health) as health:
        threading.Thread(target=health.serve_forever, daemon=True).start()
        for mode in args.modes:
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                server, graph = make_graph(root, mode, args.nodes, health.server_port, not args.disable_chrome_parrot, args.cycles)
                conf = root / "server.json"
                conf.write_text(json.dumps(server))
                client = root / "graph.json"
                client.write_text(json.dumps(graph))
                proc = subprocess.Popen([str(args.xray.resolve()), "run", "-c", str(conf)], cwd=root)
                try:
                    time.sleep(0.6)
                    if proc.poll() is not None:
                        raise RuntimeError("local Xray failed to start")
                    for case in args.cases:
                        hold, stall, down, upload, storm, rush, cancel = CASES[case]
                        print(f"mode={mode} nodes={args.nodes} case={case} profile={args.profile}", flush=True)
                        env = dict(os.environ, ALBEDO_TEST_GRAPH=str(client), TUN_MEMORY_PROFILE=args.profile,
                                   ALBEDO_HOLD=str(hold), ALBEDO_STALL=str(stall), ALBEDO_UPLOAD=str(upload),
                                   ALBEDO_CYCLES=str(args.cycles), ALBEDO_QUIET_MS=str(args.quiet_ms),
                                   ALBEDO_PRESSURE=str(int(case == "pressure")),
                                   ALBEDO_REST_MS="20000" if case == "rest" else "0",
                                   ALBEDO_STORM=str(storm), ALBEDO_RUSH=str(rush),
                                   ALBEDO_DOWNLOAD=str(down), ALBEDO_CANCEL=str(cancel))
                        result = subprocess.run([str(args.binary), "--exact", "mobile_transport_phases", "--nocapture"],
                                                env=env, stdout=subprocess.PIPE, text=True,
                                                timeout=30+args.cycles*(160+args.quiet_ms/1000))
                        print(result.stdout, flush=True)
                        result.check_returncode()
                        if case == "pressure" and result.stdout.count("pressure_recovered cycle=") != args.cycles:
                            raise RuntimeError("missing pressure recovery observations")
                        verify_output(result.stdout, case, args.cycles, args.nodes, mode)
                finally:
                    proc.terminate()
                    proc.wait(timeout=10)
        health.shutdown()


if __name__ == "__main__":
    main()
