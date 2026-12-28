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
MODES = ("h2", "h3", "kcp", "hy2", "grpc", "ws", "ws-mux", "mix", "leastLoad")
CASES = {"rest": (60, 0, 0), "hold": (60, 0, 0), "stall": (0, 24, 0), "upload": (0, 0, 24),
         "fresh": (0, 24, 24), "abandoned": (100, 16, 8), "big": (150, 0, 24),
         "storm": (100, 0, 0), "sibling": (40, 4, 16), "uplink": (100, 0, 48), "small": (4, 2, 4)}


class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def make_graph(root, mode, nodes, ping_port, parrot):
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
        network = {"h2": "xhttp", "h3": "xhttp", "ws-mux": "ws", "hy2": "hysteria"}.get(name, name)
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
        graph["routing"] = {"rules": [
            {"type": "field", "sourcePort": ",".join(str(40000+j) for j in range(i, 512, nodes)),
             "outboundTag": node["tag"]} for i, node in enumerate(graph["outbounds"])]}
    return server, graph


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xray", required=True, type=Path)
    parser.add_argument("--binary", type=Path, help="already built tun_flow_memory test executable")
    parser.add_argument("--modes", nargs="+", choices=MODES, default=["h2"])
    parser.add_argument("--cases", nargs="+", choices=CASES, default=["hold", "stall", "upload", "fresh"])
    parser.add_argument("--profile", choices=["mobile", "low-memory", "desktop"], default="mobile")
    parser.add_argument("--nodes", type=int, default=1)
    parser.add_argument("--cycles", type=int, default=1)
    parser.add_argument("--quiet-ms", type=int, default=250)
    parser.add_argument("--disable-chrome-parrot", action="store_true")
    args = parser.parse_args()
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
                server, graph = make_graph(root, mode, args.nodes, health.server_port, not args.disable_chrome_parrot)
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
                        hold, stall, upload = CASES[case]
                        print(f"mode={mode} nodes={args.nodes} case={case} profile={args.profile}", flush=True)
                        env = dict(os.environ, ALBEDO_TEST_GRAPH=str(client), TUN_MEMORY_PROFILE=args.profile,
                                   ALBEDO_HOLD=str(hold), ALBEDO_STALL=str(stall), ALBEDO_UPLOAD=str(upload),
                                   ALBEDO_CYCLES=str(args.cycles), ALBEDO_QUIET_MS=str(args.quiet_ms),
                                   ALBEDO_REST_MS="20000" if case == "rest" else "0",
                                   ALBEDO_STORM="200" if case == "storm" else "0",
                                   ALBEDO_RUSH="20" if case in ("storm", "sibling", "abandoned", "uplink") else "0")
                        result = subprocess.run([str(args.binary), "--exact", "mobile_transport_phases", "--nocapture"],
                                                env=env, stdout=subprocess.PIPE, text=True,
                                                timeout=30+args.cycles*(160+args.quiet_ms/1000))
                        print(result.stdout, flush=True)
                        result.check_returncode()
                        if "phase=settled" not in result.stdout:
                            raise RuntimeError("test binary did not execute the fixture")
                finally:
                    proc.terminate()
                    proc.wait(timeout=10)
        health.shutdown()


if __name__ == "__main__":
    main()
