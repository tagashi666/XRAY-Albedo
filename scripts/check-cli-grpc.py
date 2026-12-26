"""Loopback-only cross-checks for the pinned Xray Stats and Logger RPCs."""
import concurrent.futures
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

GO, RUST = [str(pathlib.Path(p).resolve()) for p in sys.argv[1:]]
HOST = "127.0.0.1"


def listener():
    sock = socket.socket()
    sock.bind((HOST, 0))
    sock.listen()
    sock.settimeout(4)
    return sock


def verify(server, client, root):
    with listener() as api, listener() as inbound:
        address = f"{HOST}:{api.getsockname()[1]}"
        port = inbound.getsockname()[1]
    config = {
        "api": {"tag": "api", "listen": address, "services": ["StatsService", "LoggerService"]},
        "stats": {},
        "policy": {
            "system": {f"stats{side}{direction}": True for side in ("Inbound", "Outbound")
                       for direction in ("Uplink", "Downlink")},
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True}},
        },
        "log": {"access": str(root / "access.log"), "error": str(root / "error.log")},
        "inbounds": [{"listen": HOST, "port": port, "protocol": "socks", "tag": "in",
                      "settings": {"auth": "password", "accounts": [{"user": "test", "pass": "demo"}]}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
    }
    (root / "api.json").write_text(json.dumps(config))
    def run(binary, *args):
        p = subprocess.run([binary, *args], cwd=root, capture_output=True, timeout=8)
        if p.returncode:
            raise RuntimeError((args, p.returncode, p.stdout, p.stderr))
        return p.stdout

    def rpc(cmd, *args):
        return json.loads(run(client, "api", cmd, "--server=" + address, *args))

    run(client, "convert", "pb", "-o", "api.pb", "api.json")
    run(server, "run", "-test", "-c", "api.pb")
    cmd = [server, "run", "-c", "api.pb"]
    if server == RUST:
        cmd += ["--control-socket", str(root / "control.sock")]
    proc = subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            try:
                conn = socket.create_connection((HOST, port), timeout=4)
                break
            except ConnectionRefusedError:
                time.sleep(.04)
        else:
            raise RuntimeError("no SOCKS listener")
        with conn, listener() as dest:
            def read(n):
                return conn.recv(n, socket.MSG_WAITALL)
            conn.sendall(b"\x05\x01\x02")
            assert read(2) == b"\x05\x02"
            conn.sendall(b"\x01\x04test\x04demo")
            assert read(2) == b"\x01\x00"
            conn.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + dest.getsockname()[1].to_bytes(2, "big"))
            assert read(10)[:2] == b"\x05\x00"
            conn.sendall(b"hello")
            with dest.accept()[0] as peer:
                peer.settimeout(4)
                assert peer.recv(5, socket.MSG_WAITALL) == b"hello"
                peer.sendall(b"world!")
                assert read(6) == b"world!"
                stats = rpc("statsquery", "--pattern=traffic")
                values = {s["name"]: int(s.get("value", 0)) for s in stats["stat"]}
                assert values["inbound>>>in>>>traffic>>>uplink"] == 29, values
                for prefix in ("outbound>>>direct", "user>>>test"):
                    assert values[prefix + ">>>traffic>>>uplink"] == 5, values
                # Go may defer splice accounting until close. Its loopback
                # online map may also be empty even while the stream is live.
                online = rpc("statsonline", "--email=test")["stat"]
                ips = rpc("statsonlineiplist", "--email=test")
                names = rpc("statsgetallonlineusers")
                users = rpc("statsonlineiplist", "--all", "--include-traffic")
                assert online["name"] == ips["name"] == "user>>>test>>>online"
                if server == RUST:
                    assert int(online["value"]) == 1
                    assert HOST in ips["ips"]
                    assert "test" in names["users"]
                    assert users["users"][0]["email"] == "test"
                    assert int(users["users"][0]["traffic"]["uplink"]) == 5
                assert rpc("statssys")
                name = "--name=outbound>>>direct>>>traffic>>>uplink"
                def reset(_):
                    return int(rpc("stats", name, "--reset")["stat"].get("value", 0))
                with concurrent.futures.ThreadPoolExecutor(4) as pool:
                    assert sum(pool.map(reset, range(4))) == 5
                (root / "access.log").rename(root / "old.log")
                rpc("restartlogger")
                assert (root / "access.log").exists()
                conn.sendall(b"ok")
                assert peer.recv(2, socket.MSG_WAITALL) == b"ok"
        for _ in range(20):
            stats = rpc("statsquery", "--pattern=traffic")
            values = {s["name"]: int(s.get("value", 0)) for s in stats["stat"]}
            if values["inbound>>>in>>>traffic>>>downlink"] == 20:
                break
            time.sleep(.05)
        for prefix, up, down in [("inbound>>>in", 31, 20), ("outbound>>>direct", 2, 6), ("user>>>test", 7, 6)]:
            assert values[prefix + ">>>traffic>>>uplink"] == up, values
            assert values[prefix + ">>>traffic>>>downlink"] == down, values
        assert int(rpc("stats", name)["stat"]["value"]) == 2
        if server == RUST:
            run(RUST, "api", "status", "--server", str(root / "control.sock"))
        print("passed", pathlib.Path(client).name, "->", pathlib.Path(server).name)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        if server == RUST and (root / "control.sock").exists():
            raise RuntimeError("socket was not removed")


for pair in [(RUST, GO), (GO, RUST)]:
    with tempfile.TemporaryDirectory() as tmp:
        verify(*pair, pathlib.Path(tmp))
