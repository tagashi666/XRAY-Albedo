"""Live Xray HandlerService/RoutingService against the Albedo server."""
import concurrent.futures
import json
import pathlib
import socket
import select
import subprocess
import sys
import tempfile
import time

GO, RUST = (str(pathlib.Path(s).resolve()) for s in sys.argv[1:])
HOST = "127.0.0.1"


def listener():
    s = socket.socket()
    s.bind((HOST, 0))
    s.listen()
    s.settimeout(3)
    return s


def verify(root):
    with listener() as api, listener() as inbound, listener() as extra:
        address = f"{HOST}:{api.getsockname()[1]}"
        port = inbound.getsockname()[1]
        other = extra.getsockname()[1]

    def save(name, value):
        (root / name).write_text(json.dumps(value))
        return name

    def rpc(cmd, *args, client=GO, reject=False):
        result = subprocess.run([client, "api", cmd, "--server=" + address, *args],
                                cwd=root, capture_output=True, timeout=10)
        if reject:
            if not result.returncode:
                raise RuntimeError(f"unexpected success: {cmd}")
            return
        if result.returncode:
            raise RuntimeError((cmd, result.stdout, result.stderr))
        if cmd in ("lsi", "lso", "inbounduser", "inboundusercount", "bi", "lsrules"):
            return json.loads(result.stdout)

    def tags(cmd, key):
        return {v["tag"] for v in rpc(cmd).get(key, [])}

    def socks(number, target, user=b"one", reject=False):
        stream = socket.create_connection((HOST, number), timeout=3)
        stream.sendall(b"\x05\x01\x02")
        assert stream.recv(2, socket.MSG_WAITALL) == b"\x05\x02"
        stream.sendall(b"\x01" + bytes([len(user)]) + user + b"\x04demo")
        answer = stream.recv(2, socket.MSG_WAITALL)
        if reject:
            stream.close()
            assert answer != b"\x01\x00"
            return
        assert answer == b"\x01\x00", answer
        stream.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + target.to_bytes(2, "big"))
        assert stream.recv(10, socket.MSG_WAITALL)[:2] == b"\x05\x00"
        stream.sendall(b"hello")
        return stream

    def proxy(tag, number):
        return {"tag": tag, "protocol": "socks", "listen": HOST, "port": number,
                "settings": {"auth": "password", "accounts": [{"user": "one", "pass": "demo"}]}}

    config = {
        "api": {"tag": "api", "listen": address, "services": ["HandlerService", "RoutingService"]},
        "inbounds": [proxy("main", port)],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"balancers": [{"tag": "pool", "selector": ["direct"]}], "rules": []},
    }
    source = save("server.json", config)
    proc = subprocess.Popen([RUST, "run", "-c", source], cwd=root,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(150):
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            try:
                with socket.create_connection((HOST, int(address.split(":")[1])), timeout=1):
                    break
            except OSError:
                time.sleep(.04)
        else:
            raise RuntimeError("no API listener")
        with listener() as dest:
            target = dest.getsockname()[1]
            with socks(port, target) as existing, dest.accept()[0] as peer:
                peer.settimeout(4)
                assert peer.recv(5, socket.MSG_WAITALL) == b"hello"
                handlers = save("handlers.json", {
                    "inbounds": [proxy("extra", other)],
                    "outbounds": [{"protocol": "blackhole", "tag": "blocked"}],
                })
                rpc("adi", handlers)
                rpc("ado", handlers)
                assert tags("lsi", "inbounds") == {"main", "extra"}
                assert tags("lso", "outbounds") == {"direct", "blocked"}
                with listener() as busy:
                    bad = save("busy.json", {"inbounds": [proxy("bad", busy.getsockname()[1])]})
                    rpc("adi", bad, client=RUST, reject=True)
                rpc("adi", handlers, client=RUST, reject=True)
                assert "bad" not in tags("lsi", "inbounds")
                users = proxy("extra", other)
                users["settings"]["accounts"][0]["user"] = "two"
                rpc("adu", save("users.json", {"inbounds": [users]}), client=RUST)
                assert int(rpc("inboundusercount", "-tag=extra")["count"]) == 2
                assert rpc("inbounduser", "-tag=extra", "-email=two")["users"][0]["email"] == "two"
                with socks(other, target, b"two") as active, dest.accept()[0] as upstream:
                    upstream.settimeout(3)
                    assert upstream.recv(5, socket.MSG_WAITALL) == b"hello"
                    rpc("rmu", "-tag=extra", "two")
                    socks(other, target, b"two", reject=True)
                    upstream.sendall(b"ok")
                    assert active.recv(2, socket.MSG_WAITALL) == b"ok"
                rpc("bo", "-b=pool", "direct")
                assert rpc("bi", "-json", "pool")["balancer"]["override"]["target"] == "direct"
                rpc("bo", "-b=pool", "-remove")
                assert not rpc("bi", "-json", "pool")["balancer"].get("override", {}).get("target")
                rule = {"ruleTag": "block", "inboundTag": ["extra"], "outboundTag": "blocked"}
                rules = save("rules.json", {"routing": {"rules": [rule]}})
                rpc("adrules", "-append", rules)
                assert rpc("lsrules")["rules"][0]["ruleTag"] == "block"
                rpc("rmo", "blocked", client=RUST, reject=True)
                rpc("adrules", "-append", rules, client=RUST, reject=True)
                with socks(other, target) as blocked:
                    try:
                        assert not blocked.recv(1)
                    except ConnectionResetError:
                        pass
                    assert not select.select([dest], [], [], .1)[0], "blocked traffic reached destination"
                rpc("rmrules", "block")
                with socks(other, target), dest.accept()[0] as restored:
                    assert restored.recv(5, socket.MSG_WAITALL) == b"hello"
                rpc("sib", "-inbound=extra", "-outbound=blocked", "192.0.2.1")
                rpc("rmrules", "sourceIpBlock")
                rpc("rmi", "extra")
                rpc("rmo", "blocked")
                assert tags("lsi", "inbounds") == {"main"}
                assert tags("lso", "outbounds") == {"direct"}
                with concurrent.futures.ThreadPoolExecutor(4) as pool:
                    futures = [pool.submit(rpc, "ado", handlers, client=RUST) for _ in range(4)]
                    assert sum(f.exception() is None for f in futures) == 1
                rpc("rmo", "blocked")
                peer.sendall(b"alive")
                assert existing.recv(5, socket.MSG_WAITALL) == b"alive"
    finally:
        if proc.poll() is None:
            proc.terminate()
        _, err = proc.communicate(timeout=8)
        if proc.returncode:
            raise RuntimeError(err)


with tempfile.TemporaryDirectory() as tmp:
    verify(pathlib.Path(tmp))
print("Albedo live management, rollback, concurrency and session continuity passed")
