"""Run all management commands against a loopback Xray-core reference server."""
import json
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

SERVER, CLIENT = (str(pathlib.Path(s).resolve()) for s in sys.argv[1:])
HOST = "127.0.0.1"


def listener():
    sock = socket.socket()
    sock.bind((HOST, 0))
    return sock


def verify(root):
    with listener() as api, listener() as inbound, listener() as extra, listener() as vmess_port:
        address = f"{HOST}:{api.getsockname()[1]}"
        port = inbound.getsockname()[1]
        other = extra.getsockname()[1]
        vmess = {"protocol": "vmess", "tag": "vmess", "listen": HOST,
                 "port": vmess_port.getsockname()[1], "settings": {"clients": []}}

    def save(name, value):
        (root / name).write_text(json.dumps(value), encoding="utf-8")
        return name

    def rpc(cmd, *args):
        p = subprocess.run([CLIENT, "api", cmd, "--server=" + address, *args],
                           cwd=root, capture_output=True, timeout=8, text=True)
        if p.returncode:
            raise RuntimeError((cmd, args, p.stdout, p.stderr))
        if cmd in {"lsi", "lso", "inbounduser", "inboundusercount", "lsrules", "bi"}:
            return json.loads(p.stdout)

    def tags(cmd, key, *args):
        return {v["tag"] for v in rpc(cmd, *args).get(key, [])}

    def rules():
        return {v["ruleTag"] for v in rpc("lsrules").get("rules", [])}

    test_user = {"id": "652589fc-ea9c-45cb-ae3d-c1a576577a10", "email": "alice", "level": 1}
    users = {"protocol": "vless", "tag": "users", "listen": HOST, "port": port,
             "settings": {"decryption": "none", "clients": []}}
    config = {
        "api": {"tag": "api", "listen": address, "services": ["HandlerService", "RoutingService"]},
        "inbounds": [users, vmess],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}],
        "routing": {"balancers": [{"tag": "pool", "selector": ["direct"]}],
                    "rules": [{"ruleTag": "initial", "network": "tcp", "balancerTag": "pool"}]},
    }
    source = save("server.json", config)
    proc = subprocess.Popen([SERVER, "run", "-c", source], cwd=root,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError(proc.communicate())
            try:
                with socket.create_connection((HOST, int(address.split(":")[1])), timeout=1):
                    break
            except (ConnectionRefusedError, TimeoutError):
                time.sleep(.04)
        else:
            raise RuntimeError("no API listener")

        handlers = save("handlers.json", {
            "inbounds": [{"protocol": "SOCKS", "tag": "extra", "listen": HOST, "port": other}],
            "outbounds": [{"protocol": "freedom", "tag": "added"}],
        })
        rpc("adi", handlers)
        rpc("ado", handlers)
        assert "extra" in tags("lsi", "inbounds", "-isOnlyTags=true")
        assert "added" in tags("lso", "outbounds")
        rpc("rmi", handlers)
        rpc("rmo", "added")
        assert "extra" not in tags("lsi", "inbounds")
        assert "added" not in tags("lso", "outbounds")

        users["settings"]["clients"].append(test_user)
        rpc("adu", save("users.json", {"inbounds": [users]}))
        assert int(rpc("inboundusercount", "-tag=users")["count"]) == 1
        user = rpc("inbounduser", "-tag=users", "-email=alice")["users"][0]
        assert user["account"]["id"] == test_user["id"] and user["email"] == "alice"
        rpc("rmu", "-tag=users", "alice")
        assert int(rpc("inboundusercount", "-tag=users").get("count", 0)) == 0

        # A successful AlterInbound can still silently drop VMess settings.
        experiments = "AuthenticatedLength|NoTerminationSignal"
        vmess["settings"]["clients"].append({
            **test_user, "security": "chacha20-poly1305", "experiments": experiments,
        })
        rpc("adu", save("vmess.json", {"inbounds": [{**vmess, "protocol": "VMess"}]}))
        account = rpc("inbounduser", "-tag=vmess", "-email=alice")["users"][0]["account"]
        assert account["id"] == test_user["id"]
        assert account["securitySettings"]["type"] == "CHACHA20_POLY1305", account
        assert account.get("testsEnabled") == experiments, account
        rpc("rmu", "-tag=vmess", "alice")

        rpc("bo", "-b=pool", "direct")
        assert rpc("bi", "-json", "pool")["balancer"]["override"]["target"] == "direct"
        rpc("bo", "-balancer", "pool", "-remove")
        assert not rpc("bi", "-json", "pool")["balancer"].get("override", {}).get("target")
        rule = {"ruleTag": "added", "network": "udp", "outboundTag": "direct"}
        rpc("adrules", "-append", save("rule.json", {"routing": {"rules": [rule]}}))
        assert {"initial", "added"} <= rules()
        rpc("sib", "-inbound=users", "-outbound=direct", "192.0.2.1")
        rpc("sib", "-reset", "-outbound=direct", "192.0.2.2")
        assert "sourceIpBlock" in rules()
        rpc("rmrules", "added", "sourceIpBlock")
        assert rules() == {"initial"}
    finally:
        proc.terminate()
        proc.communicate(timeout=5)


with tempfile.TemporaryDirectory() as tmp:
    verify(pathlib.Path(tmp))
print("Management client RPCs passed")
