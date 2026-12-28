#!/usr/bin/env python3
"""Exercise the unpacked SDK on loopback. No VPN permissions or driver needed."""
import argparse
import contextlib
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import time

HOST = "127.0.0.1"
ROOT = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"
LIB = "xray_ffi.dll" if WINDOWS else "libxray_ffi.so"
CLI = "xray-rust.exe" if WINDOWS else "xray-rust"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def verify_files(root):
    entries = {}
    for entry in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = entry.split("  ", 1)
        path = (root / name).resolve()
        require(path.is_relative_to(root) and name not in entries, "invalid manifest path")
        require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, f"invalid digest for {name}")
        entries[name] = digest
    for name in (LIB, CLI, "include/xray_ffi.h", "examples/demo.json"):
        require(name in entries, f"manifest omits {name}")


def load(path):
    dll = C.CDLL(str(path.resolve()))
    ptr, text, size, number = C.c_void_p, C.c_char_p, C.c_size_t, C.c_uint64
    err, count, written = C.POINTER(ptr), C.POINTER(number), C.POINTER(size)
    for name, result, params in [
        ("ffi_version_major", C.c_uint32, []), ("ffi_version_minor", C.c_uint32, []),
        ("ffi_capabilities", number, []), ("core_new", ptr, [err]),
        ("core_load_config_json", C.c_int, [ptr, text, err]),
        ("core_set_tun_runtime_profile", C.c_int, [ptr, C.c_int32, err]),
        ("core_set_tun_fd", C.c_int, [ptr, C.c_int32, C.c_int32, C.c_int32, err]),
        ("core_start", C.c_int, [ptr, err]), ("core_stop", C.c_int, [ptr, err]),
        ("core_replace_routing_policy_json", C.c_int, [ptr, text, err]),
        ("core_routing_policy_snapshot_json", C.c_int, [ptr, ptr, size, written, err]),
        ("core_outbound_accounting_snapshot_json", C.c_int, [ptr, ptr, size, written, err]),
        ("core_network_changed", C.c_int, [ptr, count, count, err]),
        ("core_set_memory_pressure", C.c_int, [ptr, C.c_uint8, err]),
        ("tun_push_packet", C.c_int, [ptr, ptr, size, err]),
        ("tun_poll_packet", C.c_int, [ptr, ptr, size, written, err]),
        ("core_free", None, [ptr]), ("error_message", text, [ptr]), ("error_free", None, [ptr]),
    ]:
        fn = getattr(dll, "xray_" + name)
        fn.restype, fn.argtypes = result, params
    abi = dll.xray_ffi_version_major(), dll.xray_ffi_version_minor()
    caps = dll.xray_ffi_capabilities()
    require(abi[0] == 1 and abi[1] >= 21 and caps & (3 << 32) == (3 << 32),
            f"incompatible ABI {abi} / {caps:#x}")
    require(bool(caps & (1 << 6)) == (not WINDOWS), "TUN fd capability does not match platform")
    if WINDOWS:
        core = call(dll, dll.xray_core_new)
        try:
            call(dll, dll.xray_core_set_tun_fd, core, 0, 0, 0, expected=9)
        finally:
            dll.xray_core_free(core)
    return dll


def call(lib, fn, *args, expected=0):
    error = C.c_void_p()
    result = fn(*args, C.byref(error))
    try:
        if fn is lib.xray_core_new:
            require(result and not error, "could not allocate core")
        elif result != expected or (result == 0 and error):
            message = lib.xray_error_message(error) if error else b""
            raise RuntimeError(f"{fn.__name__} returned {result}: {message!r}")
        return result
    finally:
        if error:
            lib.xray_error_free(error)


@contextlib.contextmanager
def running(lib, config):
    core = call(lib, lib.xray_core_new)
    try:
        call(lib, lib.xray_core_set_tun_runtime_profile, core, 2)
        call(lib, lib.xray_core_load_config_json, core, json.dumps(config).encode())
        call(lib, lib.xray_core_start, core)
        try:
            yield core
        finally:
            call(lib, lib.xray_core_stop, core)
    finally:
        lib.xray_core_free(core)


def snapshot(lib, fn, core):
    buf, n = C.create_string_buffer(1 << 16), C.c_size_t()
    call(lib, fn, core, buf, len(buf), C.byref(n))
    result = json.loads(buf.raw[:n.value])
    require(result["schemaVersion"] == 1, "wrong JSON schema")
    return result


def read(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        require(chunk, "unexpected EOF")
        data.extend(chunk)
    return data


def roundtrip(client, server, payload):
    client.sendall(payload)
    require(read(server, len(payload)) == payload, "invalid upload")
    server.sendall(payload[::-1])
    require(read(client, len(payload)) == payload[::-1], "invalid download")


def connect(port, target):
    client = socket.create_connection((HOST, port), timeout=5)
    try:
        client.sendall(b"\x05\x01\x00")
        require(read(client, 2) == b"\x05\x00", "SOCKS negotiation failed")
        client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST) + struct.pack("!H", target))
        require(read(client, 10)[:4] == b"\x05\x00\x00\x01", "SOCKS request failed")
        return client
    except BaseException:
        client.close()
        raise


def change_network(lib, core):
    wg, quic = C.c_uint64(), C.c_uint64()
    call(lib, lib.xray_core_network_changed, core, C.byref(wg), C.byref(quic))
    require(wg.value == quic.value == 0, "unexpected rebind for direct outbound")


def test_socks(lib, demo):
    with socket.socket() as listener, socket.socket() as reserve:
        listener.bind((HOST, 0))
        listener.settimeout(5)
        listener.listen()
        reserve.bind((HOST, 0))
        port, target = reserve.getsockname()[1], listener.getsockname()[1]
        demo["inbounds"][0]["port"] = port
        reserve.close()
        with running(lib, demo) as core, connect(port, target) as client, listener.accept()[0] as peer:
            peer.settimeout(5)
            roundtrip(client, peer, b"before")
            call(lib, lib.xray_core_set_memory_pressure, core, 1)
            change_network(lib, core)
            call(lib, lib.xray_core_set_memory_pressure, core, 0)
            call(lib, lib.xray_core_replace_routing_policy_json, core,
                 b'{"routing":{"rules":[{"network":"tcp","outboundTag":"direct"}]}}')
            call(lib, lib.xray_core_replace_routing_policy_json, core,
                 b'{"routing":{"rules":[{"network":"tcp","process":["absent"],"outboundTag":"direct"}]}}',
                 expected=3)
            route = snapshot(lib, lib.xray_core_routing_policy_snapshot_json, core)
            require((route["revision"], route["ruleCount"]) == (1, 1), "failed rewrite changed routing")
            roundtrip(client, peer, bytes(range(256)) * 64)
            with connect(port, target) as fresh, listener.accept()[0] as server:
                server.settimeout(5)
                roundtrip(fresh, server, b"after")
            snapshot(lib, lib.xray_core_outbound_accounting_snapshot_json, core)


def tun_config():
    return {"inbounds": [{"protocol": "tun", "tag": "tun"}],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": f"{HOST}:0"}}]}


def poll(lib, core):
    deadline = time.monotonic() + 5
    buf, n = C.create_string_buffer(65535), C.c_size_t()
    while time.monotonic() < deadline:
        status = lib.xray_tun_poll_packet(core, buf, len(buf), C.byref(n), None)
        if status == 0:
            return buf.raw[:n.value]
        require(status == 6, f"packet poll failed {status}")
        time.sleep(.002)
    raise RuntimeError("no packet from TUN")


def test_packets(lib):
    # A raw IPv4 datagram, as handed to the packet API by a desktop adapter.
    with socket.socket(type=socket.SOCK_DGRAM) as sock, running(lib, tun_config()) as core:
        sock.bind((HOST, 0))
        sock.settimeout(5)
        for i in range(2):
            payload = bytes([i]) + bytes(range(256)) * 4
            udp = struct.pack("!HHHH", 40100, sock.getsockname()[1], len(payload)+8, 0) + payload
            ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20+len(udp), i, 0, 64, 17, 0,
                             socket.inet_aton("10.77.0.2"), socket.inet_aton("10.77.0.1"))
            total = sum(struct.unpack("!10H", ip))
            while total >> 16:
                total = (total & 65535) + (total >> 16)
            ip = ip[:10] + struct.pack("!H", total ^ 65535) + ip[12:]
            packet = ip + udp
            call(lib, lib.xray_tun_push_packet, core, packet, len(packet))
            data, addr = sock.recvfrom(65535)
            require(data == payload, "bad TUN payload")
            sock.sendto(data[::-1], addr)
            reply = poll(lib, core)
            require(reply[12:20] == ip[16:20] + ip[12:16] and reply[20:24] == udp[2:4] + udp[:2]
                    and reply[28:] == payload[::-1], "bad TUN response")
            if not i:
                change_network(lib, core)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=3)
    args = parser.parse_args()
    require(1 <= args.cycles <= 1000, "cycles must be in 1..1000")
    verify_files(ROOT)
    lib = load(ROOT / LIB)
    header = (ROOT / "include/xray_ffi.h").read_text(encoding="utf-8")
    symbols = set(re.findall(r"\b(xray_\w+)\s*\(", re.sub(r"/\*.*?\*/", "", header, flags=re.S)))
    missing = sorted(name for name in symbols if not hasattr(lib, name))
    require(symbols and not missing, f"missing C exports {missing}")
    demo = (ROOT / "examples/demo.json").read_bytes()
    metadata = json.loads((ROOT / "BUILD.json").read_bytes())
    version = subprocess.check_output([ROOT / CLI, "version"], text=True, timeout=15)
    require(version.split()[:2] == ["xray-rust", metadata["version"]], "CLI version mismatch")
    require(metadata["abi"] == f"{lib.xray_ffi_version_major()}.{lib.xray_ffi_version_minor()}",
            "library ABI mismatch")
    subprocess.run([ROOT / CLI, "run", "-test", "-c", "stdin:"], input=demo, check=True, timeout=15)
    for _ in range(args.cycles):
        test_socks(lib, json.loads(demo))
        test_packets(lib)
    print(f"ABI 1.{lib.xray_ffi_version_minor()}, {len(symbols)} exports, {args.cycles} cycles OK")


if __name__ == "__main__":
    main()
