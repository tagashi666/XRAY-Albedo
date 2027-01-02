#!/usr/bin/env python3
"""Exercise the Linux x64/ARM64 TUN fd ABI with no host routes or external peers.

Run python3 test_linux_tun.py /path/to/libxray_ffi.so with Python 3.11+,
iproute2, /dev/net/tun and permission to unshare a network namespace and
configure its interfaces (CAP_SYS_ADMIN and CAP_NET_ADMIN). Use a trusted
library. The test stops before setup if it cannot verify network isolation.
"""

import argparse
import ctypes as C
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys


DEVICE = "albedo0"
SOURCE = "10.77.0.2"
PEER = "10.77.0.1"
LOOPBACK = "127.0.0.1"
TIMEOUT = 5


def isolate():
    if (sys.platform != "linux" or os.uname().machine not in ("x86_64", "aarch64")
            or C.sizeof(C.c_void_p) != 8):
        raise RuntimeError("Linux x64 or ARM64 is required")
    # Call unshare(2) directly so there is no child-mode argument that could
    # bypass isolation. Do this before loading the library or creating a TUN.
    before = os.stat("/proc/self/ns/net")
    unshare = C.CDLL(None, use_errno=True).unshare
    unshare.argtypes = [C.c_int]
    unshare.restype = C.c_int
    if unshare(0x40000000) != 0:  # CLONE_NEWNET
        err = C.get_errno()
        raise OSError(err, f"unshare(CLONE_NEWNET) failed: {os.strerror(err)}")
    after = os.stat("/proc/self/ns/net")
    if os.path.samestat(before, after) or socket.if_nameindex() != [(1, "lo")]:
        raise RuntimeError("could not verify a fresh network namespace")


def configure_tun(fd):
    import fcntl

    # Linux x86_64 and aarch64 struct ifreq, IFF_TUN | IFF_NO_PI, TUNSETIFF.
    request = struct.pack("16sH22x", DEVICE.encode(), 0x0001 | 0x1000)
    fcntl.ioctl(fd, 0x400454CA, request)
    for args in [
        ["link", "set", "lo", "up"],
        ["address", "add", f"{SOURCE}/30", "dev", DEVICE],
        ["link", "set", DEVICE, "mtu", "1500", "up"],
    ]:
        subprocess.run(["ip", *args], check=True, timeout=TIMEOUT)
    route = json.loads(
        subprocess.check_output(["ip", "-j", "route", "get", PEER], timeout=TIMEOUT)
    )
    if len(route) != 1 or route[0]["dev"] != DEVICE:
        raise RuntimeError(f"unexpected test route: {route}")


class TunStats(C.Structure):
    # ABI 1.20 prefix from xray_ffi.h through tun_fd_write_calls. The
    # struct_size contract permits leaving newer fields out of the allocation.
    _fields_ = [
        ("struct_size", C.c_size_t),
        ("_packets", C.c_uint64 * 6),
        ("tcp_remote_written_bytes", C.c_uint64),
        ("tcp_remote_read_bytes", C.c_uint64),
        ("_tcp_and_udp", C.c_uint64 * 46),
        ("udp_remote_written_bytes", C.c_uint64),
        ("udp_remote_read_bytes", C.c_uint64),
        ("_queues_and_loops", C.c_uint64 * 19),
        ("tun_fd_read_calls", C.c_uint64),
        ("tun_fd_read_would_block", C.c_uint64),
        ("tun_fd_write_calls", C.c_uint64),
    ]


def bind(path):
    lib = C.CDLL(str(path))
    ptr, err = C.c_void_p, C.POINTER(C.c_void_p)
    count = C.POINTER(C.c_uint64)
    signatures = {
        "xray_ffi_version_major": (C.c_uint32, []),
        "xray_ffi_version_minor": (C.c_uint32, []),
        "xray_ffi_capabilities": (C.c_uint64, []),
        "xray_core_new": (ptr, [err]),
        "xray_core_set_tun_fd": (C.c_int, [ptr, C.c_int32, C.c_int32, C.c_int32, err]),
        "xray_core_load_config_json": (C.c_int, [ptr, C.c_char_p, err]),
        "xray_core_start": (C.c_int, [ptr, err]),
        "xray_core_network_changed": (C.c_int, [ptr, count, count, err]),
        "xray_tun_stats": (C.c_int, [ptr, C.POINTER(TunStats), err]),
        "xray_core_stop": (C.c_int, [ptr, err]),
        "xray_core_free": (None, [ptr]),
        "xray_error_message": (C.c_char_p, [ptr]),
        "xray_error_free": (None, [ptr]),
    }
    for name, (result, args) in signatures.items():
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, args
    required = (1 << 6) | (1 << 10) | (1 << 32)  # TUN_FD, TUN_STATS, NETWORK_CHANGE
    if (
        lib.xray_ffi_version_major() != 1
        or lib.xray_ffi_version_minor() < 20
        or lib.xray_ffi_capabilities() & required != required
    ):
        raise RuntimeError("requires ABI 1.20+ with TUN fd, stats and network change")
    return lib


def checked(lib, fn, *args):
    error = C.c_void_p()
    value = fn(*args, C.byref(error))
    try:
        success = bool(value) if fn is lib.xray_core_new else value == 0
        if error or not success:
            message = lib.xray_error_message(error) if error else None
            raise RuntimeError(f"{fn.__name__} returned {value}: {message!r}")
        return value
    finally:
        if error:
            lib.xray_error_free(error)


def read_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("unexpected TCP EOF")
        buf.extend(chunk)
    return buf


def echo(kind, payload):
    with socket.socket(socket.AF_INET, kind) as server, socket.socket(socket.AF_INET, kind) as client:
        server.settimeout(TIMEOUT)
        client.settimeout(TIMEOUT)
        server.bind((LOOPBACK, 0))
        client.bind((SOURCE, 0))
        if kind == socket.SOCK_STREAM:
            server.listen(1)
        # The socket connects to the private TUN peer. Only the core knows
        # that Freedom must deliver the bytes to the loopback echo socket.
        client.connect((PEER, server.getsockname()[1]))
        client.sendall(payload)
        if kind == socket.SOCK_STREAM:
            stream, _ = server.accept()
            with stream:
                stream.settimeout(TIMEOUT)
                received = read_exact(stream, len(payload))
                stream.sendall(received)
                reply = read_exact(client, len(payload))
        else:
            received, sender = server.recvfrom(65535)
            server.sendto(received, sender)
            reply = client.recv(65535)
        if received != payload or reply != payload:
            raise RuntimeError(f"{kind.name} payload mismatch")


def stats(lib, core):
    snapshot = TunStats(struct_size=C.sizeof(TunStats))
    checked(lib, lib.xray_tun_stats, core, C.byref(snapshot))
    return snapshot


def trial(lib, core, phase):
    tcp = phase.encode() + bytes(range(256)) * 64
    udp = phase.encode() + bytes(range(256)) * 4
    before = stats(lib, core)
    echo(socket.SOCK_STREAM, tcp)
    echo(socket.SOCK_DGRAM, udp)
    after = stats(lib, core)
    for key, minimum in {
        "tun_fd_read_calls": 1,
        "tun_fd_write_calls": 1,
        "tcp_remote_written_bytes": len(tcp),
        "tcp_remote_read_bytes": len(tcp),
        "udp_remote_written_bytes": len(udp),
        "udp_remote_read_bytes": len(udp),
    }.items():
        delta = getattr(after, key) - getattr(before, key)
        if delta < minimum:
            raise RuntimeError(f"{phase}: {key} grew by {delta}, expected at least {minimum}")
    print(f"{phase}: TCP {len(tcp)} bytes and UDP {len(udp)} bytes echoed through {DEVICE}")


def exercise(lib, fd):
    config = json.dumps(
        {
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [{"protocol": "freedom", "settings": {"redirect": f"{LOOPBACK}:0"}}],
        }
    ).encode()
    core = checked(lib, lib.xray_core_new)
    try:
        checked(lib, lib.xray_core_set_tun_fd, core, fd, 0, 0)  # RAW_IP, BORROWED
        checked(lib, lib.xray_core_load_config_json, core, config)
        checked(lib, lib.xray_core_start, core)
        try:
            trial(lib, core, "before")
            wg, quic = C.c_uint64(-1), C.c_uint64(-1)
            checked(lib, lib.xray_core_network_changed, core, C.byref(wg), C.byref(quic))
            if wg.value or quic.value:
                raise RuntimeError("unexpected network change counts for Freedom")
            trial(lib, core, "after")
        finally:
            checked(lib, lib.xray_core_stop, core)
    finally:
        lib.xray_core_free(core)
    os.fstat(fd)  # The host still owns this borrowed fd.


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    library = parser.parse_args().library.resolve(strict=True)
    isolate()
    lib = bind(library)
    with open("/dev/net/tun", "r+b", buffering=0) as tun:
        configure_tun(tun.fileno())
        exercise(lib, tun.fileno())
    print("PASS Linux TUN fd, network change, shutdown and borrowed fd")


if __name__ == "__main__":
    try:
        main()
    except (AttributeError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"FAIL: {exc}")
