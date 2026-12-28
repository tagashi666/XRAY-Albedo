#!/usr/bin/env python3
"""Windows x64, elevated. Use an existing Wintun 0.14 driver and the official
amd64 DLL. Use only link-local traffic on the temporary adapter.
No driver installation, changes to other interfaces or default-route edits.
"""
import argparse
import ctypes as C
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import uuid

import smoke

V4_NET = ipaddress.ip_network("169.254.252.248/30")
DLL_SHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"


def powershell(script, index=0):
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    return subprocess.check_output(
        [exe, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop';" + script],
        text=True, timeout=30, env=dict(os.environ, ALBEDO_TEST_INDEX=str(index)),
    ).strip()


def routes():
    raw = powershell(
        "ConvertTo-Json -Compress -InputObject @(Get-NetRoute -PolicyStore ActiveStore "
        "| Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } "
        "| Select-Object DestinationPrefix,InterfaceIndex,NextHop)"
    )
    return {(r["DestinationPrefix"], r["InterfaceIndex"], r["NextHop"]) for r in json.loads(raw)}


def driver(path):
    smoke.require(hashlib.sha256(path.read_bytes()).hexdigest() == DLL_SHA256,
                  "expected the official Wintun 0.14.1 amd64 DLL")
    dll = C.WinDLL(str(path.resolve()), use_last_error=True)
    ptr, text, n = C.c_void_p, C.c_wchar_p, C.c_uint32
    for name, result, params in [
        ("GetRunningDriverVersion", n, []), ("CreateAdapter", ptr, [text, text, ptr]),
        ("CloseAdapter", None, [ptr]), ("GetAdapterLUID", None, [ptr, C.POINTER(C.c_uint64)]),
        ("StartSession", ptr, [ptr, n]), ("EndSession", None, [ptr]),
        ("ReceivePacket", ptr, [ptr, C.POINTER(n)]), ("ReleaseReceivePacket", None, [ptr, ptr]),
        ("AllocateSendPacket", ptr, [ptr, n]), ("SendPacket", None, [ptr, ptr])
    ]:
        fn = getattr(dll, "Wintun" + name)
        fn.restype, fn.argtypes = result, params
    smoke.require(dll.WintunGetRunningDriverVersion() == 14, "requires running Wintun 0.14")
    return dll


def checked(value):
    if not value:
        raise C.WinError(C.get_last_error())
    return value


def check_subnet():
    prefixes = powershell("Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore "
                          "| Select-Object -ExpandProperty DestinationPrefix")
    for item in prefixes.splitlines():
        net = ipaddress.ip_network(item)
        if net.prefixlen >= 4 and net.overlaps(V4_NET):
            raise RuntimeError(f"link-local test subnet already in use: {net}")


def link_local(dll, adapter, name, ipv4):
    luid, number = C.c_uint64(), C.c_uint32()
    dll.WintunGetAdapterLUID(adapter, C.byref(luid))
    result = C.WinDLL("iphlpapi.dll").ConvertInterfaceLuidToIndex(C.byref(luid), C.byref(number))
    if result:
        raise C.WinError(result)
    smoke.require(name == powershell("(Get-NetAdapter -InterfaceIndex "
                  "([int]$env:ALBEDO_TEST_INDEX)).Name", number.value), "unexpected adapter")
    if ipv4:
        # The test adds only an ActiveStore link-local address on its
        # own ephemeral adapter. No default gateway, DNS or persistent IP.
        powershell(
            "$n=[int]$env:ALBEDO_TEST_INDEX;"
            "New-NetIPAddress -InterfaceIndex $n -IPAddress 169.254.252.249 -PrefixLength 30 "
            "-AddressFamily IPv4 -SkipAsSource $true -PolicyStore ActiveStore | Out-Null;"
            "for ($i=0; $i -lt 100; $i++) {"
            "if ((Get-NetIPAddress -InterfaceIndex $n -IPAddress 169.254.252.249 "
            "-AddressState Preferred -ErrorAction SilentlyContinue) -and "
            "(Get-NetRoute -InterfaceIndex $n -DestinationPrefix '169.254.252.248/30' "
            "-ErrorAction SilentlyContinue)) {exit 0};"
            "Start-Sleep -Milliseconds 100};throw 'IPv4 link-local address is not ready'",
            number.value,
        )
        return number.value, V4_NET[1], V4_NET[2]
    # Use only the automatic IPv6 address on this new interface. No
    # address/route mutation commands or changes to the host's VPN.
    address = powershell(
        "$n=[int]$env:ALBEDO_TEST_INDEX;"
        "for ($i=0; $i -lt 100; $i++) {"
        "$ip=Get-NetIPAddress -InterfaceIndex $n -AddressFamily IPv6 -AddressState Preferred "
        "-ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -like 'fe80:*' } "
        "| Select-Object -First 1;"
        "if ($ip) { $ip.IPAddress; exit 0 };"
        "Start-Sleep -Milliseconds 100};throw 'IPv6 link-local address is not ready'",
        number.value,
    )
    source = ipaddress.IPv6Address(address.split("%")[0])
    peer = ipaddress.IPv6Address("fe80::a1be:d001")
    smoke.require(source.is_link_local and source != peer, "unexpected link-local address")
    smoke.require(powershell("Get-NetRoute -InterfaceIndex ([int]$env:ALBEDO_TEST_INDEX) "
                             "-DestinationPrefix 'fe80::/64' | Select-Object -ExpandProperty State", number.value)
                  == "Alive", "no active IPv6 link-local route on Wintun")
    return number.value, source, peer


def receive(dll, session, source, remote, payload):
    size = C.c_uint32()
    limit = time.monotonic() + 5
    frames = 0
    while time.monotonic() < limit:
        packet = dll.WintunReceivePacket(session, C.byref(size))
        if not packet:
            if C.get_last_error() != 259:  # ERROR_NO_MORE_ITEMS
                raise C.WinError(C.get_last_error())
            time.sleep(.002)
            continue
        try:
            raw = C.string_at(packet, size.value)
            frames += 1
            # Only pass the exact probe from this socket to the core.
            if source.version == 4:
                match = (len(raw) >= 28 and raw[0] == 0x45 and raw[9] == 17 and
                         raw[12:20] == source.packed + remote.packed and raw[28:] == payload)
            else:
                match = (len(raw) >= 48 and raw[0] >> 4 == 6 and raw[6] == 17 and
                         raw[8:40] == source.packed + remote.packed and raw[48:] == payload)
            if match:
                return raw
        finally:
            dll.WintunReleaseReceivePacket(session, packet)
    raise RuntimeError(f"no matching probe in {frames} Wintun frames")


def exercise(dll, session, index, source, remote, lib):
    ipv4 = source.version == 4
    with smoke.running(lib, smoke.tun_config()) as core, \
            socket.socket(type=socket.SOCK_DGRAM) as peer, socket.socket(socket.AF_INET if ipv4 else socket.AF_INET6, socket.SOCK_DGRAM) as client:
        peer.settimeout(5)
        client.settimeout(5)
        peer.bind((smoke.HOST, 0))
        port = peer.getsockname()[1]
        if ipv4:
            client.bind((str(source), 0))
            client.setsockopt(socket.IPPROTO_IP, 31, index.to_bytes(4, "big"))  # IP_UNICAST_IF
            client.connect((str(remote), port))
        else:
            client.bind((str(source), 0, 0, index))
            client.setsockopt(socket.IPPROTO_IPV6, 31, index)  # IPV6_UNICAST_IF
            client.connect((str(remote), port, 0, index))
        for i in range(2):
            payload = bytes([i]) + os.urandom(1024)
            print(f"Wintun IPv{source.version} probe {i+1}, interface {index}", flush=True)
            smoke.require(client.send(payload) == len(payload), "incomplete probe")
            raw = receive(dll, session, source, remote, payload)
            smoke.call(lib, lib.xray_tun_push_packet, core, raw, len(raw))
            data, addr = peer.recvfrom(65535)
            smoke.require(data == payload, "Wintun upload changed")
            peer.sendto(data[::-1], addr)
            reply = smoke.poll(lib, core)
            pos, udp = (12, 20) if ipv4 else (8, 40)
            smoke.require(reply[pos:udp] == remote.packed + source.packed and
                          reply[udp:udp+4] == raw[udp+2:udp+4] + raw[udp:udp+2] and
                          reply[udp+8:] == payload[::-1], "unexpected reply to Wintun")
            packet = checked(dll.WintunAllocateSendPacket(session, len(reply)))
            C.memmove(packet, reply, len(reply))
            dll.WintunSendPacket(session, packet)
            smoke.require(client.recv(65535) == payload[::-1], "Wintun download changed")
            if not i:
                smoke.change_network(lib, core)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path)
    parser.add_argument("wintun", type=Path)
    parser.add_argument("--ipv4", action="store_true", help="use a temporary 169.254.252.248/30 link-local subnet")
    args = parser.parse_args()
    smoke.require(os.name == "nt" and C.sizeof(C.c_void_p) == 8 and
                  C.windll.shell32.IsUserAnAdmin(), "requires elevated Windows x64")
    if args.ipv4:
        check_subnet()
    before = routes()
    lib, dll = smoke.load(args.library), driver(args.wintun)
    name = "AlbedoQA-" + uuid.uuid4().hex[:10]
    adapter = checked(dll.WintunCreateAdapter(name, "AlbedoQA", None))
    try:
        session = checked(dll.WintunStartSession(adapter, 0x400000))
        try:
            exercise(dll, session, *link_local(dll, adapter, name, args.ipv4), lib)
        finally:
            dll.WintunEndSession(session)
    finally:
        dll.WintunCloseAdapter(adapter)
        for _ in range(5):
            if name not in powershell("(Get-NetAdapter -IncludeHidden).Name"):
                break
            time.sleep(.5)
        else:
            raise RuntimeError("temporary Wintun adapter still present")
        if args.ipv4:
            check_subnet()
        smoke.require(routes() == before, "default routes changed during Wintun test")
    print("Wintun UDP round trips before/after network change OK, temporary adapter closed")


if __name__ == "__main__":
    main()
