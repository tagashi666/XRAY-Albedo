"""Differential CLI checks against the pinned Xray-core executable (Python 3.10+)."""
import argparse
import base64
import difflib
import gzip
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import uuid

CATALOG = Path(__file__).resolve().parents[1] / "crates/xray-cli/src/xray-help.json"
REVISION = b"Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e "


def run(binary, args, data=b""):
    with tempfile.TemporaryDirectory() as cwd:
        env = {k: v for k, v in os.environ.items() if not k.lower().startswith(("xray_", "xray."))}
        if "-dump" in args:
            root = Path(cwd)
            (root / "01.yaml").write_text("outbounds:\n  - protocol: freedom\n    tag: direct\n")
            (root / "02.toml").write_text("[[outbounds]]\nprotocol='blackhole'\ntag='direct'\n")
            (root / "03.jsonc").write_text('{"outbounds":[{"protocol":"freedom","tag":"other"}]}')
        proc = subprocess.run([binary, *args], input=data, capture_output=True,
                              cwd=cwd, env=env, timeout=8)
        return proc.returncode, proc.stdout, proc.stderr


def inventory(binary, topic=()):
    status, out, err = run(binary, ("help", *topic))
    if status or err:
        raise RuntimeError((topic, status, err))
    text = out.decode()
    yield " ".join(topic), text
    if "The commands are:\n" in text:
        for name in re.findall(r"^\t(\w+) +", text.split("The commands are:\n")[1], re.M):
            yield from inventory(binary, (*topic, name))


def cases(catalog):
    for name, text in catalog.items():
        path = tuple(name.split())
        yield ("help", *path), b""
        if not path:
            continue
        if len(path) == 2:
            yield (path[0], "help", path[1]), b""
        if text.startswith("usage:"):
            for flag in ("-h", "--help", "-not-a-flag"):
                yield (*path, flag), b""
        else:
            yield path, b""
            yield (*path, "missing"), b""
            yield ("help", *path, "missing"), b""
    for args in [("-h",), ("--help",), ("missing",), ("help", "missing"),
                 ("uuid", "-i", "example"), ("uuid", "--i=a"),
                 ("uuid", "-i", "a", "-i", "b")]:
        yield args, b""
    for args in [("run", "-test=no"), ("run", "-config"), ("uuid", "-i"),
                 ("uuid", "-i", "-h"), ("uuid", "-i=a", "--", "-h"),
                 ("api", "stats", "-name"), ("tls", "cert", "-file"),
                 ("run", "-dump", "-confdir", "."), ("run", "-dump", "-c", "01.yaml"),
                 ("run", "-dump", "-c", "02.toml"), ("run", "-dump", "-c", "03.jsonc")]:
        yield args, b""
    for flags in ((), ("-t",), ("--type=true",)):
        yield ("convert", "json", *flags, "stdin:"), b'{"type":"xray.proxy.shadowsocks.Account","value":"CgMxMTEQBg=="}'
    yield ("convert", "json", "stdin:"), b'{"type":"not.a.Type"}'
    yield ("convert", "json"), b""
    yield ("convert", "pb"), b""
    for cmd in ("x25519", "wg", "mlkem768", "mldsa65"):
        seed = bytes(range(64 if cmd == "mlkem768" else 32))
        value = base64.b64encode(seed) if cmd == "wg" else base64.urlsafe_b64encode(seed).rstrip(b"=")
        yield (cmd, "-i", value.decode()), b""
    yield ("base64", "encode", "-"), b"\0hello\xff"
    yield ("base64", "decode", "stdin:"), b"base64:AGhlbGxv/w=="


def structure(args, result):
    code, out, err = result
    if code or err:
        raise ValueError(f"{args}: unexpected exit {code} or stderr")
    if args == ("uuid",):
        value = uuid.UUID(out.decode().strip())
        if value.version != 4 or out != (str(value) + "\n").encode():
            raise ValueError("invalid UUIDv4")
        return value.version
    if args == ("tls", "cert"):
        fields = json.loads(out)
        for key in ("certificate", "key"):
            lines = fields[key]
            if not base64.b64decode("".join(lines[1:-1]), validate=True).startswith(b"\x30"):
                raise ValueError("expected DER sequence")
        return {key: (lines[0], lines[-1]) for key, lines in fields.items()}
    if args == ("tls", "ech"):
        labels = out.splitlines()
        if len(labels) != 4:
            raise ValueError("expected two ECH sections")
        return labels[::2], [len(base64.b64decode(v, validate=True)) for v in labels[1::2]]
    if args == ("base64", "encode", "-gzip", "-"):
        if not out.startswith(b"base64+gzip:"):
            raise ValueError("missing gzip prefix")
        return gzip.decompress(base64.b64decode(out.split(b":", 1)[1].strip(), validate=True))
    # Preserve the surrounding JSON, field labels, delimiters and key lengths.
    return re.sub(rb"[a-zA-Z0-9_+/-]{40,}={0,2}", lambda m: str(len(m[0])).encode(), out)


def dump_interop(go, rust):
    fixtures = CATALOG.parents[1] / "tests/fixtures/stage3"
    with tempfile.TemporaryDirectory() as cwd:
        root = Path(cwd)
        env = {k: v for k, v in os.environ.items() if not k.lower().startswith(("xray_", "xray."))}
        env.update(DUMP_PORT="80-83", DUMP_LISTEN="::1")
        (root / "01.json").write_text('''{
          "env":{"B":"two","A":"one"}, "unknown":true,
          "log":{"loglevel":"info"}, "dns":{"servers":["localhost"]},
          "inbounds":[{"port":"80, 443","tag":"in"}],
          "outbounds":[{"tag":"orig","protocol":"freedom"},{"tag":"stay"}]
        }''')
        (root / "02.jsonc").write_text('''{ // override
          "env":{"B":"updated"},"log":null,"dns":{},
          "inbounds":[{"port":1234,"tag":"in"},{"tag":"in2"}],
          "outbounds":[{"tag":"new"},{"tag":"orig","protocol":"blackhole"},{"tag":"new2"}]
        }''')
        (root / "03-TAIL.yaml").write_text("outbounds:\n  - tag: end\n  - tag: end\n    protocol: freedom\n")
        (root / "04.toml").write_text("[log]\nloglevel='debug'\n")
        cases = [(("-c", str(f)), b"") for f in sorted(fixtures.glob("*.json"))]
        cases += [(("-confdir", "."), b""), (("-confdir", ".", "-format", "json"), b""),
                  (("-c", "01.json", "-c", "02.jsonc"), b""),
                  (("-c", "ignored.pb"), b"")]
        (root / "values.yaml").write_text("""
outbounds:
  - protocol: freedom
    settings:
      <<: &base {count: 012, quoted: "yes", flag: on}
      flag: OFF
      nested: [yes, n, 08]
""")
        (root / "dates.toml").write_text("[[outbounds]]\nprotocol='freedom'\n[outbounds.settings]\ncreated=2022-01-01T10:00:00Z\n")
        cases.extend([ (("-c", "values.yaml"), b""), (("-c", "dates.toml"), b"") ])
        for data in [
            b'{"inbounds":[{"port":"env:DUMP_PORT","listen":"env:DUMP_LISTEN"}]}',
            b'{"inbounds":[{"port":"90-80","listen":"127.0.0.1"}]}',
            b'{"outbounds":[{"protocol":"a","PROTOCOL":"b","tag":"<>&"}]}',
            b'{"transport":{"foo":[2,1]},"reverse":{"z":1,"a":null},"remarks":"skip"}',
            b'{"inbounds":[{"port":0,"listen":"::1"}],"outbounds":[],"stats":{}}',
            b'{"OUTBOUNDS":[{"TAG":"a","settings":{"z":1.00,"z":2,"k":"a,b}["}}]}',
            b'{"outbounds":[{"streamSettings":{"network":"","sockopt":{"happyEyeballs":{}}}}]}',
            b'{"fakeDns":[{"ipPool":"10.0.0.0/8","poolSize":16}],"dns":{"hosts":{"x":"::1"}}}',
            b'{"policy":{"levels":{"1":{"handshake":0}}},"observatory":{"probeInterval":"2m3s"}}',
            b'{"outbounds":[{"streamSettings":{"xhttpSettings":{"xPaddingBytes":"4-1","h2Params":{"x":1,"x":2}}}}]}',
        ]:
            cases.append((("-c", "stdin:"), data))
        for args, data in cases:
            def dump(binary):
                return subprocess.run([binary, "run", "-dump", *args], input=data, cwd=cwd,
                                      env=env, capture_output=True, timeout=10)
            ref, actual = dump(go), dump(rust)
            if ref.returncode or actual.returncode or ref.stdout != actual.stdout:
                diff = difflib.unified_diff(ref.stdout.decode().splitlines(), actual.stdout.decode().splitlines(), n=1)
                raise RuntimeError(f"dump {args}: {actual.stderr!r}\n" + "\n".join(list(diff)[:30]))
        print(f"{len(cases)} byte-identical merged dumps")


def binary_interop(go, rust):
    with tempfile.TemporaryDirectory() as cwd:
        root = Path(cwd)
        (root / "in.yaml").write_text("inbounds:\n  - protocol: socks\n    tag: in\n    port: 1080\n    listen: 127.0.0.1\n    settings: {udp: true}\n")
        (root / "out.toml").write_text("[[outbounds]]\nprotocol='freedom'\ntag='direct'\n")

        def invoke(binary, *args):
            return subprocess.run([binary, *args], cwd=cwd, input=b"", check=True,
                                  env={**os.environ, "XRAY_LOCATION_ASSET": cwd},
                                  capture_output=True, timeout=10).stdout

        for binary, name in [(go, "go.pb"), (rust, "rust.pb")]:
            invoke(binary, "convert", "pb", "-o", name, "in.yaml", "out.toml")
        if (root / "go.pb").read_bytes() != (root / "rust.pb").read_bytes():
            raise RuntimeError("protobuf bytes differ")
        invoke(go, "run", "-test", "-c", "rust.pb")
        invoke(rust, "run", "-test", "-c", "go.pb")
        for flags in [(), ("-type",)]:
            if invoke(go, "convert", "pb", "-debug", *flags, "rust.pb") != invoke(
                    rust, "convert", "pb", "-debug", *flags, "go.pb"):
                raise RuntimeError("protobuf debug output differs")
        fixtures = CATALOG.parents[1] / "tests/fixtures/stage3"
        # Minimal GeoSiteList and GeoIPList, each with a single TEST entry.
        # Use a private asset directory so the test cannot depend on installed databases.
        (root / "geosite.dat").write_bytes(b"\x0a\x17\x0a\x04TEST\x12\x0f\x08\x02\x12\x0bexample.org")
        (root / "geoip.dat").write_bytes(b"\x0a\x10\x0a\x04TEST\x12\x08\x0a\x04\xc0\x00\x02\x00\x10\x18")
        (root / "geodata.json").write_text(json.dumps({
            "routing": {"rules": [{"domain": ["geosite:test"], "ip": ["geoip:!test"], "outboundTag": "direct"}]},
            "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        }))

        # VMessAccount.Build defaults unrecognized security strings to AUTO
        # and ignores alterId. Keep both mixed-case AEAD choices as controls.
        vmess = root / "vmess-security.json"
        vmess.write_text(json.dumps({"outbounds": [
            {"tag": f"vmess-{i}", "protocol": "vmess", "settings": {
                "address": "192.0.2.1", "port": 443, "id": "00112233-4455-6677-8899-aabbccddeeff",
                **options,
            }}
            for i, options in enumerate((
                {"security": "none"}, {"security": "zero"}, {"security": "unknown-cipher"},
                {"security": "auto", "alterId": 64},
                {"security": "AES-128-GCM"}, {"security": "ChaCha20-Poly1305"},
            ))
        ]}))
        for binary in (go, rust):
            invoke(binary, "run", "-test", "-c", vmess)

        (root / "resolver.lua").write_bytes((fixtures / "resolver.lua").read_bytes())

        def comparable(data):
            if name not in ("advanced-dns", "dns-system"):
                return data
            # Go iterates a map. Only the order of the host mappings varies.
            obj = json.loads(data)
            obj["app"][3]["staticHosts"].sort(key=lambda entry: json.dumps(entry["domain"]))
            return obj

        for name in ("auth", "outbounds", "vmess-security", "routing", "dns", "streams", "balancers", "advanced-dns", "geodata", "protocols", "protocols-extended", "streams-extended", "dns-script", "dns-system"):
            source = (root if name in ("geodata", "vmess-security") else fixtures) / f"{name}.json"
            for binary, output in [(go, "go.pb"), (rust, "rust.pb")]:
                invoke(binary, "convert", "pb", "-o", output, source)
            if name == "outbounds" and (root / "go.pb").read_bytes() != (root / "rust.pb").read_bytes():
                raise RuntimeError("outbound protobuf bytes differ")
            invoke(go, "run", "-test", "-c", "rust.pb")
            invoke(rust, "run", "-test", "-c", "go.pb")
            # Map order and oneof wire order may vary. Compare the decoded
            # structures in both directions against Go's own rendering.
            args = ("convert", "pb", "-debug", "-type")
            expected = invoke(go, *args, "go.pb")
            for binary, filename in [(go, "rust.pb"), (rust, "go.pb"), (rust, "rust.pb")]:
                if comparable(invoke(binary, *args, filename)) != comparable(expected):
                    raise RuntimeError(f"{name}: decoded protobuf differs")
        # Xray serializes a script path without compiling it. Only run -test
        # needs the file, and it compiles without invoking the chunk.
        for code in (None, "function invalid(", "error('not executed')"):
            script = root / "resolver.lua"
            if code is None:
                script.unlink()
            else:
                script.write_text(code)
            for binary in (go, rust):
                invoke(binary, "convert", "pb", "-o", "script.pb", fixtures / "dns-script.json")
                checked = subprocess.run([binary, "run", "-test", "-c", "script.pb"],
                                         cwd=cwd, capture_output=True, timeout=10)
                if (checked.returncode == 0) != (code == "error('not executed')"):
                    raise RuntimeError(f"{binary}: unexpected DNS script validation result")
        for field in ("disableFallback", "disableFallbackIfMatch", "enableParallelQuery",
                      "domains", "skipFallback", "finalQuery"):
            config = json.loads((fixtures / "dns-script.json").read_text())
            dns = config["dns"]
            target = dns["servers"][0] if field in ("domains", "skipFallback", "finalQuery") else dns
            target[field] = "full:example.org" if field == "domains" else True
            (root / "conflict.json").write_text(json.dumps(config))
            for binary in (go, rust):
                rejected = subprocess.run([binary, "convert", "pb", "-o", "conflict.pb", "conflict.json"],
                                          cwd=cwd, capture_output=True, timeout=10)
                if not rejected.returncode or (root / "conflict.pb").exists():
                    raise RuntimeError(f"{binary}: DNS script accepted {field}")
        # Keep a conditional freedom firewall rule conditional in both
        # directions instead of turning it into an unconditional blackhole.
        (root / "restricted.json").write_text(json.dumps({"outbounds": [{
            "protocol": "freedom", "settings": {"firewall": [{"action": "block", "port": 443}]}
        }]}))
        invoke(go, "convert", "pb", "-o", "go-restricted.pb", "restricted.json")
        invoke(rust, "convert", "pb", "-o", "rust-restricted.pb", "restricted.json")
        if (root / "go-restricted.pb").read_bytes() != (root / "rust-restricted.pb").read_bytes():
            raise RuntimeError("conditional freedom firewall protobuf differs")
        invoke(rust, "run", "-test", "-c", "go-restricted.pb")
        invoke(go, "run", "-test", "-c", "rust-restricted.pb")
        debug = invoke(rust, "convert", "pb", "-debug", "-type", "go-restricted.pb").decode()
        decoded = json.loads(debug)
        rule = decoded["outbound"][0]["proxySettings"]["firewall"][0]
        if rule.get("action") != "Block" or rule.get("portList") != 443:
            raise RuntimeError("conditional freedom firewall rule was not preserved")
        bad_geo = (root / "geodata.json").read_text().replace("geosite:test", "geosite:missing")
        (root / "unknown-code.json").write_text(bad_geo)
        for binary in (go, rust):
            result = subprocess.run([binary, "convert", "pb", "-o", "missing.pb", "unknown-code.json"],
                                    cwd=cwd, env={**os.environ, "XRAY_LOCATION_ASSET": cwd},
                                    input=b"", capture_output=True, timeout=10)
            if result.returncode == 0 or (root / "missing.pb").exists():
                raise RuntimeError("missing geosite code accepted")
        invalid = (fixtures / "dns.json").read_text().replace("UseIPv4", "UseIPv6", 1)
        (root / "conflict.json").write_text(invalid)
        for binary, other in [(go, rust), (rust, go)]:
            invoke(binary, "convert", "pb", "-o", "invalid.pb", "conflict.json")
            result = subprocess.run([other, "run", "-test", "-c", "invalid.pb"],
                                    cwd=cwd, input=b"", capture_output=True, timeout=10)
            if result.returncode != 23:
                raise RuntimeError("incompatible DNS families should fail at startup")
    print("binary config interop passed (mixed, auth, outbounds, vmess-security, routing, dns, streams, balancers, advanced-dns, geodata, protocols, protocols-extended, streams-extended, dns-script, dns-system)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--refresh", action="store_true", help="regenerate pinned help catalog")
    opts = parser.parse_args()
    ref = opts.reference.resolve(strict=True)
    if not run(ref, ("version",))[1].startswith(REVISION):
        parser.error("expected Xray-core 26.12.22 cb0b20e")
    catalog = dict(inventory(ref))
    print(f"{len(catalog)-1} commands and subcommands")
    if opts.refresh:
        CATALOG.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf8")
        return
    if not opts.candidate:
        parser.error("provide the xray-rust executable")
    if catalog != json.loads(CATALOG.read_text(encoding="utf8")):
        parser.error("pinned help catalog drift")
    candidate = opts.candidate.resolve(strict=True)
    dump_interop(ref, candidate)
    binary_interop(ref, candidate)
    failures = 0
    for count, (args, data) in enumerate(cases(catalog), 1):
        expected = run(ref, args, data)
        actual = run(candidate, args, data)
        # Only the executable name in help and usage differs by design.
        if args[0] == "help" or "help" in args or expected[0] == 2 or args in [("-h",), ("--help",)]:
            actual = (actual[0], *(v.replace(b"xray-rust", b"xray") for v in actual[1:]))
        if expected != actual:
            failures += 1
            print("FAIL", *args, "exit", expected[0], actual[0])
            for label, left, right in zip(("stdout", "stderr"), expected[1:], actual[1:]):
                if left != right:
                    print(label, *difflib.diff_bytes(difflib.unified_diff, left.splitlines(True),
                                                     right.splitlines(True), n=1))
    for args in [("uuid",), ("wg",), ("x25519",), ("mlkem768",), ("mldsa65",),
                 ("vlessenc",), ("tls", "cert"), ("tls", "ech"), ("base64", "encode", "-gzip", "-")]:
        count += 1
        data = b"Albedo\x00" * 100 if args[0] == "base64" else b""
        expected = structure(args, run(ref, args, data))
        actual = structure(args, run(candidate, args, data))
        if expected != actual or (data and actual != data):
            print("FAIL output structure", *args)
            failures += 1
    print(f"{count-failures}/{count} matched")
    raise SystemExit(int(bool(failures)))


if __name__ == "__main__":
    main()
