#!/usr/bin/env python3
"""Replay all checked-in config verdicts on both CLIs without starting listeners."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def verdict(binary, config, cwd):
    proc = subprocess.run([binary, "run", "-test", "-c", "stdin:"], cwd=cwd,
                          input=json.dumps(config).encode(), capture_output=True, timeout=30,
                          env=dict(os.environ, XRAY_LOCATION_ASSET=cwd))
    text = (proc.stdout + proc.stderr).decode(errors="replace")
    if proc.returncode not in (0, 23) or "panic:" in text or "panicked at" in text:
        raise RuntimeError(f"{binary} exited {proc.returncode}: {text[:500]}")
    return proc.returncode == 0, text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("go", type=Path)
    parser.add_argument("rust", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    go, rust = args.go.resolve(strict=True), args.rust.resolve(strict=True)
    root = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
    report = {"binaries": {name: hashlib.sha256(path.read_bytes()).hexdigest()
                           for name, path in [("go", go), ("rust", rust)]}, "groups": {}}
    totals = collections.Counter()
    with tempfile.TemporaryDirectory() as temp:
        # The filter corpus assumes no GeoIP files beside either executable.
        go = Path(shutil.copy(go, Path(temp) / "xray"))
        rust = Path(shutil.copy(rust, Path(temp) / "xray-rust"))
        for path in sorted(root.glob("*/config-verdicts.json")):
            group = collections.Counter()
            differences = []
            for case in json.loads(path.read_bytes())["cases"]:
                config = case.get("config")
                if config is None:
                    config = {"outbounds": [case["outbound"], *case.get("extraOutbounds", [])]}
                ref, _ = verdict(go, config, temp)
                ours, message = verdict(rust, config, temp)
                expected = case["xray"] == "ok"
                if ref != expected:
                    status = "reference_changed"
                elif "core" in case:
                    # The CLI initializes the runtime as well as parsing.
                    status = "core_limit" if not ours and case["core"] in message else "unexpected"
                elif ours != (case.get("ours", case["xray"]) == "ok"):
                    status = "unexpected"
                elif ref != ours:
                    status = "documented"
                else:
                    status = "accepted" if ours else "rejected"
                group[status] += 1
                if status not in ("accepted", "rejected"):
                    differences.append(dict(name=case["name"], go=ref, rust=ours, status=status))
            print(path.parent.name, dict(group), flush=True)
            totals.update(group)
            report["groups"][path.parent.name] = dict(counts=group, differences=differences)
    print("total", dict(totals))
    report["total"] = totals
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not totals or totals["reference_changed"] or totals["unexpected"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
