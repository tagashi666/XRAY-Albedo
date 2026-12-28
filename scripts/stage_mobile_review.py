#!/usr/bin/env python3
"""Stage the same checks and manifest with either platform's test build."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kit", type=Path)
    parser.add_argument("--platform", required=True, choices=["ios", "android"])
    parser.add_argument("--commit", required=True)
    args = parser.parse_args()
    kit = args.kit.resolve()
    if kit == ROOT:
        parser.error("please use a separate staging directory")
    for filename in ["scripts/mobile_stress.py", "scripts/run_mobile_loopback.py", "scripts/tests/test_mobile_stress.py",
                     "tests/mobile/ios-baseline.json", "tests/mobile/PacketTunnelTrace.swift",
                     "docs/testing-mobile-stress.md", "docs/testing-iphone.md", "docs/testing-android.md"]:
        target = kit / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / filename, target)
    for suffix, size in (("full", 170), ("smoke", 11)):
        path = kit / f"{args.platform}-{suffix}.jsonl"
        subprocess.run([sys.executable, "-B", str(kit / "scripts/mobile_stress.py"),
                        "--commit", args.commit, "--platform", args.platform, "--manifest", str(path)]
                       + (["--smoke"] if suffix == "smoke" else []), check=True)
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        if len(rows) != size or len({r["run_id"] for r in rows}) != size:
            raise ValueError(f"{path.name}: incomplete manifest")
    subprocess.run([sys.executable, "-B", str(kit / "scripts/tests/test_mobile_stress.py")], check=True)
    (kit / "BUILD.txt").write_text(args.commit + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
