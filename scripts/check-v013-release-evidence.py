#!/usr/bin/env python3
"""v0.13 uses the complete v0.12 device, disclosure and performance contract.

The archive must identify the v0.13 candidate commit and tree. The dispatcher
and workflow select this entry point only for a v0.13 workspace.
"""
import importlib.util
import sys
import zipfile
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "v012_evidence", Path(__file__).with_name("check-v012-release-evidence.py")
)
assert SPEC and SPEC.loader
V012 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V012)
validate_archive = V012.validate_archive


def main() -> int:
    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <evidence.zip> <expected-revision> <expected-tree>", file=sys.stderr)
        return 2
    try:
        validate_archive(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError, V012.COMMON.ValidationError, zipfile.BadZipFile) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"v0.13 evidence validated for {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
