"""Check the Windows CLI and the C ABI exported by the matching DLL."""

import argparse
import ctypes
from pathlib import Path
import re
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path, help="e.g. target/release")
    args = parser.parse_args()
    build = args.build_dir.resolve()
    cli = build / "xray-rust.exe"
    subprocess.run([cli, "version"], check=True, timeout=20)
    subprocess.run(
        [cli, "run", "-test", "-config", "stdin:"],
        input=b'{"outbounds":[{"protocol":"freedom","settings":{}}]}',
        check=True,
        timeout=20,
    )

    dll = ctypes.CDLL(str(build / "xray_ffi.dll"))
    root = Path(__file__).resolve().parents[1]
    header = (root / "crates/xray-ffi/include/xray_ffi.h").read_text(encoding="utf-8")
    declarations = re.sub(r"/\*.*?\*/", "", header, flags=re.S)
    symbols = set(re.findall(r"\b(xray_\w+)\s*\(", declarations))
    missing = sorted(name for name in symbols if not hasattr(dll, name))
    if not symbols or missing:
        raise RuntimeError(f"Found {len(symbols)} declarations, missing exports {missing}")

    version = (dll.xray_ffi_version_major(), dll.xray_ffi_version_minor())
    if version[0] != 1 or version[1] < 21:
        raise RuntimeError(f"Incompatible ABI {version}")
    dll.xray_ffi_capabilities.restype = ctypes.c_uint64
    caps = dll.xray_ffi_capabilities()
    if caps & (1 << 6) or not caps & (1 << 5):
        raise RuntimeError("expected Windows TUN packet I/O without Unix fd support")
    print(f"ABI {version[0]}.{version[1]}, {len(symbols)} exports, "
          f"capabilities {dll.xray_ffi_capabilities():#x}")


if __name__ == "__main__":
    main()
