"""Create and verify deterministic local CLI candidate archives. No upload."""
import argparse
import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOCS = ("CHANGELOG.md", "LICENSE", "THIRD_PARTY_NOTICES.md", "README.md", "README.en.md",
        "docs/albedo-release-candidate.md", "docs/albedo-management.md", "docs/config-tooling.md",
        "docs/albedo-platform-verification.md", "examples/albedo-management.json")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(files, windows):
    output = io.BytesIO()
    if windows:
        with zipfile.ZipFile(output, "w") as z:
            for name, data in sorted(files.items()):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                z.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    else:
        with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, compresslevel=6) as gz:
            with tarfile.open(fileobj=gz, mode="w") as tar:
                for name, data in sorted(files.items()):
                    entry = tarfile.TarInfo(name)
                    entry.mode = 0o755 if name == "xray-rust" else 0o644
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def verify(path, files, windows):
    if windows:
        with zipfile.ZipFile(path) as z:
            assert z.testzip() is None
            assert sorted(z.namelist()) == sorted(files)
            for name, data in files.items():
                assert z.read(name) == data
    else:
        with tarfile.open(path, "r:gz") as tar:
            assert sorted(tar.getnames()) == sorted(files)
            assert tar.getmember("xray-rust").mode == 0o755
            for name, data in files.items():
                assert tar.extractfile(name).read() == data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--linux", type=Path)
    parser.add_argument("--windows", type=Path)
    parser.add_argument("--windows-ffi", type=Path, help="include matching Windows DLL and C header")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not (args.linux or args.windows):
        parser.error("provide at least one candidate executable")
    if args.windows_ffi and not args.windows:
        parser.error("--windows-ffi requires --windows")
    args.out.mkdir(parents=True, exist_ok=True)
    results = []
    for windows, binary in [(False, args.linux), (True, args.windows)]:
        if not binary:
            continue
        files = {path: (ROOT / path).read_bytes().replace(b"\r\n", b"\n") for path in DOCS}
        name = "xray-rust.exe" if windows else "xray-rust"
        data = binary.read_bytes()
        if not data.startswith(b"MZ" if windows else b"\x7fELF"):
            raise ValueError(f"unexpected executable format: {binary}")
        files[name] = data
        if windows and args.windows_ffi:
            dll = args.windows_ffi.read_bytes()
            if not dll.startswith(b"MZ"):
                raise ValueError("unexpected DLL format")
            files["xray_ffi.dll"] = dll
            header = ROOT / "crates/xray-ffi/include/xray_ffi.h"
            files["include/xray_ffi.h"] = header.read_bytes().replace(b"\r\n", b"\n")
        files["SHA256SUMS"] = "".join(f"{sha(v)}  {k}\n" for k, v in sorted(files.items())).encode()
        suffix = "windows-x86_64.zip" if windows else "linux-x86_64.tar.gz"
        path = args.out / ("XRAY-Albedo-v0.13.0-" + suffix)
        payload = archive(files, windows)
        if payload != archive(files, windows):
            raise RuntimeError("archive recreation differs")
        path.write_bytes(payload)
        verify(path, files, windows)
        results.append(f"{sha(payload)}  {path.name}\n")
        print(name, sha(data), len(data), "bytes")
    (args.out / "SHA256SUMS").write_bytes("".join(results).encode())
    print("".join(results), end="")


if __name__ == "__main__":
    main()
