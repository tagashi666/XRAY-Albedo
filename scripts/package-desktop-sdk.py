#!/usr/bin/env python3
"""Package the native Windows x64 or Linux x64/ARM64 CLI, shared library and SDK."""
import argparse
import importlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile

pack = importlib.import_module("package-albedo")
ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / "platform/desktop"


def clean_revision():
    # Refuse to label a package with a commit that does not contain its
    # sources. Match Windows checkout line endings when building via WSL.
    git = ["git", "--no-optional-locks"]
    if sys.platform == "linux" and str(ROOT).startswith("/mnt/"):
        git += ["-c", "core.autocrlf=true"]
    changes = subprocess.check_output(git + ["status", "--porcelain", "--untracked-files=normal",
        "--", "crates", "vendor", ".cargo", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
        "platform/desktop", "scripts/package-desktop-sdk.py", "scripts/package-albedo.py",
        "LICENSE", "THIRD_PARTY_NOTICES.md"], cwd=ROOT, text=True)
    if changes:
        raise RuntimeError(f"uncommitted SDK inputs:\n{changes[:1024]}")
    return subprocess.check_output(git + ["rev-parse", "HEAD"], cwd=ROOT, text=True).strip()


def source(path):
    return path.read_bytes().replace(b"\r\n", b"\n")


def host_arch():
    machine = platform.machine().lower()
    if sys.maxsize > 2**32:
        if sys.platform in ("linux", "win32") and machine in ("amd64", "x86_64"):
            return "x86_64", "x64"
        if sys.platform == "linux" and machine in ("aarch64", "arm64"):
            return "aarch64", "arm64"
    raise ValueError("use 64-bit Python on Windows x64 or Linux x64/ARM64")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--examples", action="store_true", help="also compile and run the SDK examples")
    args = parser.parse_args()
    windows = os.name == "nt"
    try:
        arch, label = host_arch()
    except ValueError as exc:
        parser.error(str(exc))
    args.build_dir = args.build_dir.resolve()
    if args.build_dir.name != "release":
        parser.error("--build-dir must point to a Cargo target directory's release subfolder")
    revision = clean_revision()
    subprocess.run(["cargo", "build", "--locked", "--release", "-p", "xray-cli", "-p", "xray-ffi",
                    "--target-dir", args.build_dir.parent], cwd=ROOT, check=True)
    system = "windows" if windows else "linux"
    names = ["README.md", "smoke.py", "build_examples.py", f"test_{system}_tun.py",
             "examples/demo.json", "examples/Client.cs", "examples/Client.csproj",
             "examples/client.cpp", "examples/client.rs"]
    files = {name: source(DESKTOP / name) for name in names}
    files.update({name: source(ROOT / name) for name in ["LICENSE", "THIRD_PARTY_NOTICES.md"]})
    files["include/xray_ffi.h"] = source(ROOT / "crates/xray-ffi/include/xray_ffi.h")
    binaries = ["xray-rust.exe", "xray_ffi.dll"] if windows else ["xray-rust", "libxray_ffi.so"]
    for name in binaries:
        files[name] = (args.build_dir / name).read_bytes()
        if not windows:
            # Check both binaries even when binfmt can run a foreign CLI.
            elf_machine = {"x86_64": 62, "aarch64": 183}[arch]
            if (not files[name].startswith(b"\x7fELF\x02\x01")
                    or files[name][18:20] != elf_machine.to_bytes(2, "little")):
                raise RuntimeError(f"{name} must be a native {arch} ELF64 binary")
    if windows:
        # MSVC uses xray_ffi.lib for the static library in Cargo's directory.
        # Ship just the small DLL import library under the native linker name.
        files["xray_ffi.lib"] = (args.build_dir / "xray_ffi.dll.lib").read_bytes()
    version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if clean_revision() != revision:
        raise RuntimeError("revision changed while building the SDK")
    metadata = dict(version=version, revision=revision, target=f"{system}-{arch}", abi="1.21")
    files["BUILD.json"] = (json.dumps(metadata, indent=2) + "\n").encode()
    files["SHA256SUMS"] = "".join(f"{pack.sha(data)}  {name}\n" for name, data in sorted(files.items())).encode()
    archive = pack.archive(files, windows)
    if archive != pack.archive(files, windows):
        raise RuntimeError("archive bytes changed between builds")
    # Verify a real extraction, including Linux executable permissions and
    # dynamic loading, before exposing a candidate to a consuming application.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        if windows:
            with zipfile.ZipFile(io.BytesIO(archive)) as z:
                z.extractall(root)
        else:
            with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
                tar.extractall(root, filter="data")
        if any((root / p).read_bytes() != data for p, data in files.items()):
            raise RuntimeError("archive content mismatch")
        subprocess.run([sys.executable, "-B", root / "smoke.py"], check=True, timeout=120)
        if args.examples:
            subprocess.run([sys.executable, "-B", root / "build_examples.py"], check=True, timeout=600)
    suffix = "zip" if windows else "tar.gz"
    output = args.out / f"Albedo-Desktop-{version}-{revision[:8]}-{system}-{label}.{suffix}"
    args.out.mkdir(parents=True, exist_ok=True)
    output.write_bytes(archive)
    pack.verify(output, files, windows)
    digest = f"{pack.sha(archive)}  {output.name}\n"
    output.with_name(output.name + ".sha256").write_text(digest, encoding="utf-8")
    print(digest, end="")


if __name__ == "__main__":
    main()
