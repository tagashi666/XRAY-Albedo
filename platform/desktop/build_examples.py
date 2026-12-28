#!/usr/bin/env python3
"""Build and run all three client examples against the unpacked SDK."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"


def run(args, cwd, ok=True):
    env = os.environ.copy()
    if not WINDOWS:
        env["LD_LIBRARY_PATH"] = str(ROOT)
    result = subprocess.run(args, cwd=cwd, env=env, timeout=180, capture_output=True, text=True)
    if result.returncode != (0 if ok else 1):
        raise RuntimeError(f"{args[0]} returned {result.returncode}\n{result.stdout}\n{result.stderr}")
    if not ok and "secret-marker" in result.stdout + result.stderr:
        raise RuntimeError("a client printed an invalid configuration field")
    return result.stdout


def main():
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        # Keep .NET's obj/ and bin/ outside the verified files.
        examples = work / "examples"
        shutil.copytree(ROOT / "examples", examples)
        suffix = ".exe" if WINDOWS else ""
        cpp, rust = work / ("cpp" + suffix), work / ("rust" + suffix)
        if WINDOWS:
            if not shutil.which("cl"):
                raise RuntimeError("run in an x64 Developer Command Prompt with cl.exe")
            shutil.copyfile(ROOT / "xray_ffi.dll", work / "xray_ffi.dll")
            run(["cl", "/nologo", "/std:c++17", "/EHsc", "/W4", "/WX", "/permissive-",
                 "/I", ROOT / "include", examples / "client.cpp", ROOT / "xray_ffi.lib",
                 f"/Fe:{cpp}"], work)
        else:
            run(["c++", "-std=c++17", "-Wall", "-Wextra", "-Werror", "-I", ROOT / "include",
                 examples / "client.cpp", "-L", ROOT, "-lxray_ffi", "-o", cpp], work)
        run(["rustc", "--edition=2021", "-Dwarnings", examples / "client.rs",
             "-L", f"native={ROOT}", "-o", rust], work)
        if WINDOWS and (not shutil.which("dotnet") or not run(["dotnet", "--list-sdks"], work).strip()):
            csc = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            cs = [work / "client.exe"]
            run([csc, "/nologo", "/platform:x64", "/warnaserror+", f"/out:{cs[0]}",
                 examples / "Client.cs"], work)
        else:
            dest = work / "net"
            run(["dotnet", "build", examples / "Client.csproj", "-c", "Release", "-o", dest,
                 "-p:NuGetAudit=false"], work)
            if WINDOWS:
                shutil.copyfile(ROOT / "xray_ffi.dll", dest / "xray_ffi.dll")
            cs = ["dotnet", dest / "Client.dll"]
        invalid = work / "invalid.json"
        invalid.write_text('{"outbounds":[{"protocol":"freedom","settings":{"redirect":"secret-marker:bad"}}]}',
                           encoding="utf-8")
        for name, command in [("C++", [cpp]), ("Rust", [rust]), ("C#", cs)]:
            data = json.loads(run(command + [examples / "demo.json"], work).lstrip("\ufeff"))
            if data["schemaVersion"] != 1 or not isinstance(data["outbounds"], list):
                raise RuntimeError(f"{name} returned invalid accounting JSON")
            run(command + [invalid], work, ok=False)
            print(f"{name}: start, accounting, stop and invalid config OK")


if __name__ == "__main__":
    main()
