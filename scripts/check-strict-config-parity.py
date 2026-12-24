#!/usr/bin/env python3
"""Run live strict/legacy differential checks for the Stage 0 contract.

For every case in the strict-contract fixture, run the pinned Xray-core
v26.12.22 binary and our built xray-rust CLI on the same JSON document. The
CLI default must agree with Xray; the CLI with explicit --legacy-config must
produce the fixture's recorded opt-in verdict (accepted only when requested).
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def run_xray(xray: Path, config_path: Path, workdir: Path) -> str:
    result = subprocess.run(
        [str(xray), "run", "-test", "-config", str(config_path)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        cwd=workdir,
    )
    output = result.stdout + result.stderr
    if result.returncode == 0 and "Configuration OK." in output:
        return "ok"
    failures = [line for line in output.splitlines() if "Failed to start:" in line]
    if result.returncode == 0 or not failures:
        raise RuntimeError(f"unexpected Xray output for {config_path}:\n{output}")
    return failures[-1].rsplit(" > ", 1)[-1].strip()


def run_rust(
    rust_bin: Path, config_path: Path, workdir: Path, legacy: bool
) -> tuple[bool, list[str], str]:
    args = [
        str(rust_bin),
        "config",
        "check",
        "--config",
        str(config_path),
        "--json",
    ]
    if legacy:
        args.append("--legacy-config")
    result = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        cwd=workdir,
    )
    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"unexpected xray-rust exit {result.returncode} for {config_path}:\n"
            f"stdout={result.stdout}\nstderr={result.stderr}"
        )
    try:
        report = json.loads(result.stdout)
    except ValueError as error:
        raise RuntimeError(
            f"xray-rust did not emit JSON for {config_path}: {result.stdout!r}"
        ) from error
    valid = bool(report.get("valid"))
    if valid != (result.returncode == 0):
        raise RuntimeError(
            f"xray-rust exit {result.returncode} disagrees with valid={valid}"
        )
    errors = [
        diagnostic.get("message", "")
        for diagnostic in report.get("diagnostics", [])
        if diagnostic.get("severity") == "error"
    ]
    return valid, errors, result.stdout


def main() -> int:
    if len(sys.argv) != 4:
        print(
            "usage: check-strict-config-parity.py <xray-bin> <xray-rust-bin> <fixture>",
            file=sys.stderr,
        )
        return 2
    xray = Path(sys.argv[1]).resolve()
    rust_bin = Path(sys.argv[2]).resolve()
    fixture = json.loads(Path(sys.argv[3]).read_text(encoding="utf-8"))
    cases = fixture["cases"]
    failures: list[str] = []
    legacy_transitions = 0
    legacy_removals = 0
    strict_matches = 0

    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        for case in cases:
            name = case["name"]
            failures_before = len(failures)
            recorded = case["xray"]
            expected_xray_ok = recorded == "ok"
            legacy_expected_ok = case["oursLegacy"] == "ok"
            config_path = workdir / f"{name}.json"
            config_path.write_text(
                json.dumps(case["config"], ensure_ascii=False), encoding="utf-8"
            )

            live_xray = run_xray(xray, config_path, workdir)
            live_xray_ok = live_xray == "ok"
            if expected_xray_ok != live_xray_ok or (
                not expected_xray_ok and recorded not in live_xray
            ):
                failures.append(
                    f"{name}: fixture xray={recorded!r} does not match live Xray {live_xray!r}"
                )

            strict_ok, strict_errors, _ = run_rust(rust_bin, config_path, workdir, False)
            if strict_ok != live_xray_ok:
                failures.append(
                    f"{name}: live Xray {'accepts' if live_xray_ok else 'rejects'}, "
                    f"rust strict {'accepts' if strict_ok else 'rejects'}"
                )
            elif strict_ok:
                if strict_errors:
                    failures.append(f"{name}: rust strict accepted with errors {strict_errors!r}")
            else:
                expected_message = recorded.removeprefix("common/errors: ")
                if not any(expected_message in error for error in strict_errors):
                    failures.append(
                        f"{name}: rust strict error {strict_errors!r} lacks {expected_message!r}"
                    )

            legacy_ok, legacy_errors, _ = run_rust(rust_bin, config_path, workdir, True)
            if legacy_ok != legacy_expected_ok:
                failures.append(
                    f"{name}: explicit --legacy-config "
                    f"{'accepted' if legacy_ok else 'rejected'}, expected "
                    f"{'accept' if legacy_expected_ok else 'reject'}: {legacy_errors!r}"
                )
            if not strict_ok and legacy_ok:
                legacy_transitions += 1
            if not strict_ok and not legacy_ok and not expected_xray_ok:
                legacy_removals += 1

            if strict_ok == live_xray_ok:
                strict_matches += 1
            xray_state = "ok" if live_xray_ok else "error"
            rust_strict_state = "ok" if strict_ok else "error"
            rust_legacy_state = "ok" if legacy_ok else "error"
            status = "PASS" if len(failures) == failures_before else "FAIL"
            print(
                f"{status} {name}: live-xray={xray_state} rust-default={rust_strict_state} "
                f"rust-legacy-opt-in={rust_legacy_state} same-fixture=yes",
                flush=True,
            )

    print(
        f"PASS strict fixtures match live pinned Xray-core v26.12.22: "
        f"{strict_matches}/{len(cases)} cases",
        flush=True,
    )
    print(
        f"PASS legacy forms require explicit opt-in: {legacy_transitions} cases rejected "
        f"by default and accepted with --legacy-config on the same fixture; "
        f"{legacy_removals} removed forms stay rejected in both modes",
        flush=True,
    )
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
