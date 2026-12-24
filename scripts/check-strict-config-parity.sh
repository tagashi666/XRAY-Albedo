#!/usr/bin/env bash
set -euo pipefail

# Differential gate for the Stage 0 strict config contract. It builds the
# pinned Xray-core v26.12.22 and xray-rust CLIs, then compares every fixture
# against live `xray run -test` and runs the same config through xray-rust with
# default strict mode and explicit --legacy-config. The Python harness prints
# the per-fixture PASS lines and requires legacy acceptance only via opt-in.

readonly WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly CHECKOUT="$(cd "${XRAY_CORE_CHECKOUT:-"$WORKSPACE_ROOT/Xray-core"}" && pwd -P)"
readonly TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$TEST_ROOT"' EXIT

python3 - "$WORKSPACE_ROOT" "$CHECKOUT" <<'PY'
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "oracle_verification", Path(sys.argv[1]) / "scripts/verify-oracle-fixtures.py"
)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
module.verify_xray_core_checkout(Path(sys.argv[2]))
PY

env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" build -mod=readonly -o "$TEST_ROOT/xray" ./main

cd "$WORKSPACE_ROOT"
if ! cargo build --locked -p xray-cli --message-format=json \
  >"$TEST_ROOT/cargo-build.json" 2>"$TEST_ROOT/cargo-build.stderr"; then
  cat "$TEST_ROOT/cargo-build.stderr" >&2
  exit 1
fi
python3 - "$TEST_ROOT/cargo-build.json" "$TEST_ROOT/xray-rust" <<'PY'
import json
import shutil
import sys

for line in open(sys.argv[1], encoding="utf-8"):
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if (
        message.get("reason") == "compiler-artifact"
        and message.get("target", {}).get("name") == "xray-rust"
        and message.get("executable")
    ):
        shutil.copy2(message["executable"], sys.argv[2])
        break
else:
    raise SystemExit("xray-rust binary was not found in cargo build output")
PY

python3 scripts/check-strict-config-parity.py \
  "$TEST_ROOT/xray" "$TEST_ROOT/xray-rust" \
  tests/fixtures/strict-contract/config-verdicts.json

cargo test --locked -p xray-config --test strict_contract_tests
cargo test --locked -p xray-cli --test config_tooling_tests \
  legacy_forms_require_the_explicit_legacy_config_option
cargo test --locked -p xray-cli --test cli_args_tests \
  load_config_is_strict_unless_legacy_is_explicitly_requested
