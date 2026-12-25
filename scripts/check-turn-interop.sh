#!/usr/bin/env bash
set -euo pipefail

readonly WORKSPACE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly CHECKOUT="${XRAY_CORE_CHECKOUT:-"$WORKSPACE_ROOT/Xray-core"}"
readonly TEST_ROOT="$(mktemp -d)"
trap 'if [ -n "${TURN_SERVER_PID:-}" ]; then kill "$TURN_SERVER_PID" 2>/dev/null || true; fi; if [ -n "${TRACE_SERVER_PID:-}" ]; then kill "$TRACE_SERVER_PID" 2>/dev/null || true; fi; rm -rf "$TEST_ROOT"' EXIT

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

# Xray-core's ParseServer normalizations and Turn.Build verdicts.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" run -mod=readonly "$WORKSPACE_ROOT/tools/turn-oracle/main.go" \
  "$TEST_ROOT/vectors.json"
cmp "$WORKSPACE_ROOT/tests/fixtures/turn/vectors.json" "$TEST_ROOT/vectors.json"

cd "$WORKSPACE_ROOT"
cargo test --locked -p xray-transport --lib turn::
cargo test --locked -p xray-transport --lib kcp::tests::turn_carries_masked_kcp_through_scripted_turn
cargo test --locked -p xray-config --lib parser::turn
cargo test --locked -p xray-config --test turn_tests
cargo test --locked -p xray-core-rs --lib outbound::carrier::tests::turn_reaches

# Xray-core has no TURN server mask; Pion's TURN server is the independent
# UDP wire peer. Its address is printed once listening.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" run -mod=readonly "$WORKSPACE_ROOT/tools/turn-server/main.go" \
  >"$TEST_ROOT/turn-server.out" 2>"$TEST_ROOT/turn-server.err" &
TURN_SERVER_PID=$!
for _ in $(seq 1 150); do
  if [ -s "$TEST_ROOT/turn-server.out" ]; then break; fi
  sleep 0.2
done
TURN_SERVER_ADDR="$(head -1 "$TEST_ROOT/turn-server.out" || true)"
if [ -z "$TURN_SERVER_ADDR" ]; then
  cat "$TEST_ROOT/turn-server.err" >&2 || true
  exit 1
fi
export XRAY_TURN_SERVER="$TURN_SERVER_ADDR"
cargo test --locked -p xray-transport --lib turn:: -- --ignored --nocapture --test-threads=1 \
  --skip wire_trace_matches_the_xray_go_oracle
cargo test --locked -p xray-transport --lib kcp::tests::turn_carries_masked_kcp_over_pion \
  -- --ignored --nocapture --test-threads=1

# Normalized TURN wire trace: pinned Xray-core's own client and xray-rust's
# client perform the same exchange through Pion behind a recording proxy.
# Addresses, ports, nonces, transaction ids, and MACs are normalized as
# documented in tools/turn-trace/main.go.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" build -mod=readonly -o "$TEST_ROOT/turn-trace" \
  "$WORKSPACE_ROOT/tools/turn-trace/main.go"
start_trace_server() {
  local trace="$1"
  rm -f "$TEST_ROOT/trace.ready" "$TEST_ROOT/trace.err" "$trace"
  "$TEST_ROOT/turn-trace" server -trace "$trace" \
    >"$TEST_ROOT/trace.ready" 2>"$TEST_ROOT/trace.err" &
  TRACE_SERVER_PID=$!
  for _ in $(seq 1 150); do
    if [ -s "$TEST_ROOT/trace.ready" ]; then break; fi
    sleep 0.1
  done
  if [ ! -s "$TEST_ROOT/trace.ready" ]; then
    cat "$TEST_ROOT/trace.err" >&2 || true
    exit 1
  fi
  TRACE_PROXY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["proxy"])' "$TEST_ROOT/trace.ready")"
  TRACE_ECHO="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["echo"])' "$TEST_ROOT/trace.ready")"
}
stop_trace_server() {
  local trace="$1"
  for _ in $(seq 1 50); do
    if [ "$(wc -l < "$trace" 2>/dev/null || echo 0)" -ge 12 ]; then break; fi
    sleep 0.1
  done
  sleep 0.1
  kill -TERM "$TRACE_SERVER_PID" 2>/dev/null || true
  wait "$TRACE_SERVER_PID" 2>/dev/null || true
  TRACE_SERVER_PID=
}
start_trace_server "$TEST_ROOT/trace-go.jsonl"
"$TEST_ROOT/turn-trace" client "$TRACE_PROXY" "$TRACE_ECHO"
stop_trace_server "$TEST_ROOT/trace-go.jsonl"
start_trace_server "$TEST_ROOT/trace-rust.jsonl"
XRAY_TURN_TRACE_PROXY="$TRACE_PROXY" XRAY_TURN_TRACE_ECHO="$TRACE_ECHO" \
  cargo test --locked -p xray-transport --lib turn::tests::wire_trace_matches_the_xray_go_oracle \
  -- --ignored --nocapture --test-threads=1
stop_trace_server "$TEST_ROOT/trace-rust.jsonl"
python3 - "$WORKSPACE_ROOT/tests/fixtures/turn/wire-trace.jsonl" \
  "$TEST_ROOT/trace-go.jsonl" "$TEST_ROOT/trace-rust.jsonl" <<'PY'
import json
import sys

def load(path):
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]

fixture_path, go_path, rust_path = sys.argv[1:]
with open(fixture_path, encoding="utf-8") as handle:
    fixture = [json.loads(line) for line in handle if line.strip()]
go = load(go_path)
rust = load(rust_path)
if go != fixture:
    print("Go oracle TURN wire trace differs from fixture:", file=sys.stderr)
    print(json.dumps(go, indent=2), file=sys.stderr)
    sys.exit(1)
if rust != fixture:
    print("xray-rust TURN wire trace differs from Go oracle fixture:", file=sys.stderr)
    print(json.dumps(rust, indent=2), file=sys.stderr)
    sys.exit(1)
print(f"PASS TURN wire trace matches Xray-core v26.12.22 Go oracle: {len(fixture)} events")
PY

# Xray-core's own xray run -test verdicts for the config surface.
env -u GOFLAGS -u GOEXPERIMENT GOENV=off GOWORK=off CGO_ENABLED=0 \
  go -C "$CHECKOUT" build -mod=readonly -o "$TEST_ROOT/xray" ./main
python3 scripts/check-config-verdicts.py \
  "$TEST_ROOT/xray" tests/fixtures/turn/config-verdicts.json
