#!/usr/bin/env python3
"""Audit the Packet Tunnel matrix. No third-party dependencies or network access."""
import argparse
import collections
import json
import math
from pathlib import Path
import re
import sys

DEFAULT_MATRIX = Path(__file__).resolve().parents[1] / "tests/mobile/ios-baseline.json"
GROUPS = ("main", "repeats", "low-memory", "connections", "rest")
SMOKE = {
    "fresh-h2-auto", "speed-h2-auto", "retry-h3-auto", "uplink-kcp",
    "abandoned-hy2", "storm-mix", "sibling-ws-mux", "polls-grpc-tls", "torrent-h3-auto",
}


def number(n):
    return type(n) in (float, int) and 0 <= n < 2**64 and math.isfinite(n)


def integer(n):
    return type(n) is int and 0 <= n < 2**64


def parse_int(value):
    # The original generator encodes nodes and line parameters as strings.
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if not integer(value):
        raise ValueError(f"invalid integer parameter {value!r}")
    return value


def load_runs(folder):
    records = {}
    for group in GROUPS:
        path = folder / (group + ".jsonl")
        if not path.is_file():
            continue
        for line_num, text in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            if not text.strip():
                continue
            row = json.loads(text)
            if row["core"] != "CoreAlbedo":
                continue
            key = f"{group}/{row['mode']}/{row['rep']}"
            if key in records:
                raise ValueError(f"{path.name} line {line_num}: duplicate {key}")
            records[key] = row
    return records


def workloads(phases, answers):
    held = 0
    occurrences = collections.Counter()
    values = {}
    issues = []
    lost = False
    for phase, answer in zip(phases, answers):
        lost |= "& drop" in phase or "& restart" in phase
        commands = phase.split("; ")[-1].split(" + ")
        results = answer.split(" + ")
        if len(results) != len(commands):
            issues.append("invalid_answer:" + phase)
            continue
        for op, result in zip(commands, results):
            occurrences[op] += 1
            label = op if occurrences[op] == 1 else f"{op}#{occurrences[op]}"
            try:
                kind, *args = op.split()
                if kind == "idle":
                    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)? ms", result.strip()):
                        raise ValueError
                    continue
                if kind == "wait":
                    continue
                if kind not in {"live", "hold", "rush", "chat", "ask", "names", "stall",
                                "up", "down", "trickle", "retry", "call", "meet", "voice", "flood"}:
                    raise ValueError
                fields = [float(v) for v in result.split()]
                if not all(map(number, fields)) or len(fields) != (
                    1 if kind in ("hold", "rush", "chat", "ask", "names", "live", "stall") else 2
                ):
                    raise ValueError
                first = fields[0]
                if kind in ("hold", "rush", "chat", "ask", "names", "live", "stall"):
                    if not first.is_integer():
                        raise ValueError
                    count = int(first)
                    if kind == "live":
                        if count > held:
                            issues.append(f"invalid_live:{count}/{held}")
                        elif not lost and count < held:
                            issues.append(f"live:{count}/{held}")
                    elif kind in ("hold", "stall", "rush"):
                        if kind == "hold":
                            held += count
                        if count != int(args[0]):
                            issues.append(f"{kind}:{count}/{args[0]}")
                    elif kind in ("chat", "ask", "names"):
                        # names asks for both A and AAAA. Loss during an
                        # injected pause is reviewable, not an automatic fail.
                        expected = int(args[0]) * int(args[1]) * (2 if kind == "names" else 1)
                        if count != expected:
                            issues.append(f"{kind}:{count}/{expected}")
                    values[label] = count
                else:
                    if kind in ("up", "down", "trickle"):
                        if not fields[1].is_integer() or fields[1] > int(args[0]):
                            raise ValueError
                    elif kind in ("call", "meet", "voice"):
                        if first > 100 or (first < 100 and not fields[1]):
                            raise ValueError
                    elif kind in ("retry", "flood"):
                        if not first.is_integer() or not fields[1].is_integer():
                            raise ValueError
                        if not first:
                            issues.append(f"{kind}:no_success")
                    values[label] = fields
                    if kind in ("up", "down", "trickle") and (first == 0 or fields[1]):
                        issues.append(f"{kind}:broken={fields[1]:g}/{args[0]}")
                    if kind in ("call", "meet", "voice") and first:
                        issues.append(f"{kind}:loss={first:g}%")
                    if kind in ("retry", "flood") and fields[1]:
                        issues.append(f"{kind}:refused={fields[1]:g}")
            except (ValueError, IndexError):
                issues.append("invalid_answer:" + op)
    return values, issues


def evaluate(spec, expected, run, commit=None, platform="ios"):
    base, _ = workloads(expected, spec["answers"])
    result = {"id": spec["id"], "before_killed": spec["killed"],
              "before": base, "before_peak_completed_MB": spec["peak_completed_MB"],
              "before_end_MB": spec["end_MB"]}
    if run is None:
        return dict(result, status="missing", issues=["missing_run"])
    steps = run["steps"]
    phases = [step["phase"] for step in steps]
    values, issues = workloads(phases, [step["answer"] for step in steps])
    if phases != expected:
        issues.append("incomplete_or_reordered_phases")
    if "end" not in run:
        issues.append("missing_end")
    end = run.get("end")
    killed = isinstance(end, str) and end.startswith("KILLED")
    if end is not None:
        issues.append("killed" if killed else "unexpected_end")
    reason = run.get("termination_reason")
    fatal = isinstance(reason, str) and reason.lower() in {"panic", "jetsam", "oom", "crash", "signal"}
    if fatal and end is None:
        issues.append("unexpected_end")
    if parse_int(run["nodes"]) != spec["nodes"] or list(map(parse_int, run["line"])) != spec["line"]:
        issues.append("different_test_conditions")
    peaks = [step["peak"] for step in steps if number(step.get("peak")) and step["peak"] > 0]
    if len(peaks) != len(steps):
        issues.append("missing_phase_sample")
    if commit:
        for field, required in [
            ("commit", commit), ("platform", platform), ("profile", spec["profile"]),
            ("run_id", spec["id"]), ("physical", True),
        ]:
            if run.get(field) != required or type(run.get(field)) != type(required):
                issues.append("missing_or_wrong_" + field)
        digest = run.get("config_sha256")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            issues.append("missing_config_sha256")
        if platform == "ios":
            peak = run.get("peak_footprint_bytes")
            if not integer(peak) or peak == 0:
                issues.append("missing_footprint")
            else:
                if peak > (32 if spec["profile"] == "LowMemory" else 40) * (1 << 20):
                    issues.append("above_proposed_footprint_target")
                # The original phase values are labelled MB. Even decimal
                # MB rounded to a tenth cannot exceed the lifetime peak.
                if peaks and max(peaks) > peak / 1_000_000 + 0.1:
                    issues.append("underreported_phase_peak")
        elif not isinstance(run.get("vpn_backend"), str) or not run["vpn_backend"].strip() or not run.get("android_memory_metric"):
            issues.append("missing_android_metadata")
        if spec["scene"] == "rest" and phases == expected and not number(steps[-1].get("wake")):
            issues.append("missing_idle_wakeups")
    match = re.match(r"KILLED at ([0-9.]+) MB", end or "") if killed else None
    status = "killed" if killed else "review" if issues else "complete"
    return dict(result, status=status, issues=issues, after=values,
                termination=run.get("termination_reason") or ("unknown" if end else None),
                peak_completed_MB=max(peaks, default=None),
                peak_footprint_bytes=run.get("peak_footprint_bytes"),
                end_MB=float(match.group(1)) if match else None,
                last_completed=phases[-1] if phases else None)


def review_steps(spec, result):
    """Where to investigate a variance. These are leads, not diagnoses."""
    if result["status"] == "missing":
        return [24, 25]
    flags = result["issues"]
    topics = set()
    if any(f.startswith(("missing", "invalid", "trace_", "unmatched", "clock", "config_", "unknown", "different_", "underreported"))
           for f in flags):
        topics.update([1, 3])
    if any(f.startswith(("hold:", "rush:")) for f in flags):
        topics.add(18)
    if not flags:
        return sorted(topics)
    scene = spec["scene"]
    if scene in ("storm", "switch", "subway", "hang", "chaos1", "chaos2"):
        topics.add(19)
    if scene in ("names", "flows", "quic", "torrent") or any(f.startswith(("ask:", "names:")) for f in flags):
        topics.add(17)
    mode = spec["id"].split("/")[1]
    for suffix, tasks in {
        "h2-auto": [6, 7], "h2-stream-one": [7], "h3-auto": [6, 8, 9],
        "kcp": [10, 11], "hy2": [12, 13], "hy2-mask": [12, 13],
        "grpc-tls": [14, 15], "ws-mux": [20], "mix": [23],
    }.items():
        if mode.endswith(suffix):
            topics.update(tasks)
    if spec["profile"] == "LowMemory":
        topics.add(21)
    if result["status"] == "killed" or "above_proposed_footprint_target" in flags:
        topics.update([3, 5, 16])
    return sorted(topics or {25})


def read_trace(path, specs, commit):
    """Stream phase evidence, keeping only the last sample and counters per run."""
    states = {}
    with path.open(encoding="utf-8-sig") as src:
        for i, line in enumerate(src, 1):
            if not line.strip():
                continue
            event = json.loads(line)
            key = event["run_id"]
            if key not in specs:
                raise ValueError(f"{path.name} line {i}: unknown run {key}")
            state = states.setdefault(key, {"phases": [], "active": None, "samples": 0,
                                            "peak": 0, "time": -1, "issues": set()})
            if event["commit"] != commit or event.get("profile") != specs[key]["profile"]:
                state["issues"].add("trace_identity")
            if event.get("config_sha256") != state.setdefault("config_sha256", event.get("config_sha256")):
                state["issues"].add("config_changed")
            if event.get("platform") != "ios" or event.get("outbound_count") != specs[key]["nodes"]:
                state["issues"].add("trace_identity")
            if not integer(event.get("monotonic_ns")) or event["monotonic_ns"] < state["time"]:
                state["issues"].add("clock_order")
            else:
                state["time"] = event["monotonic_ns"]
            phase = event["phase"]
            kind = event["event"]
            if kind == "begin":
                if state["active"] is not None:
                    state["issues"].add("nested_phase")
                state["active"] = phase
            elif kind in ("sample", "end"):
                if state["active"] != phase:
                    state["issues"].add("unmatched_phase")
                if kind == "end":
                    state["phases"].append(phase)
                    state["active"] = None
            else:
                state["issues"].add("unknown_event")
            state["samples"] += 1
            peak = event.get("peak_footprint_bytes")
            current = event.get("footprint_bytes")
            if not integer(peak) or not integer(current) or current == 0 or current > peak:
                state["issues"].add("invalid_footprint")
            else:
                state["peak"] = max(state["peak"], peak)
                state["last_footprint"] = current
            counters = event.get("counters", {})
            used, limit = counters.get("mobile_budget_used_bytes"), counters.get("mobile_budget_limit_bytes")
            booked_peak = counters.get("mobile_budget_peak_bytes")
            if not integer(used) or not integer(limit) or limit == 0 or not integer(booked_peak):
                state["issues"].add("missing_budget")
            elif used > booked_peak or booked_peak > limit:
                state["issues"].add("over_budget")
            elif limit != (16 if specs[key]["profile"] == "LowMemory" else 24) * (1 << 20):
                state["issues"].add("trace_budget_profile")
            state["last_counters"] = {
                k: v for k, v in counters.items()
                if re.fullmatch(r"[a-z0-9_]{1,60}", k) and number(v)
            }
    for state in states.values():
        if state["active"] is not None:
            state["issues"].add("unfinished_phase")
        state["issues"] = sorted(state["issues"])
    return states


def audit(matrix, records, commit=None, platform="ios", trace=None):
    rows = []
    expected = {r["id"] for r in matrix["runs"]}
    if len(expected) != 170 or len(matrix["runs"]) != 170:
        raise ValueError("matrix must contain 170 unique controls")
    for spec in matrix["runs"]:
        run = records.get(spec["id"])
        phases = matrix["phases"][spec["scene"]]
        result = evaluate(spec, phases, run, commit, platform)
        if trace is not None:
            info = trace.get(spec["id"])
            if info is None:
                result["issues"].append("missing_trace")
            else:
                result["trace"] = info
                result["issues"].extend(info["issues"])
                if info["phases"] != phases:
                    result["issues"].append("trace_phase_mismatch")
                if run and run.get("config_sha256") != info["config_sha256"]:
                    result["issues"].append("trace_config_mismatch")
                if run and (not integer(run.get("peak_footprint_bytes")) or info["peak"] > run["peak_footprint_bytes"]):
                    result["issues"].append("underreported_peak")
            if result["issues"] and result["status"] == "complete":
                result["status"] = "review"
        result["review_steps"] = review_steps(spec, result)
        rows.append(result)
    summary = {}
    for group in GROUPS:
        batch = [r for r in rows if r["id"].startswith(group + "/")]
        counts = collections.Counter(r["status"] for r in batch)
        rush = [r["after"]["rush 20"] for r in batch if "rush 20" in r.get("after", {})
                and records[r["id"]].get("end", "unknown") is None]
        summary[group] = dict(total=len(batch), killed=counts["killed"], missing=counts["missing"],
                              review=counts["review"], complete=counts["complete"],
                              final_rush_20=[sum(rush), len(rush) * 20])
    extras = sorted(set(records) - expected)
    if not commit:
        decision = "baseline_only"
    elif any(r["status"] == "killed" or "unexpected_end" in r["issues"] for r in rows):
        decision = "failed"
    elif any(r["status"] == "missing" for r in rows):
        decision = "awaiting_device_results"
    elif extras or any(r["issues"] for r in rows):
        decision = "review_required"
    else:
        decision = "complete_pending_performance_review"
    return {"baseline": matrix["commit"], "candidate": commit, "platform": platform,
            "decision": decision, "summary": summary, "extra_ids": extras, "runs": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--trace", type=Path, help="combined iOS phase events, one JSON object per line")
    parser.add_argument("--commit", help="full revision under test, enables candidate validation")
    parser.add_argument("--platform", choices=("ios", "android"), default="ios")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--smoke", action="store_true", help="short manifest only")
    args = parser.parse_args()
    matrix = json.loads(args.matrix.read_text(encoding="utf-8"))
    if args.commit and not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        parser.error("--commit needs a full 40-character revision")
    if args.manifest:
        with args.manifest.open("w", encoding="utf-8") as out:
            for spec in matrix["runs"]:
                group, mode, rep = spec["id"].split("/")
                if args.smoke and not (
                    group == "main" and mode in SMOKE
                    or group == "low-memory" and mode in ("polls-grpc-tls", "torrent-h3-auto")
                ):
                    continue
                metadata = {k: spec[k] for k in ("profile", "nodes", "line")}
                row = dict(metadata, run_id=spec["id"], file=group + ".jsonl", mode=mode,
                           rep=int(rep), platform=args.platform, commit=args.commit,
                           phases=matrix["phases"][spec["scene"]],
                           overrides=matrix["overrides"].get(spec["scene"], {}))
                print(json.dumps(row), file=out)
    if not args.logs:
        if not args.manifest:
            parser.error("supply --logs or --manifest")
        return 0
    if args.trace and (not args.commit or args.platform != "ios"):
        parser.error("--trace requires an iOS candidate commit")
    trace = read_trace(args.trace, {r["id"]: r for r in matrix["runs"]}, args.commit) if args.trace else None
    report = audit(matrix, load_runs(args.logs), args.commit, args.platform, trace)
    print(json.dumps({k: v for k, v in report.items() if k != "runs"}, indent=2))
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return int(report["decision"] not in ("baseline_only", "complete_pending_performance_review"))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        sys.exit(f"Invalid evidence: {error}")
