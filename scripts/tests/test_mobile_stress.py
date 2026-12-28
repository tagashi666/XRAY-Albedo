import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mobile_stress as audit


class MobileStressTests(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads(audit.DEFAULT_MATRIX.read_text(encoding="utf-8"))

    def test_control_selection_and_useful_traffic(self):
        rows = {}
        for spec in self.matrix["runs"]:
            answers = spec["answers"]
            steps = [{"phase": p, "answer": a, "peak": 1}
                     for p, a in zip(self.matrix["phases"][spec["scene"]], answers)]
            rows[spec["id"]] = dict(nodes=spec["nodes"], line=spec["line"], steps=steps,
                                    end="KILLED at 35.8 MB" if spec["killed"] else None)
        report = audit.audit(self.matrix, rows)
        self.assertEqual(report["decision"], "baseline_only")
        for group, killed, total in (("main", 26, 88), ("repeats", 47, 52), ("low-memory", 17, 26)):
            summary = report["summary"][group]
            self.assertEqual((summary["killed"], summary["total"]), (killed, total))
        self.assertEqual(report["summary"]["low-memory"]["final_rush_20"], [29, 180])
        by_id = {r["id"]: r for r in report["runs"]}
        self.assertIn("invalid_live:117/57", by_id["low-memory/retry-mix/1"]["issues"])
        self.assertEqual(by_id["main/storm-mix/1"]["after"]["rush 200"], 77)
        self.assertIn(19, by_id["main/storm-mix/1"]["review_steps"])
        self.assertIn(20, by_id["main/sibling-ws-mux/1"]["review_steps"])
        self.assertEqual(by_id["main/retry-h3-auto/1"]["termination"], "unknown")
        self.assertIn("incomplete_or_reordered_phases", by_id["main/retry-h3-auto/1"]["issues"])
        self.assertEqual(by_id["connections/reality/1"]["after"]["rush 20"], 0)

    def test_missing_is_not_zero_or_success(self):
        report = audit.audit(self.matrix, {}, "0" * 40)
        self.assertEqual(report["decision"], "awaiting_device_results")
        self.assertEqual(report["summary"]["main"]["missing"], 88)
        self.assertEqual(report["summary"]["main"]["final_rush_20"], [0, 0])
        spec = self.matrix["runs"][0]
        row = dict(nodes=spec["nodes"], line=spec["line"], steps=[dict(phase="rush 20", answer="0")])
        r = audit.evaluate(spec, ["rush 20"], row, "0" * 40)
        for issue in ("rush:0/20", "missing_end", "missing_phase_sample", "missing_or_wrong_physical"):
            self.assertIn(issue, r["issues"])

    def test_trace_distinguishes_unfinished_phase_from_cause_of_exit(self):
        spec = self.matrix["runs"][0]
        key = spec["id"]
        commit = "f" * 40
        event = dict(run_id=key, commit=commit, profile="Mobile", phase="idle", event="begin",
                     monotonic_ns=22, footprint_bytes=4, peak_footprint_bytes=8,
                     config_sha256="b" * 64, counters=dict(mobile_budget_used_bytes=2,
                                                           mobile_budget_limit_bytes=8))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "trace.jsonl"
            path.write_text(json.dumps(event) + "\n" + json.dumps(dict(event, event="sample", monotonic_ns=32)))
            trace = audit.read_trace(path, {key:spec}, commit)
            self.assertEqual(trace[key]["issues"], ["unfinished_phase"])
            result = audit.audit(self.matrix, {}, commit, trace=trace)["runs"][0]
            self.assertEqual(result["status"], "missing")
            self.assertEqual(result["trace"]["last_footprint"], 4)
            self.assertEqual(result["trace"]["active"], "idle")
            self.assertNotIn("termination", result)

    def test_duplicate_rows_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            item = json.dumps(dict(mode="speed-h2-auto", rep=1, core="CoreAlbedo"))
            (Path(folder) / "main.jsonl").write_text((item + "\n") * 2)
            with self.assertRaisesRegex(ValueError, "duplicate"):
                audit.load_runs(Path(folder))


if __name__ == "__main__":
    unittest.main()
