"""Exercise the isolated RC-10 fixture offline with synthetic clock readings."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / "tools/qualification/isolated-envoy"), str(ROOT / "tools/ci")]
import assemble
import route_latency


def digest(data):
    return hashlib.sha256(data).hexdigest()


def samples(outcome):
    rows = []
    for attempt in range(1, 13):
        body = (
            '{"id":%d,"jsonrpc":"2.0","method":"tools/call",'
            '"params":{"arguments":{"record_id":"inv-2026-%03d"},"name":"get_record"}}'
            % (attempt, attempt)
        ).encode("ascii")
        offset = (attempt - 1) * 5_000_000
        rows.append({"attempt": attempt, "offset_ns": offset, "started_ns": offset + 10,
                     "case_sha256": digest(body), "elapsed_ns": 20, "outcome": outcome})
    return rows


class IsolatedReplay(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.plan_path = self.root / "RC-10.plan"
        self.capture_path = self.root / "RC-10.capture"
        deployment = {"environment": "lab", "harness_sha256": "1" * 64, "envoy_version": "1.40.2"}
        (self.root / "deployment.json").write_text(json.dumps(deployment))
        (self.root / "baseline.json").write_text('{"kind":"handler"}')
        self.command = [sys.executable, "-I", "-B", assemble.__file__, self.root]
        subprocess.run([*self.command, "--prepare", "a" * 40], capture_output=True, check=True)
        self.plan = json.loads(self.plan_path.read_bytes())
        floor, rules = next(iter(self.plan["bundles"].items()))
        self.report = {
            **self.plan["candidate"], "rig": "isolated-netns", "warmup_ms": 0,
            "harness_sha256": deployment["harness_sha256"], "versions": self.plan["versions"],
            "floor_sha256": floor, "floor_rules": rules, "release_authorized": False,
            "plan_sha256": digest(self.plan_path.read_bytes()),
            "samples": {
                name: {"baseline": samples("ok"),
                       "gateway": samples("ok" if name == "normal" else "denied")}
                for name in ("normal", "exchange", "wal", "revocation")
            },
        }

    def write(self, report):
        (self.root / "report.json").write_text(json.dumps(report))

    def refuse(self, report):
        self.write(report)
        with self.assertRaises(ValueError):
            assemble.assemble(self.root)
        self.assertFalse(self.capture_path.exists())
        self.assertFalse((self.root / "route-latency.json").exists())

    def test_all_arms_replay_the_exact_cases_and_offers_including_queue_delay(self):
        self.assertEqual(self.plan["workload_sha256"],
                         "0483335b6034a030ba0c21e208591817052b6fb92bd3688357240199c5086403")
        self.assertEqual(self.plan["scope"], "fixture")
        self.assertFalse(self.plan["caches_warm"])
        # The second request starts late, after the first finishes.
        rows = self.report["samples"]["normal"]["gateway"]
        rows[0]["elapsed_ns"] = 7_000_000
        rows[1].update(started_ns=7_000_001, elapsed_ns=2_000_100)
        self.write(self.report)
        subprocess.run(self.command, capture_output=True, check=True)
        capture = json.loads(self.capture_path.read_bytes())
        self.assertEqual(capture["scope"], "fixture")
        summary = json.loads((self.root / "route-latency.json").read_bytes())
        compared = route_latency.compare(self.plan, capture, digest(self.plan_path.read_bytes()))
        self.assertEqual(summary, compared | {"capture_sha256": digest(self.capture_path.read_bytes())})
        self.assertIs(summary["release_authorized"], False)
        self.assertEqual(summary["runs"]["normal"]["paired_successes"], 12)
        self.assertEqual(summary["runs"]["exchange"]["gateway"]["denied"], 12)
        self.assertEqual(summary["runs"]["normal"]["gateway"]["p99_ns"], 7_000_000)
        with self.assertRaises(FileExistsError):
            assemble.prepare(self.root, "b" * 40)
        with self.assertRaises(FileExistsError):
            assemble.assemble(self.root)

    def test_refuse_per_arm_offset_or_reused_first_case(self):
        for condition, pair in self.report["samples"].items():
            for arm, rows in pair.items():
                for change in ({"offset_ns": rows[1]["offset_ns"] + 1},
                               {"case_sha256": rows[0]["case_sha256"]}):
                    with self.subTest(condition=condition, arm=arm, change=change):
                        modified = deepcopy(self.report)
                        modified["samples"][condition][arm][1].update(change)
                        self.refuse(modified)

    def test_refuse_missing_pairs_inconsistent_timing_or_incomplete_normal(self):
        for change in ({"started_ns": 0}, {"started_ns": 6_000_000}, {"outcome": "error"}):
            modified = deepcopy(self.report)
            modified["samples"]["normal"]["gateway"][1].update(change)
            self.refuse(modified)
        modified = deepcopy(self.report)
        modified["samples"]["normal"]["baseline"][0]["elapsed_ns"] = 9_000_000
        self.refuse(modified)
        self.report["samples"].pop("wal")
        self.refuse(self.report)

    def test_refuse_changed_conditions_plan_or_authorization(self):
        for change in ({"release_authorized": True}, {"plan_sha256": "0" * 64},
                       {"commit": "b" * 40}, {"harness_sha256": "f" * 64}, {"floor_rules": 0}):
            self.refuse(self.report | change)
        self.plan_path.write_bytes(assemble.encode(self.plan | {"scope": "measured"}))
        self.refuse(self.report | {"plan_sha256": digest(self.plan_path.read_bytes())})

    def test_historical_capture_is_not_matched_evidence(self):
        archive = ROOT / "docs/traceability/envoy-isolated"
        plan = (archive / "RC-10.plan").read_bytes()
        capture = json.loads((archive / "RC-10.capture").read_bytes())
        with self.assertRaisesRegex(ValueError, "workload differs from plan"):
            route_latency.compare(json.loads(plan), capture, digest(plan))


if __name__ == "__main__":
    unittest.main()
