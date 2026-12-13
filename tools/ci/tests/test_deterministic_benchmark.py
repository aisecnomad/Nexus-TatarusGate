"""Check the report contract and independently replay the first archived CI report."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import deterministic_benchmark as bench

SOURCE = {"revision": "a" * 40, "tree": "b" * 40, "lock_sha256": "c" * 64}


def fixture():
    raw = {"checks": [{"id": name, "passed": True} for name in sorted(bench.CHECKS)],
           "latencies_ns": list(range(1000, 0, -1)), "wall_ns": 2_000_000}
    return {"schema": bench.SCHEMA, "release_authorized": False,
            "source": dict(SOURCE), "binary_sha256": "d" * 64, "build": list(bench.BUILD),
            "runtime": {"rustc": "fixture", "cargo": "fixture", "cpu_model": "fixture",
                        "logical_cpus": 1, "arch": "fixture", "kernel": "fixture",
                        "start_utc": "2026-12-13T11:00:00Z"},
            "raw": raw, "summary": bench.summarize(raw)}


class DeterministicBenchmarkTests(unittest.TestCase):
    def test_archived_run_matches_workflow_digest_and_recorded_tree(self):
        source = {
            "revision": "cb601e92aadbc62badf594e58bd11b56a82fca97",
            "tree": "6734bed78f0f145529918b563c96f7faa54d8919",
            "lock_sha256": "4cc5cfb1af444a39d4cfa6afb3df9beaae2023ab3840f898e2d1e25e5b348827",
        }
        path = bench.ROOT / "docs/benchmark-results" / f"engine-{source['revision']}.json"
        report, _ = bench.read_measurement(
            path, "993f401d014ddaac430d2e992b60dc9118e60fcd3de1809ed52d4272131ad603"
        )
        self.assertEqual(bench.validate(report, source)["p99_ns"], 266932)

    def test_measured_crates_and_build_inputs_trigger_both_events(self):
        workflow = (bench.ROOT / ".github/workflows/engine-benchmark.yml").read_text()
        events = workflow.split("    paths:\n")
        self.assertEqual(len(events), 3)
        for event in events[1:]:
            paths = set(event.partition("\n  push:")[0].partition("\n\n")[0].splitlines())
            for pattern in ("crates/**", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo/**"):
                self.assertIn(f"      - '{pattern}'", paths)

    def test_nearest_ranks_preserve_order_and_throughput_includes_settlement(self):
        report = fixture()
        self.assertEqual(bench.validate(report, SOURCE),
                         {"checks_passed": 11, "calls": 1000, "p50_ns": 500,
                          "p95_ns": 950, "p99_ns": 990, "max_ns": 1000,
                          "ops_per_second": 500_000})
        self.assertEqual(report["raw"]["latencies_ns"], list(range(1000, 0, -1)))

    def test_no_incomplete_or_inconsistent_evidence(self):
        good = fixture()
        for path, value in (
            (("release_authorized",), True), (("source", "tree"), "e" * 40),
            (("runtime", "logical_cpus"), True), (("binary_sha256",), "abcd"),
            (("build",), ["cargo", "build"]), (("summary", "p99_ns"), 990.0),
            (("summary", "ops_per_second"), 499_999), (("raw", "wall_ns"), 499_999),
            (("raw", "latencies_ns"), [1] * 999), (("raw", "latencies_ns", 0), False),
            (("raw", "latencies_ns", 0), -10), (("raw", "latencies_ns", 0), 1.0),
            (("raw", "checks", 0, "passed"), False), (("raw", "checks", 0, "passed"), 1),
            (("raw", "checks", 0, "id"), "BM-02"),
        ):
            with self.subTest(path=path, value=str(value)[:24]), self.assertRaises(ValueError):
                report = deepcopy(good)
                row = report
                for key in path[:-1]:
                    row = row[key]
                row[path[-1]] = value
                bench.validate(report, SOURCE)

    def test_verified_bytes_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            bench, "source", return_value=SOURCE
        ), redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()):
            path = Path(temporary) / "run.json"
            sha = bench.save(fixture(), path)
            args = ["verify", str(path), "--revision", SOURCE["revision"], "--sha256", sha]
            self.assertEqual(bench.main(args), 0)
            self.assertEqual(json.loads(output.getvalue())["sha256"], sha)
            with self.assertRaises(FileExistsError):
                bench.save({}, path)
            path.write_bytes(path.read_bytes() + b" ")
            self.assertEqual(bench.main(args), 1)
            path.write_bytes(b'{"schema":"test","schema":"duplicate"}')
            args[-1] = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(bench.main(args), 1)

    def test_real_git_source_must_be_clean_and_at_expected_revision(self):
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            bench, "ROOT", Path(temporary)
        ):
            def git(*args):
                return subprocess.check_output(("git", *args), cwd=temporary, text=True).strip()
            git("init", "-q", "-b", "main")
            lock = Path(temporary) / "Cargo.lock"
            lock.write_bytes(b"fixture")
            git("add", "Cargo.lock")
            git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                "commit", "--no-gpg-sign", "-qm", "fixture")
            head = git("rev-parse", "HEAD")
            self.assertEqual(bench.source(head)["tree"], git("rev-parse", "HEAD^{tree}"))
            with self.assertRaisesRegex(ValueError, "commit"):
                bench.source("0" * 40)
            lock.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "clean"):
                bench.source(head)

    def test_changed_binary_prevents_report(self):
        with mock.patch.object(bench, "source", return_value=SOURCE), \
                mock.patch.object(bench.subprocess, "run"), \
                mock.patch.object(bench, "runtime", return_value=fixture()["runtime"]), \
                mock.patch.object(bench, "command", return_value=json.dumps(fixture()["raw"])), \
                mock.patch.object(bench, "digest", side_effect=("a" * 64, "f" * 64)):
            with self.assertRaisesRegex(ValueError, "changed"):
                bench.capture(SOURCE["revision"])


if __name__ == "__main__":
    unittest.main()
