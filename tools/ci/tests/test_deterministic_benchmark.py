"""Small synthetic timings exercise only the report contract."""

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
