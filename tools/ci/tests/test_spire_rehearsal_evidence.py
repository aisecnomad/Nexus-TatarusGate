"""Replay the exact native CLI rows before accepting a SPIRE rehearsal."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[3] / "examples" / "spire-workload-api" / "rehearse.py"
spec = importlib.util.spec_from_file_location("spire_rehearse", SCRIPT)
rehearse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rehearse)


class DrillEvidence(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.programs = []
        self.pins = {}
        for name in ("tatarusctl", "revocation_fixture"):
            program = Path(directory.name) / name
            program.write_bytes(name.encode())
            program.chmod(0o500)
            self.pins[name] = hashlib.sha256(program.read_bytes()).hexdigest()
            self.programs.append(program)

    def collect(self, change, *, write=True, misreport=False):
        # Only replace the external SPIRE / CLI processes. Exercise the actual
        # file parser, executable pinning, timing and population checks.
        def invoke(args, **options):
            if args[0] != sys.executable:
                return ""
            now = time.time_ns() // 1_000_000
            observations = []
            for i in range(3):
                start = time.monotonic_ns()
                watchers = [{"gateway": f"watcher-{n}", "outcome": "denied",
                             "denied_monotonic_ns": start + n, "latency_ns": n} for n in (1, 2)]
                observations.append({
                    "run": f"{i:032x}", "schema": "tatarusgate-local-mtls-kill-drill-v1",
                    "unix_ms": now, "head": {"sequence": 1, "hash": f"{i:064x}"},
                    "binaries": dict(self.pins), "committed_monotonic_ns": start,
                    "gateways": watchers, "slowest": dict(watchers[-1]),
                })
            change(observations)
            if "--evidence" in args and write:
                self.assertEqual(args[args.index("--binary-sha256") + 1], self.pins["tatarusctl"])
                self.assertEqual(args[args.index("--fixture-sha256") + 1], self.pins["revocation_fixture"])
                path = Path(args[args.index("--evidence") + 1])
                path.write_text("".join(json.dumps(row) + "\n" for row in observations))
                path.chmod(0o600)
            output = []
            for i, row in enumerate(observations, 1):
                counts = dict.fromkeys(("disconnected", "unavailable", "missed", "invalid",
                                        "no_commit_evidence"), 0)
                counts["denied"] = 2 * i
                summary = {"rounds": i, "window_days": 30, "outcomes": counts,
                           "meets_local_target": True, "p99_ns": 1 if misreport and i == 1 else 2}
                output.append(json.dumps({"sample": row, "rolling": summary}))
            return "\n".join(output)

        with patch.object(rehearse, "run", invoke), patch.object(rehearse, "wait_for_identities"):
            return rehearse.rehearse_revocation("server", "agent", "private", "api", "parent",
                                                 *self.programs)

    def test_summary_without_closed_evidence_cannot_pass(self):
        with self.assertRaises(RuntimeError):
            self.collect(lambda rows: None, write=False)

    def test_first_round_summary_must_also_match(self):
        with self.assertRaises(RuntimeError):
            self.collect(lambda rows: None, misreport=True)

    def test_only_exact_population_pins_and_timings_pass(self):
        for change in (
            lambda rows: rows.pop(),
            lambda rows: rows[1].update(head=rows[0]["head"]),
            lambda rows: rows[0]["gateways"][0].update(gateway="other"),
            lambda rows: rows[1]["gateways"][0].update(latency_ns=2),
            lambda rows: rows[1]["gateways"][0].update(outcome="missed"),
            lambda rows: [r["binaries"].update(revocation_fixture="a" * 64) for r in rows],
            lambda rows: [r["binaries"].update(tatarusctl="b" * 64) for r in rows],
            lambda rows: rows[-1].update(error="failed"),
        ):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.collect(change)

    def test_observations_must_belong_to_this_sequential_rehearsal(self):
        def move(row, start):
            row["committed_monotonic_ns"] = start
            for gateway in row["gateways"]:
                gateway["denied_monotonic_ns"] = start + gateway["latency_ns"]
            row["slowest"] = dict(row["gateways"][-1])

        # Each file is internally consistent and agrees with every printed row.
        for name, change in (
            ("old history", lambda rows: rows[0].update(unix_ms=rows[0]["unix_ms"] - 86_400_000)),
            ("old commit", lambda rows: move(rows[0], 1)),
            ("overlap", lambda rows: move(rows[1], rows[0]["committed_monotonic_ns"])),
            ("future denial", lambda rows: move(rows[-1], time.monotonic_ns() + 60_000_000_000)),
        ):
            with self.subTest(name=name), self.assertRaises(RuntimeError):
                self.collect(change)

    def test_publish_only_verified_measurements(self):
        report = self.collect(lambda rows: None)
        self.assertEqual(report["binaries"], self.pins)
        self.assertEqual(report["signed_denials"], 6)
        self.assertEqual(report["p99_ns"], 2)
        self.assertEqual(report["latencies_ns"], [[1, 2], [1, 2], [1, 2]])
        self.assertNotIn("workload", json.dumps(report))
