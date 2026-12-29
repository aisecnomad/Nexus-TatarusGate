"""Regression tests for the Docker rehearsal and its local measurements."""

import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import isolated_pilot as pilot


class IsolatedPilot(unittest.TestCase):
    def setUp(self):
        self.log = [f"test {case} ... ok" for case in pilot.CASES]
        self.report = {
            "schema": "tatarus.loopback-read-timing.v1", "scope": "loopback",
            "release_authorized": False, "concurrency": 1, "debug_assertions": True,
        }
        for key, status in (("healthy", 200), ("inventory_unavailable", 503)):
            self.report[key] = {
                "http_status": status, "samples_ns": list(range(100, 0, -1)),
                "p50_ns": 50, "p95_ns": 95, "p99_ns": 99, "max_ns": 100,
            }

    def output(self):
        return "\n".join([*self.log, json.dumps(self.report)]) + "\n"

    def test_one_cargo_integration_test_executable(self):
        artifact = {"reason": "compiler-artifact", "executable": "/run/token_exchange",
                    "target": {"kind": ["test"], "name": "token_exchange"}}
        self.assertEqual(pilot.executable([{"reason": "build-finished"}, artifact]),
                         Path("/run/token_exchange"))
        for messages in ([], [artifact, artifact], [dict(artifact, executable=None)]):
            with self.assertRaises(ValueError):
                pilot.executable(messages)

    def test_both_paths_and_measurement_must_run_exactly_once(self):
        for mutation in ("ignored", "omitted", "duplicate"):
            before = self.log[:]
            line = self.log.pop()
            if mutation == "ignored":
                self.log.append(line.replace("... ok", "... ignored"))
            if mutation == "duplicate":
                self.log.extend([line, line])
            with self.assertRaises(ValueError):
                pilot.validate(self.output())
            self.log = before

    def test_partial_or_mislabelled_timings_are_rejected(self):
        for key, value in (("samples_ns", [1] * 99), ("max_ns", 99), ("http_status", 200),
                           ("samples_ns", [True] * 100), ("p99_ns", 98), ("http_status", 503.0)):
            with self.subTest(key=key), mock.patch.dict(self.report["inventory_unavailable"], {key: value}):
                with self.assertRaises(ValueError):
                    pilot.validate(self.output())
        self.report["release_authorized"] = True
        with self.assertRaises(ValueError):
            pilot.validate(self.output())

    @mock.patch.object(pilot.subprocess, "run")
    def test_isolation_and_container_failure(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, self.output())
        self.assertEqual(pilot.run(Path("/private/binaries")), self.report)
        args = run.call_args.args[0]
        self.assertEqual(args.count("--mount"), 1)
        for option in ("--network=none", "--read-only", "--cap-drop=ALL", "--user=65532:65532",
                       "--security-opt=no-new-privileges", pilot.DEVCONTAINER_IMAGE,
                       "type=bind,source=/private/binaries,target=/pilot,readonly"):
            self.assertIn(option, args)
        run.return_value = subprocess.CompletedProcess([], 1, "")
        with self.assertRaises(subprocess.CalledProcessError):
            pilot.run(Path("/private/binaries"))


if __name__ == "__main__":
    unittest.main()
