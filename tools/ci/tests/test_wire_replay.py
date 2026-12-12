"""Gate the disposable proxy replay independently of the two implementations."""

from copy import deepcopy
import importlib.util
from pathlib import Path
import tempfile
import unittest

PATH = Path(__file__).resolve().parents[3] / "examples/fork-benchmark/run.py"
SPEC = importlib.util.spec_from_file_location("fork_replay", PATH)
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


class ReplayTests(unittest.TestCase):
    def setUp(self):
        cases = [{"case": name, "status": status, "backend_calls": int(status == 200)}
                 for name, status in runner.WIRE_CASES.items()]
        self.record = {"schema": "tatarus.authenticated-wire-replay.v1",
                       "phase_2_exit_qualified": False,
                       "agentgateway_fork": cases, "plain_envoy": deepcopy(cases)}

    def test_positive_and_denial_effects_required_on_both_planes(self):
        runner.verify_wire(self.record)
        for plane in ("agentgateway_fork", "plain_envoy"):
            for index, field, value in [(0, "backend_calls", True), (0, "backend_calls", 0),
                                        (1, "backend_calls", 1), (1, "status", 403),
                                        (3, "case", "authorized")]:
                with self.subTest(plane=plane, index=index, field=field):
                    changed = deepcopy(self.record)
                    changed[plane][index][field] = value
                    with self.assertRaises(ValueError):
                        runner.verify_wire(changed)

    def test_identically_incomplete_or_incorrect_reports_do_not_pass(self):
        for plane in ("agentgateway_fork", "plain_envoy"):
            self.record[plane][1]["status"] = 200
        with self.assertRaises(ValueError):
            runner.verify_wire(self.record)
        for plane in ("agentgateway_fork", "plain_envoy"):
            self.record[plane].pop(1)
        with self.assertRaises(ValueError):
            runner.verify_wire(self.record)

    def test_changed_program_never_becomes_executable(self):
        with tempfile.TemporaryDirectory() as td:
            source, snapshot = Path(td) / "candidate", Path(td) / "staged"
            source.write_bytes(b"not the reviewed binary")
            with self.assertRaisesRegex(ValueError, "differs"):
                runner.stage_envoy(source, snapshot)
            self.assertEqual(snapshot.stat().st_mode & 0o111, 0)
