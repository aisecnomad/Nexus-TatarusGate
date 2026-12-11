"""Release observations must be complete, attributable and tied to one build."""

import json
import unittest

import acceptance


class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.candidate = {
            "commit": "1" * 40,
            "deployment_sha256": "2" * 64,
            "environment": "test",
        }
        self.row = {
            "candidate": dict(self.candidate),
            "level": "deployed",
            "conditions": "full route with the dependency unavailable",
            "outcome": "pass",
            "evidence": "https://example.org/runs/1",
        }
        self.matrix = {"candidate": self.candidate, "results": {"RC-1": self.row}}

    def test_repository_matrix_matches_the_contract_and_phase_exits(self):
        report = acceptance.load()
        self.assertEqual(report["claims"]["total"], 10)
        self.assertEqual(len(report["phase_gates"]), 7)
        self.assertEqual(len(report["gates"]), 43)
        for gate in report["gates"]:
            for field in ("owner", "test", "failure", "route"):
                self.assertTrue(gate[field].strip())

    def test_mixed_revisions_and_unattributed_results_fail(self):
        for key in self.candidate:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.row["candidate"] = self.candidate | {key: "other"}
                acceptance.verify_results(self.matrix, {"RC-1"})
        self.row["candidate"] = dict(self.candidate)
        for field in self.row:
            with self.subTest(missing=field), self.assertRaises(ValueError):
                incomplete = {k: v for k, v in self.row.items() if k != field}
                acceptance.verify_results(
                    self.matrix | {"results": {"RC-1": incomplete}}, {"RC-1"}
                )
        with self.assertRaises(ValueError):
            acceptance.verify_results(self.matrix, {"RC-2"})

    def test_only_a_deployed_pass_counts(self):
        for level in acceptance.LEVELS:
            for outcome in ("pass", "fail", "inconclusive"):
                self.row.update(level=level, outcome=outcome)
                shown = acceptance.verify_results(self.matrix, {"RC-1"})
                self.assertEqual(
                    bool(shown),
                    outcome == "pass" and level in {"deployed", "independent"},
                )

    def test_duplicates_and_unsubstantiated_promotion_fail(self):
        with self.assertRaises(ValueError):
            json.loads('{"RC-1":1,"RC-1":2}', object_pairs_hook=acceptance.unique)
        claim = (
            "### RC-1. Test\n- Falsified by: effect\n- State: **Shown on the path.**\n"
        )
        with self.assertRaises(ValueError):
            acceptance.contract(claim + claim)
        matrix = {
            "schema_version": 1,
            "route": "route",
            "claims": {"RC-1": ["owner", "test"]},
            "phases": {"1": ["owner", "route", 45, 45]},
            "candidate": None,
            "results": {},
        }
        gate = {"id": "RMP-045", "phase": "1", "spec_ref": "Phase 1 > Exit gate"}
        with self.assertRaisesRegex(ValueError, "path claims"):
            acceptance.report(matrix, acceptance.contract(claim), [gate], [])
        with self.assertRaisesRegex(ValueError, "roadmap"):
            acceptance.report(matrix, acceptance.contract(claim), [], [])
