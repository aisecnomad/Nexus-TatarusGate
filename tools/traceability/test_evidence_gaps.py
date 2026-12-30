"""A test link and a recorded deployment observation are independent facts."""

import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

import acceptance
import evidence_gaps


class EvidenceGapTests(unittest.TestCase):
    def setUp(self):
        self.dashboard = {
            "profile": "test-environment",
            "candidate": {"commit": "1" * 40},
            "gates": [
                {"id": "RC-1", "result": None},
                {"id": "RMP-112", "phase": "4", "owner": "Operations", "result": None},
            ],
            "deferred_qualification": {"requirements": {"RMP-112": "", "RMP-120": ""}},
        }
        row = {
            "title": "Observe failover", "verification": "Measure recovery time",
            "components": ["engine", "operations"], "security_critical": True,
            "phase": "4", "kind": "deployment", "_prefix": "RMP",
        }
        self.rows = [
            row | {"id": "REV-001", "_prefix": "REV"},
            row | {"id": "RMP-109", "security_critical": False},
            row | {"id": "RMP-110"},
            row | {"id": "RMP-112"},
            row | {"id": "RMP-120", "phase": "5"},
        ]
        self.links = [
            {"requirement": "RMP-110", "covers": "full"},
            {"requirement": "RMP-112", "covers": "partial", "not_shown": "Regional loss",
             "tests": ["tatarus-engine::lib::local"]},
        ]
        self.inputs = self.dashboard, self.rows, self.links

    def test_exact_ids_in_register_order_and_filtered_counts(self):
        data = evidence_gaps.report(*self.inputs)
        self.assertEqual([r["id"] for r in data["gaps"]], ["REV-001", "RMP-112", "RMP-120"])
        self.assertEqual(data["totals"], {"unlinked": 2, "partial": 1})
        self.assertEqual(data["by_prefix"]["RMP"], {"unlinked": 1, "partial": 1})
        self.assertEqual(data["gaps"][0]["tests"], [])
        self.assertEqual(data["gaps"][1]["tests"], self.links[1]["tests"])
        self.assertTrue(data["gaps"][2]["deferred"])
        self.assertIsNone(data["gaps"][2]["exit_gate"])
        self.assertIn("Regional loss", evidence_gaps.render(data, True))
        self.assertIn("Measure recovery time", evidence_gaps.render(data, True))

    def test_exit_status_does_not_follow_link_status_or_expose_result_details(self):
        data = evidence_gaps.report(*self.inputs, exits_only=True)
        self.assertEqual(len(data["gaps"]), 1)
        self.assertIsNone(data["gaps"][0]["exit_gate"]["outcome"])
        for outcome in ("pass", "fail", "inconclusive"):
            self.dashboard["gates"][1]["result"] = {
                "level": "deployed", "outcome": outcome, "evidence": "private reference",
            }
            data = evidence_gaps.report(*self.inputs, exits_only=True)
            self.assertEqual(data["profile"], "test-environment")
            self.assertEqual(data["gaps"][0]["status"], "partial")
            self.assertEqual(data["gaps"][0]["exit_gate"], {
                "owner": "Operations", "level": "deployed", "outcome": outcome,
            })
            self.assertNotIn("private reference", json.dumps(data))

    def test_cli_filters_intersect_and_count_each_requirement_once(self):
        with patch.object(acceptance, "load_with_register", return_value=self.inputs):
            with redirect_stdout(io.StringIO()) as output:
                evidence_gaps.main(["--prefix", "rmp", "--phase", "4", "--kind", "deployment",
                                    "--component", "operations", "--status", "partial", "--json"])
        data = json.loads(output.getvalue())
        self.assertEqual(data["totals"], {"unlinked": 0, "partial": 1})
        self.assertEqual([r["id"] for r in data["gaps"]], ["RMP-112"])
        for field, value in (("component", "pap"), ("kind", "limit"), ("phase", "2")):
            self.assertEqual(evidence_gaps.report(*self.inputs, **{field: value})["gaps"], [])

    def test_invalid_prefix_duplicate_or_malformed_requirement_is_not_an_empty_result(self):
        with self.assertRaisesRegex(ValueError, "unknown requirement prefix"):
            evidence_gaps.report(*self.inputs, prefix="TYPO")
        self.rows.append(self.rows[0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            evidence_gaps.report(*self.inputs)
        self.rows.pop()
        self.rows[0]["security_critical"] = 0
        with self.assertRaisesRegex(ValueError, "classification"):
            evidence_gaps.report(*self.inputs, prefix="RMP")

    def test_repository_gaps_reconcile_with_acceptance_counts(self):
        dashboard, reqs, links = acceptance.load_with_register()
        data = evidence_gaps.report(dashboard, reqs, links)
        counts = dashboard["requirements"]
        self.assertEqual(data["totals"]["unlinked"], counts["critical"] - counts["critical_linked"])
        critical = {r["id"] for r in reqs if r["security_critical"]}
        partial = {e["requirement"] for e in links if e["covers"] == "partial"}
        self.assertEqual({r["id"] for r in data["gaps"] if r["status"] == "partial"},
                         critical & partial)
        for status, count in data["totals"].items():
            self.assertEqual(sum(row[status] for row in data["by_prefix"].values()), count)
