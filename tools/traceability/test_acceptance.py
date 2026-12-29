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
        self.assertIn(report["profile"], acceptance.profile.PROFILES)
        self.assertEqual(report["claims"]["total"], 10)
        self.assertEqual(len(report["phase_gates"]), 7)
        self.assertEqual(len(report["gates"]), 43)
        for gate in report["gates"]:
            for field in ("owner", "test", "failure", "route"):
                self.assertTrue(gate[field].strip())
        deferred = report["deferred_qualification"]
        self.assertTrue(deferred["decision"].endswith("#issuecomment-7592365448"))
        items = deferred["requirements"]
        self.assertEqual(set(items), {"RMP-112", "RMP-120"})
        self.assertIn("regional failover", items["RMP-112"])
        for activity in ("four consecutive weeks", "game days", "outside red team"):
            self.assertIn(activity, items["RMP-120"])
        ids = [gate["id"] for gate in report["gates"]]
        self.assertEqual(ids.count("RMP-112"), 1)
        self.assertNotIn("RMP-120", ids)

    def test_missing_or_reassigned_deferred_work_is_detected(self):
        failover = {"id": "RMP-112", "phase": "4"}
        misplaced = {"id": "RMP-120", "phase": "4"}
        for rows in ([failover], [failover, misplaced]):
            with self.assertRaisesRegex(ValueError, "deferred qualification"):
                acceptance.deferred_qualification(rows)

    def test_evidence_links_require_stable_https_references(self):
        for link in (
            "https://example.org/runs/1#evidence",
            "https://[::1]:8443/runs/2",
        ):
            self.row["evidence"] = link
            self.assertEqual(acceptance.verify_results(self.matrix, {"RC-1"}), {"RC-1"})
        for link in (
            "http://example.org/run",
            "https://@example.org/run",
            "https://user@example.org/run",
            "https://example.org/run?signature=example",
            "https://example.org/run#access_token=example",
            "https://example.org:bad/run",
            "https://example.org:65536/run",
            "https://exam ple.org/run",
            "https://example.org/\nrun",
            "https://example.org\\other/run",
            "https://example.org%40other/run",
            "https://[invalid/run",
        ):
            with (
                self.subTest(link=link),
                self.assertRaisesRegex(ValueError, "^RC-1 invalid evidence URL$"),
            ):
                self.row["evidence"] = link
                acceptance.verify_results(self.matrix, {"RC-1"})

    def test_invalid_candidate_types_are_rejected_consistently(self):
        for key in self.candidate:
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "candidate"):
                malformed = self.matrix | {"candidate": self.candidate | {key: 1}}
                acceptance.verify_results(malformed, {"RC-1"})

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
            "profile": "production",
            "route": "route",
            "claims": {"RC-1": ["owner", "test"]},
            "phases": {"1": ["owner", "route", 45, 45]},
            "candidate": None,
            "results": {},
        }
        gate = {"id": "RMP-045", "phase": "1", "spec_ref": "Phase 1 > Exit gate"}
        with self.assertRaisesRegex(ValueError, "production claims"):
            acceptance.report(matrix, acceptance.contract(claim), [gate], [])
        with self.assertRaisesRegex(ValueError, "roadmap"):
            acceptance.report(matrix, acceptance.contract(claim), [], [])

    def test_test_environment_passes_never_count_as_deployed_or_close_exit_gates(self):
        claim = "### RC-1. Test\n- Falsified by: effect\n- State: **Shown in a test environment.**\n"
        states = acceptance.contract(claim)
        matrix = {
            "schema_version": 1, "route": "pilot", "profile": "test-environment",
            "claims": {"RC-1": ["owner", "test"]},
            "phases": {"1": ["owner", "route", 45, 45]},
            "candidate": self.candidate, "results": {"RC-1": self.row, "RMP-045": self.row},
        }
        gates = [{"id": "RMP-045", "phase": "1", "spec_ref": "Phase 1 > Exit gate",
                  "verification": "exercise", "statement": "test", "security_critical": True}]
        report = acceptance.report(matrix, states, gates, [])
        self.assertEqual(report["profile"], "test-environment")
        self.assertEqual(report["claims"], {"deployed": 0, "test_environment": 1, "total": 1})
        self.assertEqual(report["phase_gates"]["1"]["observed"], 0)
        self.assertEqual(report["gates"][0]["state"], "Shown in a test environment")
        with self.assertRaisesRegex(ValueError, "claims"):
            acceptance.report(matrix | {"profile": "production"}, states, gates, [])
        with self.assertRaisesRegex(ValueError, "claims"):
            acceptance.report(matrix, {"RC-1": ("Shown on the path", "effect")}, gates, [])
        self.row["outcome"] = "fail"
        with self.assertRaisesRegex(ValueError, "test-environment claims"):
            acceptance.report(matrix, states, gates, [])
        del matrix["profile"]
        for invalid in (matrix, matrix | {"profile": "lab"}):
            with self.assertRaisesRegex(ValueError, "profile"):
                acceptance.report(invalid, states, gates, [])
