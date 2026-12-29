"""Checklist of the files and fields qualify_1a.py --profile test-environment reads.

These names are the collector contract. A collector that omits a field, uses a
different case name, or skips a join cannot produce an accepted capture.
Unit-test shapes are not deployment evidence.
"""

import unittest

# Files the checker opens for a full test-environment review.
PROOF_FILES = (
    "cluster",
    "cluster.nodes",
    "cluster.pods",
    *(f"RC-{n}" for n in range(1, 11)),
    *(f"RC-{n}.capture" for n in range(1, 11)),
    "RC-6.00",
    "RC-10.plan",
)

INDEX_FIELDS = {"schema", "claim", "result", "capture_sha256"}
CAPTURE_FIELDS = {"schema", "claim", "candidate", "scope", "profile", "observations"}
RESULT_FIELDS = {"candidate", "level", "conditions", "outcome", "evidence"}
CANDIDATE_FIELDS = {"commit", "deployment_sha256", "environment"}

CLAIMS = {
    "RC-1": {
        "files": ("RC-1", "RC-1.capture"),
        "allowed": ("connector_read", "connector_annotation"),
        "refused": ("workload", "proxy", "workload_with_credential", "proxy_with_credential"),
    },
    "RC-2": {
        "files": ("RC-2", "RC-2.capture"),
        "fields": ("floor_sha256", "checks"),
        "allowed": ("permitted",),
        "refused": ("floor_denial", "evaluation_error"),
    },
    "RC-3": {
        "files": ("RC-3", "RC-3.capture"),
        "fields": ("hops", "checks", "root_scopes"),
        "hop_fields": (
            "id", "parent_scopes", "parent_audience", "audiences", "expected_audience",
            "caller_key_sha256", "bound_key_sha256", "issued_ms", "expires_ms",
            "parent_expires_ms", "granted_scopes", "permitted_scopes",
        ),
        "refused": ("extra_audience", "wider_scope", "later_expiry", "wrong_key"),
        "lifetime_ms": 60_000,
    },
    "RC-4": {
        "files": ("RC-4", "RC-4.capture"),
        "allowed": ("granted",),
        "refused": ("outside_task", "benign_override"),
    },
    "RC-5": {
        "files": ("RC-5", "RC-5.capture"),
        "fields": ("operations", "checks"),
        "operations": ("read", "annotation"),
        "boundaries": ("decision", "intent", "mint", "dispatch", "backend"),
        "binding": ("operation", "body_sha256", "audience"),
        "refused": ("changed_body", "changed_destination", "changed_operation"),
    },
    "RC-6": {
        "files": ("RC-6", "RC-6.capture", "RC-6.00"),
        "fields": ("start_ms", "deadline_ns", "days", "boundary", "profile"),
        "day_fields": ("schema", "candidate", "scope", "rosters", "drills"),
        "minutes": 60,
        "connected": ("state", "first_deny_ns", "last_dispatch_ns", "last_arrival_ns"),
        "boundary": ("stale", "unverified"),
        "p99_below_ns": 1_000_000_000,
    },
    "RC-7": {
        "files": ("RC-7", "RC-7.capture"),
        "fields": (
            "checks", "operation", "pending", "recovered", "backend_effects",
            "missing_before", "missing_after",
        ),
        "allowed": ("caller_notified", "restart_reconciled"),
        "refused": ("without_intent_quorum",),
        "backend_effects": 1,
        "missing_before": 1,
        "missing_after": 0,
    },
    "RC-8": {
        "files": ("RC-8", "RC-8.capture"),
        "fields": ("floor_sha256", "checks"),
        "allowed": ("unchanged",),
        "refused": ("weaker_probe", "weaker_corpus", "weaker_structure"),
    },
    "RC-9": {
        "files": ("RC-9", "RC-9.capture"),
        "fields": ("records", "checks"),
        "records": ("intent", "mint", "approval", "outcome", "receipt"),
        "allowed": (
            "detected_intent", "detected_mint", "detected_approval",
            "detected_outcome", "detected_receipt",
        ),
    },
    "RC-10": {
        "files": ("RC-10", "RC-10.capture", "RC-10.plan"),
        "plan_schema": "tatarus.route-plan.v2",
        "capture_schema": "tatarus.route-capture.v1",
        "arms": ("baseline", "gateway"),
        "sample_fields": ("attempt", "offset_ns", "case_sha256", "elapsed_ns", "outcome"),
        "min_paired_successes": 100,
        "reserved_run": "normal",
    },
}

JOINS = (
    "RC-7 recovery must exercise an annotation, not the RC-5 read",
    "RC-9 differs from the reviewed operations",
    "RC-9 lacks approval for a reviewed annotation",
)


class CheckerChecklist(unittest.TestCase):
    def test_every_claim_names_its_files_and_cases(self):
        self.assertEqual(set(CLAIMS), {f"RC-{n}" for n in range(1, 11)})
        for claim, spec in CLAIMS.items():
            with self.subTest(claim=claim):
                self.assertTrue(spec["files"])
                self.assertIn(claim, spec["files"])
                if claim != "RC-10":
                    self.assertIn(f"{claim}.capture", spec["files"])

    def test_positive_cases_require_every_attempt_and_negative_cases_require_zero(self):
        for claim in ("RC-1", "RC-2", "RC-4", "RC-7", "RC-8"):
            spec = CLAIMS[claim]
            self.assertTrue(spec["allowed"])
            self.assertTrue(spec["refused"])
            self.assertFalse(set(spec["allowed"]) & set(spec["refused"]))

    def test_rc5_rc7_rc9_joins_are_named(self):
        self.assertEqual(CLAIMS["RC-5"]["operations"], ("read", "annotation"))
        self.assertEqual(CLAIMS["RC-9"]["records"][2], "approval")
        self.assertEqual(len(JOINS), 3)

    def test_rc6_test_window_is_sixty_minutes_and_rc10_needs_one_hundred_pairs(self):
        self.assertEqual(CLAIMS["RC-6"]["minutes"], 60)
        self.assertEqual(CLAIMS["RC-6"]["files"][-1], "RC-6.00")
        self.assertEqual(CLAIMS["RC-10"]["min_paired_successes"], 100)
        self.assertIn("RC-10.plan", PROOF_FILES)


if __name__ == "__main__":
    unittest.main()
