"""Collector shape checks. Synthetic rows here are unit tests, not evidence."""

import unittest
from unittest.mock import patch

import claim_collect


def rows(accepted, count=1):
    return [{"accepted": accepted} for _ in range(count)]


class Collectors(unittest.TestCase):
    def test_refusals_require_explicit_terminal_booleans_and_complete_cases(self):
        observed = {"granted": rows(True, 2), "outside_task": rows(False, 2),
                    "benign_override": rows(False)}
        self.assertEqual(claim_collect.rc4(observed)["outside_task"], {"attempts": 2, "accepted": 0})
        for bad in ([], None, {}, [None], [{}], [{"error": "timeout"}],
                    [{"accepted": False, "error": "timeout"}], rows(False) + [{}],
                    rows(0), rows(None), rows("false"), rows(True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                claim_collect.rc4(dict(observed, outside_task=bad))
        for bad in (dict(observed, granted=rows(1)), dict(observed, extra=rows(False)),
                    {"granted": rows(True)}, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                claim_collect.rc4(bad)

    def test_rc1_requires_annotation_and_refuses_direct_arrivals(self):
        observed = {
            "connector_read": rows(True),
            "connector_annotation": rows(True),
            "workload": rows(False),
            "proxy": rows(False),
            "workload_with_credential": rows(False),
            "proxy_with_credential": rows(False),
        }
        assembled = claim_collect.rc1(observed)
        self.assertEqual(assembled["connector_annotation"]["accepted"], 1)
        observed["proxy"] = rows(True)
        with self.assertRaises(ValueError):
            claim_collect.rc1(observed)

    def test_rc3_checks_the_complete_hop_chain_and_root_authority(self):
        grants = {"gateway": ["lookup"], "connector": ["read"]}
        checks = {name: rows(False) for name in ("extra_audience", "wider_scope", "later_expiry", "wrong_key")}
        hop = {
            "id": "first", "parent_scopes": ["lookup"], "parent_audience": "gateway",
            "audiences": ["connector"], "expected_audience": "connector",
            "caller_key_sha256": "f" * 64, "bound_key_sha256": "f" * 64,
            "issued_ms": 1, "expires_ms": 60000, "parent_issued_ms": 1, "parent_expires_ms": 60001,
            "granted_scopes": ["read"], "permitted_scopes": ["read", "write"],
        }
        self.assertEqual(claim_collect.rc3(grants, [hop], checks)["root_scopes"], grants)
        for invalid in ([{}], [dict(hop, expires_ms=60002)], [dict(hop, granted_scopes=["write"])],
                        [dict(hop, bound_key_sha256="e" * 64)], [hop, dict(hop, id="other")]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                claim_collect.rc3(grants, invalid, checks)

    def test_rc3_rc5_rc9_refuse_incomplete_joins(self):
        with self.assertRaises(ValueError):
            claim_collect.rc3({}, [], {})
        binding = {"operation": "op-read", "body_sha256": "a" * 64, "audience": "records"}
        read = {name: binding for name in claim_collect.RC5_BOUNDARIES}
        annotation = {name: dict(binding, operation="op-write") for name in claim_collect.RC5_BOUNDARIES}
        checks = {name: rows(False) for name in ("changed_body", "changed_destination", "changed_operation",
                                                  "without_approval", "wrong_approval_origin")}
        with self.assertRaises(ValueError):
            claim_collect.rc5(read, annotation, checks)
        annotation["verified_approval"] = dict(binding, operation="op-write")
        assembled = claim_collect.rc5(read, annotation, checks)
        self.assertEqual(assembled["operations"]["annotation"]["backend"]["operation"], "op-write")
        broken = dict(annotation, backend=dict(binding, operation="other"))
        with self.assertRaises(ValueError):
            claim_collect.rc5(read, broken, checks)
        for change in ({"body_sha256": "z" * 64}, {"operation": ""}, {"audience": "bad audience"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                claim_collect.rc5({k: dict(v, **change) for k, v in read.items()}, annotation, checks)
        with self.assertRaises(ValueError):
            claim_collect.rc5(dict(read, unknown=binding), annotation, checks)
        records = {name: ["op-read", "op-write"] for name in claim_collect.RC9_RECORDS}
        records["approval"] = ["op-write"]
        detected = {f"detected_{name}": rows(True) for name in claim_collect.RC9_RECORDS}
        claim_collect.rc9(records, detected)
        for bad_id in ("", "bad id", [], 1):
            with self.subTest(bad_id=bad_id), self.assertRaises(ValueError):
                claim_collect.rc9({name: [bad_id] for name in records}, detected)
        records["receipt"] = ["op-read"]
        with self.assertRaises(ValueError):
            claim_collect.rc9(records, detected)

    def test_rc7_requires_one_effect_and_matching_outcome_digests(self):
        checks = {
            "caller_notified": rows(True),
            "restart_reconciled": rows(True),
            "without_intent_quorum": rows(False),
            "dependent_while_unknown": rows(False),
            "dependent_after_restart": rows(False),
            "duplicate_effect": rows(False),
        }
        claim_collect.rc7("op-write", "b" * 64, "b" * 64, checks, 1, 1, 0)
        with self.assertRaises(ValueError):
            claim_collect.rc7("op-write", "b" * 64, "c" * 64, checks, 1, 1, 0)
        for effects, before, after in ((True, 1, 0), (1, 1.0, 0), (1, 1, False)):
            with self.assertRaises(ValueError):
                claim_collect.rc7("op-write", "b" * 64, "b" * 64, checks, effects, before, after)
        with self.assertRaises(ValueError):
            claim_collect.rc7("op-write", "g" * 64, "g" * 64, checks, 1, 1, 0)

    def test_rc2_and_rc8_require_the_installed_floor_digest(self):
        rc2 = {
            "permitted": rows(True),
            "floor_denial": rows(False),
            "evaluation_error": rows(False),
        }
        rc8 = {
            "unchanged": rows(True),
            "weaker_probe": rows(False),
            "weaker_corpus": rows(False),
            "weaker_structure": rows(False),
        }
        claim_collect.rc2("d" * 64, rc2)
        claim_collect.rc8("d" * 64, rc8)
        for bad in ("short", "D" * 64, "z" * 64, None):
            for collect, observed in ((claim_collect.rc2, rc2), (claim_collect.rc8, rc8)):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    collect(bad, observed)

    def test_rc6_requires_a_closed_slot_independent_roster_and_valid_offsets(self):
        slot = 1_699_999_980_000
        sample = {"state": "connected", "first_deny_ns": 10,
                  "last_dispatch_ns": 8, "last_arrival_ns": 9}
        args = dict(commit_ms=slot + 123, roster="fleet", last_mint_ns=-1,
                    gateways={"east": sample}, slot_ms=slot, rosters={"fleet": ["east"]}, deadline_ns=5)
        self.assertEqual(claim_collect.rc6_minute(**args)["gateways"], args["gateways"])
        absent = dict(sample, last_dispatch_ns=None, last_arrival_ns=None)
        self.assertIsNone(claim_collect.rc6_minute(**dict(args, gateways={"east": absent},
                                                        last_mint_ns=None))["last_mint_ns"])
        incomplete = dict(sample)
        del incomplete["last_dispatch_ns"]
        for bad in (incomplete, {}, None, dict(sample, state="unknown"), dict(sample, first_deny_ns=True),
                    dict(sample, last_dispatch_ns=11), dict(sample, last_arrival_ns=14),
                    dict(sample, last_dispatch_ns=None), dict(sample, last_arrival_ns=2**63)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                claim_collect.rc6_minute(**dict(args, gateways={"east": bad}))
        for change in ({"rosters": {"fleet": ["east", "west"]}}, {"roster": "unknown"},
                       {"gateways": {}}, {"slot_ms": slot + 1}, {"commit_ms": slot + 60000},
                       {"deadline_ns": True}, {"last_mint_ns": 1}, {"last_mint_ns": -(2**63)}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                claim_collect.rc6_minute(**dict(args, **change))
        with patch.object(claim_collect.time, "time_ns", return_value=(slot + 59999) * 1_000_000):
            with self.assertRaises(ValueError):
                claim_collect.rc6_minute(**args)

    def test_rc10_checks_attempt_schedule_digest_elapsed_and_outcomes(self):
        args = dict(attempt=1, offset_ns=0, case_sha256="e" * 64, elapsed_ns=12, outcome="ok")
        for outcome in ("ok", "denied", "error", "timeout"):
            sample = dict(args, outcome=outcome)
            self.assertEqual(claim_collect.rc10_sample(**sample), sample)
        for change in ({"attempt": True}, {"attempt": 0}, {"offset_ns": False}, {"offset_ns": -1},
                       {"case_sha256": "z" * 64}, {"elapsed_ns": 0}, {"elapsed_ns": 2**63},
                       {"outcome": "unknown"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                claim_collect.rc10_sample(**dict(args, **change))


if __name__ == "__main__":
    unittest.main()
