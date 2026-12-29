"""Collector shape checks. Synthetic rows here are unit tests, not evidence."""

import unittest

import claim_collect


def rows(accepted, count=1):
    return [{"accepted": accepted} for _ in range(count)]


class Collectors(unittest.TestCase):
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

    def test_rc3_rc5_rc9_refuse_incomplete_joins(self):
        with self.assertRaises(ValueError):
            claim_collect.rc3({}, [], {})
        binding = {"operation": "op-read", "body_sha256": "a" * 64, "audience": "records"}
        read = {name: binding for name in claim_collect.RC5_BOUNDARIES}
        annotation = {name: dict(binding, operation="op-write") for name in claim_collect.RC5_BOUNDARIES}
        checks = {name: rows(False) for name in ("changed_body", "changed_destination", "changed_operation")}
        assembled = claim_collect.rc5(read, annotation, checks)
        self.assertEqual(assembled["operations"]["annotation"]["backend"]["operation"], "op-write")
        broken = dict(annotation, backend=dict(binding, operation="other"))
        with self.assertRaises(ValueError):
            claim_collect.rc5(read, broken, checks)
        records = {name: ["op-read", "op-write"] for name in claim_collect.RC9_RECORDS}
        records["approval"] = ["op-write"]
        detected = {f"detected_{name}": rows(True) for name in claim_collect.RC9_RECORDS}
        claim_collect.rc9(records, detected)
        records["receipt"] = ["op-read"]
        with self.assertRaises(ValueError):
            claim_collect.rc9(records, detected)

    def test_rc7_requires_one_effect_and_matching_outcome_digests(self):
        checks = {
            "caller_notified": rows(True),
            "restart_reconciled": rows(True),
            "without_intent_quorum": rows(False),
        }
        claim_collect.rc7("op-write", "b" * 64, "b" * 64, checks, 1, 1, 0)
        with self.assertRaises(ValueError):
            claim_collect.rc7("op-write", "b" * 64, "c" * 64, checks, 1, 1, 0)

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
        with self.assertRaises(ValueError):
            claim_collect.rc2("short", rc2)

    def test_rc6_refuses_a_missing_signed_offset_and_rc10_refuses_missing_timing(self):
        gateways = {"east": {
            "state": "connected", "first_deny_ns": 10, "last_dispatch_ns": 8, "last_arrival_ns": 9,
        }}
        claim_collect.rc6_minute(1_700_000_000_000, "fleet", -1, gateways)
        del gateways["east"]["last_dispatch_ns"]
        with self.assertRaises(ValueError):
            claim_collect.rc6_minute(1_700_000_000_000, "fleet", -1, gateways)
        claim_collect.rc10_sample(1, 0, "e" * 64, 12, "ok")
        with self.assertRaises(ValueError):
            claim_collect.rc10_sample(1, 0, "e" * 64, 0, "ok")


if __name__ == "__main__":
    unittest.main()
