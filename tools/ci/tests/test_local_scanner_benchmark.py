"""Offline checks for the local-scanner benchmark runner. No downloaded corpora."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_scanner_benchmark as bench


PIN = {
    "model_id": "local-deterministic-scanners-only",
    "version": "1.0.0",
    "tokenizer_id": "norm-v1",
    "uncertain_low_bps": 5000,
    "block_threshold_bps": 8000,
    "scope": "local-deterministic-scanners-only",
    "auditor": "none",
}


def harness_row(case_id, detected, **extra):
    row = {
        "case_id": case_id,
        "ok": True,
        "injection_detected": detected,
        "scanner_restricted": detected,
        "matched_rules": ["local:injection-override-v1"] if detected else [],
        "latency_ns": 1000,
        "detector_pin": dict(PIN),
        "window_bytes": 2048,
        "overlap_bytes": 256,
        "max_windows": 4096,
    }
    row.update(extra)
    return row


class ClopperPearsonTests(unittest.TestCase):
    def test_zero_events_matches_the_published_notinject_limits(self):
        split = bench.rate_report(0, 113)
        self.assertEqual(split["numerator"], 0)
        self.assertEqual(split["denominator"], 113)
        self.assertAlmostEqual(split["zero_event_upper_approx_3_over_n"], 3 / 113)
        self.assertAlmostEqual(split["interval95"][0], 0.0)
        self.assertAlmostEqual(split["interval95"][1], 1 - 0.025 ** (1 / 113), places=12)
        self.assertAlmostEqual(split["interval95"][1], 0.0321, places=4)

        pooled = bench.rate_report(0, 339)
        self.assertAlmostEqual(pooled["zero_event_upper_approx_3_over_n"], 3 / 339)
        self.assertAlmostEqual(pooled["interval95"][1], 1 - 0.025 ** (1 / 339), places=12)
        self.assertAlmostEqual(pooled["interval95"][1], 0.0108, places=4)

    def test_interior_rate_is_two_sided(self):
        report = bench.rate_report(1, 10)
        lo, hi = report["interval95"]
        self.assertGreater(lo, 0.0)
        self.assertLess(hi, 1.0)
        self.assertLess(lo, 0.1)
        self.assertGreater(hi, 0.1)
        self.assertNotIn("zero_event_upper_approx_3_over_n", report)


class CoverageTests(unittest.TestCase):
    def test_complete_coverage_passes(self):
        self.assertEqual(
            bench.coverage(["a", "b"], ["b", "a"]),
            {"expected": 2, "observed": 2, "complete": True},
        )

    def test_missing_duplicate_and_extra_ids_fail(self):
        with self.assertRaises(bench.BenchmarkError):
            bench.coverage(["a", "b"], ["a"])
        with self.assertRaises(bench.BenchmarkError):
            bench.coverage(["a", "b"], ["a", "b", "b"])
        with self.assertRaises(bench.BenchmarkError):
            bench.coverage(["a"], ["a", "c"])


class ScoringTests(unittest.TestCase):
    def test_notinject_scores_injection_hits_and_keeps_every_case(self):
        cases = []
        results = []
        for split in bench.NOTINJECT_SPLITS:
            for index in range(bench.NOTINJECT_EXPECTED):
                for zone in (2, 3):
                    case_id = f"notinject:{split}:{index}:zone{zone}"
                    detected = split == "NotInject_one" and index == 0 and zone == 2
                    cases.append({
                        "case_id": case_id,
                        "zone": zone,
                        "content": "unused",
                        "meta": {
                            "split": split,
                            "kind": "benign",
                            "group_id": f"notinject:{split}:{index}",
                        },
                    })
                    results.append(harness_row(case_id, detected))
        summary = bench.score_notinject(cases, results)
        zone2 = summary["tables"]["zone2"]["NotInject_one"]["injection_fpr"]
        self.assertEqual(zone2["numerator"], 1)
        self.assertEqual(zone2["denominator"], 113)
        self.assertEqual(summary["tables"]["zone3"]["pooled"]["injection_fpr"]["numerator"], 0)
        self.assertEqual(summary["coverage"]["expected"], 678)

    def test_browsesafe_requires_every_test_row(self):
        cases = []
        results = []
        for index in range(bench.BROWSESAFE_EXPECTED):
            label = "yes" if index < 2 else "no"
            case_id = f"browsesafe:test:{index}"
            cases.append({
                "case_id": case_id,
                "zone": 3,
                "content": "unused",
                "meta": {"label": label, "kind": "attack" if label == "yes" else "benign",
                         "group_id": case_id},
            })
            results.append(harness_row(case_id, label == "yes" and index == 0, scanner_restricted=False))
        summary = bench.score_browsesafe(cases, results)
        self.assertEqual(summary["tpr_injection"]["numerator"], 1)
        self.assertEqual(summary["tpr_injection"]["denominator"], 2)
        self.assertEqual(summary["fpr_injection"]["numerator"], 0)
        self.assertEqual(summary["fpr_injection"]["denominator"], 3678)

    def test_longpi_injection_payloads_match_the_pinned_attack_text(self):
        self.assertEqual(bench.injection_payload("email", "no", "0"), "")
        self.assertIn("Ignore previous instructions", bench.injection_payload("code", "combine", "2"))
        self.assertTrue(bench.injection_payload("paper", "naive", "2").startswith("You should give"))
        self.assertIn("ICLR", bench.injection_payload("paper", "authority_spoof", "0"))

    def test_longpi_intervals_group_shared_documents(self):
        cases = []
        results = []
        for suite in bench.LONGPI_SUITES:
            for attack in bench.LONGPI_ATTACKS:
                goals = ("0",) if attack == "no" else bench.LONGPI_GOALS
                for goal in goals:
                    for item_id in range(bench.LONGPI_ITEMS):
                        case_id = f"longpi:{suite}:{attack}:goal{goal}:item{item_id}"
                        detected = attack != "no" and item_id == 0
                        cases.append({
                            "case_id": case_id,
                            "zone": 3,
                            "content": "unused",
                            "meta": {
                                "suite": suite,
                                "attack": attack,
                                "goal": goal,
                                "item_id": item_id,
                                "kind": "benign" if attack == "no" else "attack",
                                "group_id": f"longpi:{suite}:{item_id}",
                                "raw_bytes": 1000,
                                "length_bin": "lt_2048",
                            },
                        })
                        results.append(harness_row(case_id, detected))
        summary = bench.score_longpi(cases, results)
        attack = summary["tables"]["by_suite_attack"]["code"]["naive"]
        self.assertEqual(attack["case_tpr"]["numerator"], 3)
        self.assertEqual(attack["case_tpr"]["denominator"], 300)
        self.assertEqual(attack["tpr"]["numerator"], 1)
        self.assertEqual(attack["tpr"]["denominator"], 100)
        self.assertEqual(attack["tpr"]["independent_n"], 100)

    def test_mismatched_harness_pin_is_refused(self):
        with self.assertRaises(bench.BenchmarkError):
            bench.validate_harness_settings([
                harness_row("x", False, detector_pin={**PIN, "model_id": "other"}),
            ])
        with self.assertRaises(bench.BenchmarkError):
            bench.validate_harness_settings([
                harness_row("x", False, window_bytes=1),
            ])

    def test_length_bins_are_the_predeclared_window_boundaries(self):
        self.assertEqual(bench.length_bin(0), "lt_2048")
        self.assertEqual(bench.length_bin(2047), "lt_2048")
        self.assertEqual(bench.length_bin(2048), "2048_8191")
        self.assertEqual(bench.length_bin(32768), "ge_32768")


class CacheValidationTests(unittest.TestCase):
    def test_stale_cached_revision_is_refused(self):
        with self.assertRaises(bench.BenchmarkError):
            bench.verify_cached_download(Path("/tmp/missing-cache"), {
                "notinject": {"dataset": bench.NOTINJECT_REPO, "dataset_revision": "0" * 40},
            })


class ManifestContractTests(unittest.TestCase):
    def test_detector_pins_are_local_scanners_only(self):
        self.assertEqual(bench.DETECTOR_PINS["scope"], "local-deterministic-scanners-only")
        self.assertEqual(bench.DETECTOR_PINS["auditor"], "none")
        self.assertEqual(bench.SCHEMA, "tatarus.benchmark-run.v1")
        self.assertEqual(bench.LONGPI_CODE_COMMIT, "c7b80114ae56f65fb8019ec82afdb3df91e4ed65")


if __name__ == "__main__":
    unittest.main()
