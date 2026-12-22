"""Offline checks for the local-scanner benchmark runner. No downloaded corpora."""

from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_scanner_benchmark as bench


PIN = {
    "model_id": "local-deterministic-scanners-only",
    "version": "2.0.0",
    "tokenizer_id": "norm-v2",
    "uncertain_low_bps": 5000,
    "block_threshold_bps": 8000,
    "scope": "local-deterministic-scanners-only",
    "auditor": "none",
}


def harness_row(case_id, detected, **extra):
    row = {
        "case_id": case_id,
        "ok": True,
        "zone": 3,
        "raw_bytes": len("unused"),
        "windows_total": 1,
        "action": "block" if detected else "pass",
        "findings": [{"category": "injected_instruction",
                      "detector_id": "local:injection-override-v1"}] if detected else [],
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
                    results.append(harness_row(case_id, detected, zone=zone))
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
            results.append(harness_row(case_id, label == "yes" and index == 0))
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
        for entry in (attack, summary["tables"]["pooled"], summary["tables"]["by_suite"]["code"],
                      summary["tables"]["by_length"]["lt_2048"]):
            for metric in ("case_tpr", "case_fnr"):
                self.assertEqual(set(entry[metric]), {"numerator", "denominator", "rate"})
            self.assertIn("interval95", entry["tpr"])

    def test_invalid_harness_response_is_refused_before_scoring(self):
        cases = [{"case_id": "x", "zone": 3, "content": "é"}]
        valid = harness_row("x", True, raw_bytes=2)
        bench.validated_results(cases, [valid])
        for field, value in (("ok", 1), ("zone", 2), ("raw_bytes", 1), ("action", "pass"),
                             ("latency_ns", -1), ("windows_total", 0), ("injection_detected", "false"),
                             ("scanner_restricted", 1), ("matched_rules", []), ("findings", [])):
            with self.subTest(field=field), self.assertRaises(bench.BenchmarkError):
                bench.validated_results(cases, [{**valid, field: value}])

    def test_nonzero_harness_exit_cannot_be_scored(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.subprocess, "run") as run:
            run.return_value = bench.subprocess.CompletedProcess([], 1, stderr="failed")
            with self.assertRaisesRegex(bench.BenchmarkError, "harness exited 1"):
                bench.run_harness(Path("test-harness"), [], Path(tmp) / "out.jsonl")

    def test_historical_harness_cannot_be_scored_as_current_rules(self):
        old = {**PIN, "version": "1.0.0", "tokenizer_id": "norm-v1"}
        with self.assertRaises(bench.BenchmarkError):
            bench.validate_harness_settings([harness_row("old", False, detector_pin=old)])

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
    def test_inventories_match_retained_evidence_and_reject_drift(self):
        evidence = bench.ROOT / "docs/benchmark-results" / (
            "local-scanners-85ef34da968643f93914c1fbbafc8936ca708db0-manifest.json"
        )
        self.assertEqual(bench.sha256_file(evidence),
                         "cb51e624861c94ddee7bc6f79dec6968b2388a4a2bd08cbaf3d472034c4969b3")
        record = json.loads(evidence.read_bytes())["download"]
        bench.validate_record(record)
        for dataset, key, value in (
            ("notinject", "files", {}),
            ("browsesafe", "files", {**bench.BROWSESAFE_FILES, "test.parquet": "0" * 64}),
            ("browsesafe", "download_header_revision", "wrong"),
            ("longpibench_data", "checksums_sha256", "0" * 64),
            ("longpibench_data", "files_verified", 0),
        ):
            altered = deepcopy(record)
            altered[dataset][key] = value
            with self.subTest(dataset=dataset, key=key), self.assertRaises(bench.BenchmarkError):
                bench.validate_record(altered)

    def test_download_checks_revision_and_digest(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(bench.urllib.request, "urlopen") as open_url:
            for i, (revision, content) in enumerate((("pin", b"ok"), ("other", b"ok"), ("pin", b"bad"))):
                response = io.BytesIO(content)
                response.headers = {"X-Repo-Commit": revision}
                open_url.return_value = response
                args = (Path(tmp) / str(i), "test", "pin", {"data": bench.sha256_bytes(b"ok")})
                if i == 0:
                    self.assertEqual(bench.download_inventory(*args), "pin")
                else:
                    with self.assertRaises(bench.BenchmarkError):
                        bench.download_inventory(*args)

    def test_cached_files_cannot_redirect_reads(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "original").write_bytes(b"ok")
            (root / "alias").symlink_to("original")
            self.assertEqual(bench.cached_file(root, Path("original")), root / "original")
            with self.assertRaises(bench.BenchmarkError):
                bench.cached_file(root, Path("alias"))

    def test_existing_cache_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            original = cache / "injecguard"
            original.mkdir()
            (original / "keep").write_bytes(b"original")
            with self.assertRaises(FileExistsError):
                bench.download_all(cache)
            self.assertEqual((original / "keep").read_bytes(), b"original")

    def test_longpi_list_must_be_pinned_safe_and_unique(self):
        with tempfile.TemporaryDirectory() as tmp:
            checksums = Path(tmp) / "checksums.sha256"
            digest = "1" * 64
            checksums.write_bytes(b"untrusted")
            with self.assertRaisesRegex(bench.BenchmarkError, "checksum list changed"):
                bench.longpi_inventory(checksums)
            for name in ("../data", "/data", "data/../file", "data\\file", "./one"):
                checksums.write_text(f"{digest}  one\n{digest}  {name}\n", encoding="utf-8")
                with self.subTest(name=name), mock.patch.multiple(
                    bench, LONGPI_CHECKSUMS_SHA256=bench.sha256_file(checksums), LONGPI_FILE_COUNT=2,
                ), self.assertRaises(bench.BenchmarkError):
                    bench.longpi_inventory(checksums)
            checksums.write_text(f"{digest}  one\n", encoding="utf-8")
            with mock.patch.object(bench, "LONGPI_CHECKSUMS_SHA256", bench.sha256_file(checksums)):
                with self.assertRaisesRegex(bench.BenchmarkError, "inventory size"):
                    bench.longpi_inventory(checksums)
                with mock.patch.object(bench, "LONGPI_FILE_COUNT", 1):
                    self.assertEqual(bench.longpi_inventory(checksums), {"one": digest})

    def test_stale_cached_revision_is_refused(self):
        with self.assertRaises(bench.BenchmarkError):
            bench.verify_cached_download(Path("/tmp/missing-cache"), {
                "notinject": {"dataset": bench.NOTINJECT_REPO, "dataset_revision": "0" * 40},
            })


class ManifestContractTests(unittest.TestCase):
    def test_binary_provenance(self):
        args = SimpleNamespace(harness="prebuilt", dirty=False, revision="1" * 40,
                               harness_sha256="2" * 64, started_utc="2026-01-01T00:00:00Z")
        with mock.patch.object(bench, "hardware_info", return_value={}):
            supplied = bench.build_manifest(args, {}, {}, [])
            self.assertEqual(supplied["adapter_commit"], args.revision)
            self.assertEqual(supplied["harness_sha256"], args.harness_sha256)
            self.assertIsNone(supplied["tatarusgate_commit"])
            args.harness = None
            built = bench.build_manifest(args, {}, {}, [])
            self.assertEqual(built["tatarusgate_commit"], args.revision)
            args.dirty = True
            dirty = bench.build_manifest(args, {}, {}, [])
            self.assertIsNone(dirty["adapter_commit"])
            self.assertIsNone(dirty["tatarusgate_commit"])

    def test_detector_pins_are_local_scanners_only(self):
        self.assertEqual(bench.DETECTOR_PINS["scope"], "local-deterministic-scanners-only")
        self.assertEqual(bench.DETECTOR_PINS["auditor"], "none")
        self.assertEqual(bench.SCHEMA, "tatarus.benchmark-run.v1")
        self.assertEqual(bench.LONGPI_CODE_COMMIT, "c7b80114ae56f65fb8019ec82afdb3df91e4ed65")


if __name__ == "__main__":
    unittest.main()
