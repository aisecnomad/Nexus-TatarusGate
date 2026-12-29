"""Exercise the offline single-host validator with synthetic observations only."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import local_1a as local
import test_isolated_pilot
import test_local_revocation as drill


def deployment():
    pins = ("trust_root", "wal_access", "signed_policy", "registry", "envoy_config", "fixture")
    digests = {f"{name}_sha256": f"{i:064x}" for i, name in enumerate(pins, 1)}
    return {
        **digests, "roots_checked": 203,
        "wal": {"replicas": 3, "quorum": 2, "verified_reads": 100, "exchange_mints": 100,
                "root_mints": 203, "uncommitted_intents": 1, "not_sent": 0,
                "records_per_replica": [504, 503, 503], "access_sha256": digests["wal_access_sha256"]},
        "roles": local.local_read.ROLES.copy(), "backend_denials": [401, 401],
        "ungranted_write": {"http_status": 403, "reason": "tool_unavailable", "stage": "gate4"},
        "wal_quorum_loss": {"http_status": 503, "reason": "record_unavailable", "stage": "gate7"},
        "runs": {
            "healthy": {"http_status": 200, "route_ns": [100] * 98 + [110, 1000],
                        "backend_ns": [60] * 98 + [100, 1]},
            "connector_offline": {"http_status": 503, "route_ns": [90] * 100, "backend_ns": [60] * 100,
                                  "refusal": {"reason": "dependency_unavailable", "stage": "gate4"}},
        },
    }


def harness(names):
    return ("".join(f"test {name} ... ok\n" for name in names)
            + f"\ntest result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; "
              "0 filtered out; finished in 0.00s\n")


class LocalQualification(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(local, "candidate_pins", return_value=("e" * 40, "d" * 64)))
        pilot = test_isolated_pilot.IsolatedPilot()
        pilot.setUp()
        pins = {name: f"{i:064x}" for i, name in enumerate(local.package_candidate.candidate.BINARIES, 1)}
        pins["tatarusctl"] = drill.PIN
        self.build = {"build": {"commit": drill.COMMIT, "sha256": pins}}
        groups = local.test_groups()
        self.report = {
            "schema": local.SCHEMA, "profile": "single-host", "release_authorized": False,
            "commit": drill.COMMIT, "tree": "e" * 40, "binaries_sha256": pins.copy(),
            "envoy_sha256": local.isolated_pilot.ENVOY_DIGEST, "collector_sha256": local.collector_digest(),
            "floor_sha256": "d" * 64, "host": {"platform": "Linux-x86_64", "logical_cpus": 2},
            "started_utc": "1970-01-01T00:00:00Z", "finished_utc": "1970-01-01T00:01:42Z",
            "deployment": deployment(), "revocation": drill.report(),
            "tests": {"manifest_sha256": local.evidence.manifest_digest(groups),
                      "binaries_sha256": {f"{pkg}::{target}": drill.PIN for pkg, target in groups},
                      "outputs": {f"{pkg}::{target}": harness(names) for (pkg, target), names in groups.items()},
                      "by_claim": {claim: list(names) for claim, names in local.CASES.items()},
                      "pilot": pilot.report},
        }
        self.report["summary"] = local.summary(self.report)

    def test_ten_local_claims_count_shared_tests_once_and_preserve_pairs(self):
        local.validate(self.report, self.build)
        result = self.report["summary"]
        self.assertEqual((result["qualified"], result["total"]), (10, 10))
        self.assertEqual(set(result["claims"]), {f"RC-{i}" for i in range(1, 11)})
        self.assertTrue(all(row["outcome"] == "pass" for row in result["claims"].values()))
        names = [name for tests in local.CASES.values() for name in tests]
        self.assertEqual(result["unique_tests"], len(set(names)))
        self.assertGreater(names.count(local.RECOVERY), 1)
        self.assertEqual(result["revocation"]["denials"], 100)
        self.assertEqual(result["route"]["healthy"], {
            "pairs": 100, "http_status": 200, "route_p99_ns": 110, "backend_p99_ns": 60,
            "paired_delta_p99_ns": 40,
        })
        self.assertNotIn("paired_delta_p99_ns", result["route"]["connector_offline"])

    def test_local_passes_are_ineligible_for_the_release_dashboard(self):
        matrix = {"candidate": {"commit": drill.COMMIT, "environment": "test", "deployment_sha256": drill.PIN},
                  "results": self.report["summary"]["claims"]}
        with self.assertRaisesRegex(ValueError, "evidence"):
            local.acceptance.verify_results(matrix, set(local.acceptance.RELEASE_1A))

    def test_nearest_rank_inclusive_five_second_limit_for_both_conditions(self):
        for condition in ("healthy", "connector_offline"):
            with self.subTest(condition=condition):
                data = deployment()
                route = data["runs"][condition]["route_ns"]
                route[-2:] = [5_000_000_000, 5_000_000_001]
                self.assertEqual(local.route_summary(data)[condition]["route_p99_ns"], 5_000_000_000)
                route[-2] += 1
                with self.assertRaisesRegex(ValueError, "over budget"):
                    local.route_summary(data)

    def test_original_harness_output_must_confirm_every_named_case_once(self):
        outputs = self.report["tests"]["outputs"]
        target = local.engineering.EXCHANGE.removesuffix("::")
        log = outputs[target]
        case = f"test {local.RECOVERY.removeprefix(local.engineering.EXCHANGE)} ... ok\n"
        self.assertIn(case, log)
        for replacement in ("", case * 2, case.replace("ok", "ignored")):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                outputs[target] = log.replace(case, replacement)
                local.summary(self.report)

    def test_missing_or_malformed_measurements_cannot_generate_a_summary(self):
        for edit in (
            lambda r: r["tests"]["by_claim"]["RC-7"].remove(local.RECOVERY),
            lambda r: r["tests"]["by_claim"]["RC-9"].append(local.RECOVERY),
            lambda r: r["tests"]["binaries_sha256"].popitem(),
            lambda r: r["tests"].update(manifest_sha256="0" * 64),
            lambda r: r["tests"]["pilot"]["inventory_unavailable"]["samples_ns"].pop(),
            lambda r: r["tests"]["pilot"].update(concurrency=True),
            lambda r: r["deployment"]["roles"].pop("backend"),
            lambda r: r["deployment"].update(backend_denials=[401, 200]),
            lambda r: r["deployment"].update(backend_denials=[401.0, 401]),
            lambda r: r["deployment"]["wal"].update(access_sha256="0" * 64),
            lambda r: r["deployment"]["wal"].update(verified_reads=99),
            lambda r: r["deployment"]["wal"]["records_per_replica"].pop(),
            lambda r: r["deployment"]["wal"].update(records_per_replica=[503, 502, 1]),
            lambda r: r["deployment"]["wal"].update(records_per_replica=[503, 504, 503]),
            lambda r: r["deployment"]["wal"].update(uncommitted_intents=0, not_sent=1),
            lambda r: r["deployment"].update(roots_checked=202),
            lambda r: r["deployment"]["wal_quorum_loss"].update(stage="gate4"),
            lambda r: r["deployment"]["runs"]["connector_offline"].update(http_status=200),
            lambda r: r["deployment"]["runs"]["connector_offline"].pop("refusal"),
            lambda r: r["deployment"]["runs"]["healthy"].update(http_status=200.0),
            lambda r: r["deployment"]["runs"]["healthy"]["backend_ns"].pop(),
            lambda r: r["deployment"]["runs"]["healthy"].update(route_ns=[True] * 100),
            lambda r: r["revocation"]["samples"].pop(),
        ):
            data = deepcopy(self.report)
            edit(data)
            with self.subTest(line=edit.__code__.co_firstlineno), self.assertRaises(ValueError):
                local.summary(data)

    def test_scope_commit_measurement_window_and_summary_are_bound(self):
        with patch.dict(self.build["build"], commit="1" * 40), self.assertRaises(ValueError):
            local.validate(self.report, self.build)
        for change in ({"profile": "deployed"}, {"release_authorized": True}, {"commit": "0" * 40},
                       {"binaries_sha256": {}}, {"envoy_sha256": "0" * 64},
                       {"tree": "0" * 40}, {"floor_sha256": "0" * 64}, {"collector_sha256": "0" * 64},
                       {"finished_utc": "1970-01-01T00:01:41Z"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                local.validate(self.report | change, self.build)
        self.report["summary"]["revocation"]["restart_recovery"] = 1
        with self.assertRaisesRegex(ValueError, "summary"):
            local.validate(self.report, self.build)


if __name__ == "__main__":
    unittest.main()
