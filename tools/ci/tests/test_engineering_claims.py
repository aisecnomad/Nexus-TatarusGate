"""Guard the separation between local test results and deployment observations."""

import argparse
import contextlib
from io import StringIO
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engineering_claims as checks


class EngineeringClaims(unittest.TestCase):
    def test_contract_cannot_gain_or_lose_a_claim_silently(self):
        claims = re.findall(r"^### (RC-[0-9]+)\.", checks.CONTRACT.read_text(), re.M)
        self.assertEqual(list(checks.CASES), claims)
        self.assertEqual(list(checks.DEPLOYMENT), claims)
        for names in checks.CASES.values():
            self.assertTrue(names)
            self.assertEqual(len(set(names)), len(names))
            for name in names:
                self.assertRegex(name, r"^tatarus-[a-z0-9-]+::\w+::[\w:]+$")
        self.assertIn(checks.READ, checks.CASES["RC-1"])
        self.assertIn(checks.WRITE, checks.CASES["RC-7"])
        self.assertIn(checks.TIMING, checks.CASES["RC-10"])
        for claim in ("RC-7", "RC-9"):
            self.assertIn(checks.RECOVERY, checks.CASES[claim])
        for claim in ("RC-7", "RC-10"):
            self.assertIn(checks.FAILOVER, checks.CASES[claim])

    def test_multiservice_approval_cases_are_local_and_bound_to_their_claims(self):
        from evidence import group_tests

        expected = {
            "deployed_write_path_end_to_end_across_separate_mtls_services": {4, 5, 7, 9},
            "deployed_write_path_adversarial_security_boundaries": {2, 3, 4, 5},
            "delayed_approval_accepts_fresh_commit_proof_after_initial_proof_expires": {4, 5},
            "registry_reload_during_open_does_not_prune_newer_ceremony": {4},
            "pending_capacity_reservation_releases_on_desk_error_and_cancellation": {4},
            "store::a_reopen_waits_for_a_lock_a_descriptor_that_outlived_the_store_still_holds": {7},
        }
        package, target = "tatarus-extproc-server", "deployed_write_path"
        groups = group_tests([{"tests": names} for names in checks.CASES.values()])
        self.assertCountEqual(groups[package, target], expected.keys())
        for case, numbers in expected.items():
            full_name = f"{package}::{target}::{case}"
            self.assertEqual({claim for claim, names in checks.CASES.items() if full_name in names},
                             {f"RC-{n}" for n in numbers}, case)
        self.assertIn("human-approved", checks.DEPLOYMENT["RC-4"])

    @patch.object(checks, "command")
    def test_revision_and_clean_checkout_are_mandatory(self, command):
        revision = "a" * 40
        for values in (["b" * 40], [revision, "?? extra"]):
            command.side_effect = values
            with self.assertRaises(ValueError):
                checks.checkout(revision)

    def test_shared_target_names_are_bound_to_the_exact_package(self):
        key = ("tatarus-connector", "service_binary")
        manifest = checks.ROOT / "crates" / key[0] / "Cargo.toml"
        target = {"kind": ["test"], "name": key[1]}
        correct = {"reason": "compiler-artifact", "manifest_path": str(manifest),
                   "target": target, "executable": "/tmp/connector"}
        other = dict(correct, manifest_path=str(manifest.parents[1] / "other" / "Cargo.toml"))
        groups = {key: ["a_case"]}
        self.assertEqual(checks.harnesses([other, correct], groups), {key: Path("/tmp/connector")})
        for messages in ([], [other], [correct, correct], [dict(correct, executable=None)],
                         [dict(correct, target=dict(target, kind=["bin"]))]):
            with self.subTest(messages=messages), self.assertRaises(ValueError):
                checks.harnesses(messages, groups)

    @patch.object(checks, "digest", return_value="1" * 64)
    @patch.object(checks.subprocess, "run")
    def test_nonzero_exit_and_missing_pass_both_block_measurements(self, run, _digest):
        key = ("tatarus-extproc-server", "token_exchange")
        names = list(checks.isolated_pilot.CASES)
        for rc, exact in ((1, True), (0, False)):
            run.return_value = subprocess.CompletedProcess([], rc, "")
            with self.assertRaisesRegex(ValueError, "requested passes"):
                checks.run_cases({key: names}, {key: Path("/test")}, Path("/envoy"),
                                 Path("/output"), Mock(return_value=exact))
            args = run.call_args.args[0]
            self.assertIn("--exact", args)
            self.assertIn("--include-ignored", args)
            self.assertEqual(args[-len(names):], names)

    @patch.object(checks, "digest", return_value="1" * 64)
    @patch.object(checks.subprocess, "run")
    def test_approval_harness_failure_does_not_log_response_or_count_as_envoy(self, run, _digest):
        key = ("tatarus-extproc-server", "deployed_write_path")
        name = "deployed_write_path_end_to_end_across_separate_mtls_services"
        run.return_value = subprocess.CompletedProcess([], 101, "private-response", "private-error")
        with patch.dict(checks.os.environ, clear=True), contextlib.redirect_stderr(StringIO()) as logged, \
                self.assertRaisesRegex(ValueError, "deployed_write_path.*exit 101") as error:
            checks.run_cases({key: [name]}, {key: Path("/test")}, Path("/envoy"),
                             Path("/output"), Mock(return_value=True))
        self.assertNotIn("private", str(error.exception) + logged.getvalue())
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn("TATARUS_PILOT_REPORT", run.call_args.kwargs["env"])

    @patch.object(checks.subprocess, "run")
    def test_fixture_suite_must_run_and_cannot_skip(self, run):
        for summary in ("Ran 0 tests in 0.000s\n\nOK", "Ran 2 tests in 0.1s\n\nOK (skipped=1)",
                        "Ran 1 test in 0.1s\n\nFAILED"):
            run.return_value = subprocess.CompletedProcess([], 0, "", summary)
            with contextlib.redirect_stderr(StringIO()), self.assertRaises(ValueError):
                checks.fixtures(checks.FIXTURES[0])
        run.return_value = subprocess.CompletedProcess([], 0, "", ".\nRan 1 test in 0.1s\n\nOK\n")
        self.assertEqual(checks.fixtures(checks.FIXTURES[0]), 1)

    def test_optional_observation_set_is_checked_in_full_or_absent(self):
        qualifier = Mock()
        args = argparse.Namespace(revision="a" * 40, proofs=None, deployment=None, image_inventory=None,
                                  environment=None, profile=None)
        self.assertIsNone(checks.observations(args, qualifier))
        args.profile = "test-environment"
        with self.assertRaisesRegex(ValueError, "--profile"):
            checks.observations(args, qualifier)
        args.profile = None
        args.proofs = Path("/proofs")
        with self.assertRaises(ValueError):
            checks.observations(args, qualifier)
        args.deployment, args.environment = Path("/manifest"), "cluster"
        with self.assertRaisesRegex(ValueError, "--image-inventory"):
            checks.observations(args, qualifier)
        qualifier.collect.assert_not_called()
        args.image_inventory = Path("/distribution.json")
        deployment = qualifier.deployment_manifest.load.return_value
        deployment.sha256 = "b" * 64
        qualifier.collect.side_effect = ValueError("RC-9 differs from the reviewed operations")
        with self.assertRaisesRegex(ValueError, "RC-9"):
            checks.observations(args, qualifier)
        candidate = {"deployment_sha256": "b" * 64, "commit": args.revision, "environment": "cluster"}
        qualifier.deployment_manifest.load.assert_called_once_with(args.deployment, args.image_inventory)
        qualifier.collect.assert_called_once_with(args.proofs, candidate, deployment, qualification="production")
        qualifier.collect.side_effect = None
        qualifier.collect.return_value = {"reports_sha256": {"RC-1": "c" * 64}, "measurements": "private",
                                          "candidate": candidate, "profile": "production", "release_authorized": False}
        with self.assertRaisesRegex(ValueError, "all ten"):
            checks.observations(args, qualifier)
        pins = {claim: f"{i:064x}" for i, claim in enumerate(checks.CASES, 1)}
        qualifier.collect.return_value["reports_sha256"] = pins
        self.assertEqual(checks.observations(args, qualifier),
                         {"profile": "production", "candidate": candidate, "reports_sha256": pins})

    def test_test_environment_requires_an_explicit_choice_and_a_matching_complete_result(self):
        qualifier = Mock()
        deployment = qualifier.deployment_manifest.load.return_value
        deployment.sha256 = "b" * 64
        args = argparse.Namespace(revision="a" * 40, proofs=Path("/proofs"), deployment=Path("/manifest"),
                                  image_inventory=Path("/images"), environment="kind", profile=None)
        candidate = {"deployment_sha256": deployment.sha256, "commit": args.revision, "environment": args.environment}
        pins = {claim: f"{i:064x}" for i, claim in enumerate(checks.CASES, 1)}
        public = {"candidate": candidate, "reports_sha256": pins, "profile": "test-environment"}
        checked = dict(public, measurements="private", release_authorized=False)
        qualifier.collect.return_value = checked
        with self.assertRaisesRegex(ValueError, "profile"):
            checks.observations(args, qualifier)
        qualifier.collect.assert_called_once_with(args.proofs, candidate, deployment, qualification="production")
        args.profile = "test-environment"
        self.assertEqual(checks.observations(args, qualifier), public)
        qualifier.collect.assert_called_with(args.proofs, candidate, deployment, qualification=args.profile)
        for mismatch in ({"profile": "production"}, {"release_authorized": True}, {"candidate": {}},
                         {"reports_sha256": {"RC-1": "c" * 64}}):
            with self.subTest(changed=list(mismatch)), self.assertRaises(ValueError):
                qualifier.collect.return_value = checked | mismatch
                checks.observations(args, qualifier)

    @patch.object(checks, "capture", side_effect=ValueError("missing pass"))
    def test_failed_run_never_installs_or_overwrites_a_report(self, capture):
        with TemporaryDirectory() as tmp, contextlib.redirect_stderr(StringIO()):
            output = Path(tmp) / "report"
            args = [str(output), "--revision", "a" * 40, "--envoy", "/envoy"]
            self.assertEqual(checks.main(args), 1)
            self.assertFalse(output.exists())
            output.write_text("retained")
            self.assertEqual(checks.main(args), 1)
            self.assertEqual(output.read_text(), "retained")
            self.assertEqual(capture.call_count, 1)


if __name__ == "__main__":
    unittest.main()
