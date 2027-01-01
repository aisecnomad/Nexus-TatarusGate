"""Exercise the candidate preflight with a throwaway clone and real SSH signatures."""

from contextlib import chdir
import argparse
import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import acceptance
import deployment_manifest
import test_qualify_1a
from test_qualify_1a import day, deploy, distribution, inventory, read, route, stage, values, write
import release_candidate as candidate


class Review(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(chdir(self.root))
        self.binaries = self.root / "outputs"
        self.binaries.mkdir()
        for name in candidate.BINARIES:
            (self.binaries / name).write_bytes(test_qualify_1a.program(name))
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("remote", "add", "origin", "https://github.com/aisecnomad/Nexus-TatarusGate.git")
        floor_dest = self.root / candidate.qualify_1a.FLOOR_RELPATH
        floor_dest.parent.mkdir(parents=True, exist_ok=True)
        floor_dest.write_bytes(candidate.qualify_1a.FLOOR.read_bytes())
        self.git("add", candidate.qualify_1a.FLOOR_RELPATH)
        self.git("commit", "-q", "-m", "test")
        commit = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", commit)
        self.git("tag", "-a", "v1.2.3", "-m", "candidate")
        deployment = deploy(self.root, commit, armed=True)
        self.manifest = self.root / "deployment"
        self.args = argparse.Namespace(
            action="inventory", binaries=self.binaries, commit=commit, tag="v1.2.3",
            profile="production", custody="rehearsal",
            environment="lab", deployment=self.manifest, image_inventory=self.root / "images",
            trust=self.root / "trust", proofs=self.root,
        )
        self.args.trust.mkdir()
        self.ruleset = self.args.trust / "main-ruleset.json"
        baseline = candidate.HERE.parents[1] / "docs/governance/recommended-ruleset.json"
        self.policy = json.loads(baseline.read_text(encoding="utf-8"))
        self.policy.update(source_type="Repository", source="aisecnomad/Nexus-TatarusGate", id=28669761)
        self.ruleset.write_text(json.dumps(self.policy))
        identity = {"commit": commit, "environment": "lab", "deployment_sha256": deployment.sha256}
        self.observations = {
            "profile": "production",
            "candidate": identity,
            "gates": [
                {"id": gate, "state": "Shown on the path", "result": {
                    "candidate": dict(identity), "level": "deployed", "conditions": "lab",
                    "evidence": f"https://example.org/{gate}", "outcome": "pass",
                }} for gate in acceptance.RELEASE_1A
            ] + [{"id": "RMP-112", "phase": "4", "result": None}],
        }
        self.enterContext(patch.object(acceptance, "load", return_value=self.observations))
        self.enterContext(patch("qualification_profile.PRODUCTION_DRILL_DAYS", 1))
        self.enterContext(patch("qualification_profile.PRODUCTION_DRILL_MINUTES", 2))
        stage(self.root, self.observations, armed=True)

    def git(self, *args):
        return subprocess.run(
            ["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def sign(self, role, record, namespace, *, key=None):
        if not (shutil.which("ssh-keygen") or os.environ.get("CI")):
            self.skipTest("ssh-keygen is not installed (set CI=1 to fail instead of skipping)")
        if key is None:
            key = role
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                           check=True, capture_output=True)
        else:
            public = Path(f"{key}.pub").read_bytes().split()
            Path(f"{role}.pub").write_bytes(b" ".join(public[:2]) + b" other-comment\n")
        shutil.copyfile(f"{role}.pub", self.args.trust / f"{role}.pub")
        result = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", namespace],
                                input=record, check=True, capture_output=True)
        Path(f"{role}.sig").write_bytes(result.stdout)

    def prepare(self):
        self.sign("builder", candidate.check(self.args), candidate.BUILD)
        self.args.action = "review"
        record = candidate.check(self.args)
        self.sign("maintainer-1", record, candidate.REVIEW)
        self.args.action = "verify"
        return record

    def test_exact_approval_and_evidence(self):
        record = self.prepare()
        self.assertEqual(json.loads(record)["profile"], "production")
        self.assertEqual(json.loads(record)["main_ruleset_sha256"],
                         hashlib.sha256(self.ruleset.read_bytes()).hexdigest())
        with self.assertRaises(FileNotFoundError):
            candidate.check(self.args)
        self.sign("maintainer-2", record, candidate.REVIEW)
        result = json.loads(candidate.check(self.args))
        self.assertEqual(result["profile"], "production")
        self.assertEqual(result["record_sha256"], hashlib.sha256(record).hexdigest())
        self.assertEqual(result["gate"], "binary-rebuild-and-review-only")
        self.assertEqual(result["custody"], "rehearsal")
        self.assertEqual(set(result["build"]["sha256"]), {
            "tatarus-connector", "tatarus-extproc-server", "tatarus-tokend",
            "tatarus-wald", "tatarusctl",
        })
        self.observations["gates"][0]["result"]["conditions"] = "different workload"
        with self.assertRaisesRegex(ValueError, "RC-1"):
            candidate.check(self.args)

    def test_production_review_hardware_policy_rejects_rehearsal_reviewers(self):
        record = self.prepare()
        self.sign("maintainer-2", record, candidate.REVIEW)
        self.args.custody = "hardware"
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature check failed"):
            candidate.verify_production(self.args)

    def test_review_and_verify_cli_require_an_explicit_profile(self):
        for action in ("review", "verify"):
            result = subprocess.run(
                [sys.executable, "-I", "-B", candidate.__file__, action,
                 "--tag", self.args.tag, "--commit", self.args.commit, "--binaries", self.binaries,
                 "--environment", self.args.environment, "--deployment", self.manifest,
                 "--image-inventory", self.args.image_inventory,
                 "--trust", self.args.trust, "--proofs", self.root],
                text=True, capture_output=True, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("--profile", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_missing_or_mixed_dashboard_profiles_and_states_fail_closed(self):
        self.args.action = "review"
        for value in (None, "unknown", "test-environment"):
            self.observations["profile"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "profile"):
                candidate.check(self.args)
        del self.observations["profile"]
        with self.assertRaisesRegex(ValueError, "profile"):
            candidate.check(self.args)
        self.observations["profile"] = "production"
        self.observations["gates"][0]["state"] = "Shown in a test environment"
        with self.assertRaisesRegex(ValueError, "RC-1"):
            candidate.check(self.args)

    def test_short_profile_has_its_own_signed_review_and_cannot_authorize_release(self):
        qualification = self.args.profile = self.observations["profile"] = "test-environment"
        identity = self.observations["candidate"]
        for gate in self.observations["gates"]:
            if "phase" in gate:
                continue
            gate["state"] = "Shown in a test environment"
            claim = gate["id"]
            path = self.root / (claim + ".capture")
            if claim == "RC-10":
                capture = route(self.root, identity, qualification, armed=True)
            else:
                capture = read(path) | {"profile": qualification}
                if claim == "RC-6":
                    pin = write(self.root / "RC-6.00", day(identity, 60_000, 60))
                    capture["observations"].update(
                        profile=qualification, start_ms=60_000, days=[pin],
                        boundary_receipt=test_qualify_1a.boundary_receipt(identity, 60_000, qualification))
                    capture["observations"].pop("renewals_sha256", None)
            index = self.root / claim
            write(index, read(index) | {"capture_sha256": write(path, capture)})
        with self.assertRaisesRegex(ValueError, "cluster inventory"):
            self.args.action = "review"
            candidate.check(self.args)
        cluster = self.root / "cluster"
        write(cluster, read(cluster) | {"profile": qualification})
        self.args.action = "inventory"
        record = self.prepare()
        self.assertEqual(json.loads(record)["profile"], qualification)
        self.assertTrue(all(row["state"] == "Shown in a test environment"
                            for row in json.loads(record)["claims"]))
        self.sign("maintainer-2", record, candidate.REVIEW)
        result = json.loads(candidate.check(self.args))
        self.assertEqual(result["profile"], qualification)
        self.assertEqual(result["record_sha256"], hashlib.sha256(record).hexdigest())
        with self.assertRaisesRegex(ValueError, "dashboard profile"):
            candidate.verify_production(self.args)

    def test_tree_pin_uses_the_selected_commit_and_is_signed(self):
        self.observations["tree"] = self.git("rev-parse", f"{self.args.commit}^{{tree}}")
        self.git("add", "deployment")
        self.git("commit", "-q", "-m", "later checkout")
        other = self.git("rev-parse", "HEAD^{tree}")
        self.assertNotEqual(other, self.observations["tree"])
        record = self.prepare()
        self.assertEqual(json.loads(record)["tree"], self.observations["tree"])
        self.sign("maintainer-2", record, candidate.REVIEW)
        candidate.check(self.args)
        self.observations["tree"] = other
        with self.assertRaisesRegex(ValueError, "candidate tree"):
            candidate.check(self.args)
        del self.observations["tree"]
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            candidate.check(self.args)

    def test_floor_sha256_uses_candidate_commit_not_working_tree(self):
        # Advance HEAD's release-1a.cedar so the working tree differs from the reviewed commit.
        floor_dest = self.root / candidate.qualify_1a.FLOOR_RELPATH
        newer_floor = b"forbid(principal, action, resource) when { true };\n"
        floor_dest.write_bytes(newer_floor)
        self.git("add", candidate.qualify_1a.FLOOR_RELPATH)
        self.git("commit", "-q", "-m", "newer floor on HEAD")
        # Review of the original commit still succeeds with its own commit's floor digest.
        record = self.prepare()
        self.sign("maintainer-2", record, candidate.REVIEW)
        candidate.check(self.args)
        # Substituting the newer working-tree floor digest into RC-2 must fail.
        cap = read(self.root / "RC-2.capture")
        cap["observations"]["floor_sha256"] = hashlib.sha256(newer_floor).hexdigest()
        idx = read(self.root / "RC-2")
        idx["capture_sha256"] = write(self.root / "RC-2.capture", cap)
        write(self.root / "RC-2", idx)
        with self.assertRaisesRegex(ValueError, "RC-2"):
            candidate.check(self.args)

    def test_no_export_from_the_proofs_or_an_unbounded_file(self):
        supplied = self.ruleset.rename(self.args.proofs / self.ruleset.name)
        self.sign("builder", candidate.check(self.args), candidate.BUILD)
        self.args.action = "review"
        with self.assertRaises(FileNotFoundError):
            candidate.check(self.args)
        self.ruleset.symlink_to(supplied)
        with self.assertRaises(OSError):
            candidate.check(self.args)
        self.ruleset.unlink()
        self.ruleset.write_bytes(supplied.read_bytes() + b" " * (1 << 20))
        with self.assertRaisesRegex(ValueError, "invalid main-ruleset"):
            candidate.check(self.args)

    def test_review_requires_an_active_independent_approval_policy(self):
        self.sign("builder", candidate.check(self.args), candidate.BUILD)
        self.args.action = "review"
        review = next(r["parameters"] for r in self.policy["rules"] if r["type"] == "pull_request")
        for field, value in (("required_approving_review_count", 0), ("require_last_push_approval", False)):
            with self.subTest(field=field), patch.dict(review, {field: value}):
                self.ruleset.write_text(json.dumps(self.policy))
                with self.assertRaisesRegex(ValueError, field):
                    candidate.check(self.args)
        self.ruleset.write_text(json.dumps(self.policy | {"rules": []}))
        with self.assertRaises(ValueError):
            candidate.check(self.args)

    def test_changed_valid_ruleset_requires_fresh_reviews(self):
        record = self.prepare()
        self.sign("maintainer-2", record, candidate.REVIEW)
        self.ruleset.write_text(json.dumps(self.policy | {"enforcement": "evaluate"}))
        with self.assertRaisesRegex(ValueError, "enforcement"):
            candidate.check(self.args)
        self.ruleset.write_text(json.dumps(self.policy) + "\n")
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            candidate.check(self.args)

    def test_review_requires_the_policy_bound_signature_namespace(self):
        record = self.prepare()
        self.assertEqual(json.loads(record)["schema"], "candidate-review-v3@tatarusgate")
        # The second signature reuses the key: ssh-keygen asks before replacing one.
        for earlier, key in (("candidate-review-v1@tatarusgate", None),
                             ("candidate-review-v2@tatarusgate", "maintainer-2")):
            self.sign("maintainer-2", record, earlier, key=key)
            with self.subTest(earlier=earlier), self.assertRaisesRegex(ValueError, "maintainer-2 signature"):
                candidate.check(self.args)

    def test_both_reviews_cover_the_accepted_cluster_inventory(self):
        record = self.prepare()
        index = self.root / "cluster"
        self.assertEqual(json.loads(record)["cluster_sha256"], hashlib.sha256(index.read_bytes()).hexdigest())
        self.sign("maintainer-2", record, candidate.REVIEW)
        # The same accepted inventory, saved again with other whitespace, is another record.
        index.write_text(json.dumps(read(index), indent=1))
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            candidate.check(self.args)
        nodes = read(self.root / "cluster.nodes")
        for node in nodes["items"]:
            node["status"]["nodeInfo"]["bootID"] = "one-kernel"
        changed = read(index)
        changed["nodes_sha256"] = write(self.root / "cluster.nodes", nodes)
        write(index, changed)
        with self.assertRaisesRegex(ValueError, "cluster inventory refused: 3 nodes share a running kernel"):
            candidate.check(self.args)

    def test_no_repeated_key_even_under_another_comment(self):
        record = self.prepare()
        for key in ("maintainer-1", "builder"):
            self.sign("maintainer-2", record, candidate.REVIEW, key=key)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "distinct"):
                candidate.check(self.args)

    def test_changed_report_at_the_same_url_requires_fresh_reviews(self):
        record = self.prepare()
        self.sign("maintainer-2", record, candidate.REVIEW)
        report = self.root / "RC-10"
        report.write_bytes(report.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "maintainer-1 signature"):
            candidate.check(self.args)
        report.unlink()
        with self.assertRaises(FileNotFoundError):
            candidate.check(self.args)

    def test_exact_binary_set_and_bytes(self):
        self.prepare()
        self.args.action = "review"
        path = self.binaries / candidate.BINARIES[0]
        path.write_bytes(path.read_bytes() + b"x")
        with self.assertRaisesRegex(ValueError, "deployed image holds other programs"):
            candidate.check(self.args)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "exactly"):
            candidate.check(self.args)
        path.symlink_to(self.manifest)
        with self.assertRaises(OSError):
            candidate.check(self.args)
        shutil.copyfile(self.manifest, self.binaries / "extra")
        with self.assertRaisesRegex(ValueError, "exactly"):
            candidate.check(self.args)

    def test_the_deployed_image_holds_the_programs_that_the_builder_signed(self):
        self.prepare()
        self.args.action = "review"
        # The image came from another build of the commit, in which one program differs.
        other = b"another build"
        images = distribution(self.args.commit)
        images["programs"]["tatarus-wald"] = hashlib.sha256(other).hexdigest()
        images["files"]["bin/tatarus-wald"] = {"bytes": len(other), "sha256": images["programs"]["tatarus-wald"]}
        write(self.root / "images", images)
        self.manifest.write_bytes(deployment_manifest.describe(
            self.args.image_inventory.read_bytes(), values(armed=True), inventory()[0], "gateway", "gateway"))
        identity = self.observations["candidate"]
        identity["deployment_sha256"] = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        for row in self.observations["gates"][:-1]:
            row["result"]["candidate"] = dict(identity)
        stage(self.root, self.observations, armed=True)
        with self.assertRaisesRegex(ValueError, "deployed image holds other programs"):
            candidate.check(self.args)
        # Putting that program among the reviewed binaries does not make it the signed one.
        (self.binaries / "tatarus-wald").write_bytes(other)
        with self.assertRaisesRegex(ValueError, "builder signature"):
            candidate.check(self.args)

    def test_tag_object_is_part_of_what_was_signed(self):
        self.prepare()
        self.args.action = "review"
        self.git("tag", "-a", "-f", "v1.2.3", "-m", "different tag, same commit")
        with self.assertRaisesRegex(ValueError, "signature"):
            candidate.check(self.args)

    def test_wrong_deployment_or_environment(self):
        self.args.action = "review"
        self.args.environment = "other"
        with self.assertRaisesRegex(ValueError, "deployment candidate"):
            candidate.check(self.args)
        self.args.environment = "lab"
        self.manifest.write_bytes(deployment_manifest.describe(
            self.args.image_inventory.read_bytes(), values(armed=True), inventory()[0], "gateway", "other"))
        with self.assertRaisesRegex(ValueError, "deployment candidate"):
            candidate.check(self.args)
        self.manifest.write_bytes(b"manifest 2")
        with self.assertRaisesRegex(ValueError, "deployment manifest refused"):
            candidate.check(self.args)

    def test_no_incomplete_or_failed_results(self):
        self.args.action = "review"
        row = self.observations["gates"][0]
        passed = row["result"]
        for result in (None, passed | {"outcome": "fail"}, passed | {"outcome": "inconclusive"},
                       passed | {"level": "integrated"}, passed | {"level": "library"}):
            row["result"] = result
            with self.subTest(result=result), self.assertRaisesRegex(ValueError, "RC-1"):
                candidate.check(self.args)
        self.observations["gates"].pop(0)
        with self.assertRaisesRegex(ValueError, "ten Release"):
            candidate.check(self.args)

    def test_empty_register_cannot_pass(self):
        self.observations["candidate"] = None
        self.args.action = "review"
        with self.assertRaisesRegex(ValueError, "candidate"):
            candidate.check(self.args)

    def test_acceptance_report_supplies_only_release_claims_to_review(self):
        results = {row["id"]: row["result"] for row in self.observations["gates"][:-1]}
        results["RC-9"]["level"] = "independent"
        index = self.root / "RC-9"
        write(index, read(index) | {"result": results["RC-9"]})
        matrix = {
            "schema_version": 1, "route": "pilot",
            "profile": "production",
            "claims": {key: ["team", "check"] for key in results},
            "candidate": self.observations["candidate"], "results": results,
            "tree": self.git("rev-parse", f"{self.args.commit}^{{tree}}"),
            "phases": {"4": ["operations", "recovery", 112, 112]},
        }
        states = {key: ("Shown on the path", "failure condition") for key in results}
        requirements = [{
            "id": "RMP-112", "phase": "4", "spec_ref": "Phase 4 > Exit gate",
            "verification": "exercise", "statement": "recovery", "security_critical": True,
        }]
        for malformed in (None, "HEAD", "0" * 39, "X" * 40):
            with self.subTest(tree=malformed), self.assertRaisesRegex(ValueError, "tree"):
                acceptance.report(matrix | {"tree": malformed}, states, requirements, [])
        dashboard = acceptance.report(matrix, states, requirements, [])
        self.assertEqual(dashboard["claims"], {"deployed": 10, "test_environment": 0, "total": 10})
        self.assertEqual(dashboard["tree"], matrix["tree"])
        with patch.object(acceptance, "load", return_value=dashboard):
            claims = json.loads(self.prepare())["claims"]
        self.assertEqual([row["id"] for row in claims], list(acceptance.RELEASE_1A))
        self.assertEqual(claims[8]["result"]["level"], "independent")
        self.assertTrue(all(row["route"] == "pilot" for row in claims))
