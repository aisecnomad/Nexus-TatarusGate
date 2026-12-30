"""Synthetic, offline-only staging tests against the actual measurement checker."""

import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import claim_captures as captures
import test_qualify_1a as fixtures  # Reuse the checker's synthetic inventories and route pairs.


class CaptureStaging(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.proofs = Path(temp.name)
        self.source = self.proofs / "source"
        installed = fixtures.deploy(self.proofs, "a" * 40)
        self.inputs = {"deployment": self.proofs / "deployment", "image_inventory": self.proofs / "images"}
        self.candidate = {"commit": installed.commit, "deployment_sha256": installed.sha256, "environment": "kind"}
        fixtures.stage_cluster(self.proofs, self.candidate)
        cluster = self.proofs / "cluster"
        fixtures.write(cluster, dict(fixtures.read(cluster), profile=captures.PROFILE))
        self.capture = {
            "schema": "tatarus.capture.v1", "scope": "measured", "profile": captures.PROFILE,
            "claim": "RC-1", "candidate": self.candidate,
            "observations": fixtures.counts(
                ["connector_read", "connector_annotation"],
                ["workload", "proxy", "workload_with_credential", "proxy_with_credential"]),
        }

    def stage(self, data, claim="RC-1"):
        pin = fixtures.write(self.source, data)
        return captures.stage_claim(self.proofs, self.candidate, claim, self.source, pin, **self.inputs)

    def test_capture_is_private_and_never_creates_a_pass_or_replaces_evidence(self):
        digest = self.stage(self.capture)
        target = self.proofs / "RC-1.capture"
        self.assertEqual(digest, hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        original = target.read_bytes()
        self.capture["observations"]["connector_read"] = captures.cases(3, 3)
        with self.assertRaises(FileExistsError):
            self.stage(self.capture)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse((self.proofs / "RC-1").exists())

    def test_incomplete_wrong_candidate_wrong_scope_or_production_never_stage(self):
        for update in ({"observations": {}}, {"profile": "production"}, {"claim": "RC-3"},
                       {"candidate": dict(self.candidate, commit="c" * 40)}, {"scope": "simulated"}):
            with self.subTest(update=update), self.assertRaises(ValueError):
                self.stage(self.capture | update)
        (self.proofs / "cluster.nodes").write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.stage(self.capture)
        self.assertFalse((self.proofs / "RC-1.capture").exists())

    def test_pins_and_exclusive_creation_are_enforced(self):
        fixtures.write(self.source, self.capture)
        for bad in (None, "c" * 64):
            with self.subTest(pin=bad), self.assertRaises(ValueError):
                captures.stage_claim(self.proofs, self.candidate, "RC-1", self.source, bad, **self.inputs)
        link = self.proofs / "RC-1.capture"
        link.symlink_to(self.proofs / "outside")
        with self.assertRaises(FileExistsError):
            self.stage(self.capture)
        self.assertFalse((self.proofs / "outside").exists())

    def test_plan_digest_alone_cannot_qualify_a_route(self):
        route = fixtures.route(self.proofs, self.candidate, captures.PROFILE)
        for bad in (dict(route, runs={}), dict(route, scope="fixture")):
            with self.subTest(scope=bad["scope"]), self.assertRaises(ValueError):
                self.stage(bad, "RC-10")
        self.assertFalse((self.proofs / "RC-10.capture").exists())
        self.stage(route, "RC-10")
        self.assertFalse((self.proofs / "RC-10").exists())

    def test_same_commit_other_deployment_or_inventory_never_stages(self):
        fixtures.deploy(self.proofs, self.candidate["commit"], armed=True)
        with self.assertRaisesRegex(ValueError, "candidate"):
            self.stage(self.capture)
        (self.proofs / "images").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "manifest"):
            self.stage(self.capture)
        self.assertFalse((self.proofs / "RC-1.capture").exists())

    def test_passing_budgets_do_not_excuse_missing_dependency_outages(self):
        route = fixtures.route(self.proofs, self.candidate, captures.PROFILE, armed=True)
        with self.assertRaisesRegex(ValueError, "dependencies"):
            self.stage(route, "RC-10")
        self.assertFalse((self.proofs / "RC-10.capture").exists())

    def test_receipts_require_an_armed_deployment_before_staging(self):
        records = dict.fromkeys(("intent", "mint", "approval", "outcome", "receipt"), ["op-1"])
        observations = {"records": records, "checks": fixtures.counts(["detected_" + k for k in records])}
        with self.assertRaisesRegex(ValueError, "RC-9"):
            self.stage(dict(self.capture, claim="RC-9", observations=observations), "RC-9")
        self.assertFalse((self.proofs / "RC-9.capture").exists())

    def test_attempt_bounds(self):
        for attempts, accepted in ((0, 0), (1, 2), (1, True), (1, -1)):
            with self.subTest(counts=(attempts, accepted)), self.assertRaises(ValueError):
                captures.cases(attempts, accepted)

    def test_fixture_archive_packages_all_commission_claim_modules(self):
        repo = Path(__file__).resolve().parents[3]
        build_sh = (repo / "deploy/distribution/build.sh").read_text(encoding="utf-8")
        directory = repo / "deploy/rehearsal/commission"

        def members(recipe):
            paths = recipe.split("-cf - crates/tatarus-extproc-server/examples/commission_fixture.rs", 1)[1]
            return paths.split("| gzip -n", 1)[0].replace("\\", "").split()

        packaged = members(build_sh)
        self.assertEqual(members((directory / "README.md").read_text(encoding="utf-8")), packaged)
        expected = [path for path in directory.glob("*.py") if not path.name.startswith("test_")]
        expected.extend((directory / "README.md", directory / "calico.lock.json"))
        self.assertCountEqual(packaged, [str(path.relative_to(repo)) for path in expected])
