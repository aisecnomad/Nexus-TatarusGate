"""Exercise the checker contract for all ten claims with synthetic data only."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest

from claim_captures import PROFILE, qualify_1a as review, stage_claim
import test_qualify_1a as fixtures


class CheckerChecklist(unittest.TestCase):
    def test_measurements_pass_individually_but_only_a_consistent_bundle_passes_review(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        sources = root / "sources"
        sources.mkdir(mode=0o700)
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        installed = fixtures.deploy(root, commit, armed=True)
        candidate = {"commit": commit, "deployment_sha256": installed.sha256, "environment": "kind"}
        claims = review.acceptance.RELEASE_1A
        self.assertEqual(set(claims), {f"RC-{n}" for n in range(1, 11)})
        gates = [{"id": claim, "result": {
            "candidate": candidate, "outcome": "pass", "level": "deployed",
            "conditions": "synthetic unit test", "evidence": "https://example.org/" + claim,
        }} for claim in claims]
        fixtures.stage(sources, {"candidate": candidate, "gates": gates}, armed=True)
        fixtures.stage_cluster(root, candidate, *fixtures.inventory(armed=True))
        fixtures.write(root / "cluster", fixtures.read(root / "cluster") | {"profile": PROFILE})
        for claim in claims:
            with self.subTest(claim=claim):
                source = sources / f"{claim}.capture"
                if claim == "RC-10":
                    capture = fixtures.route(root, candidate, PROFILE, armed=True)
                else:
                    capture = fixtures.read(source) | {"profile": PROFILE}
                    if claim == "RC-6":
                        day = fixtures.day(candidate, 60_000, 60)
                        capture["observations"].update(
                            start_ms=60_000, profile=PROFILE, days=[fixtures.write(root / "RC-6.00", day)])
                        with self.assertRaisesRegex(ValueError, "unexpected fields"):
                            stage_claim(root, candidate, claim, source, fixtures.write(source, capture),
                                        deployment=root / "deployment", image_inventory=root / "images")
                        capture["observations"].pop("renewals_sha256")
                pin = fixtures.write(source, capture)
                staged = stage_claim(root, candidate, claim, source, pin,
                                     deployment=root / "deployment", image_inventory=root / "images")
                self.assertEqual(staged, pin)
                self.assertFalse((root / claim).exists())
                # Only the test supplies a mock review result for the complete checker.
                fixtures.write(root / claim, fixtures.read(sources / claim) | {"capture_sha256": pin})

        result = review.collect(root, candidate, installed, gates, qualification=PROFILE)
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result["measurements"]["RC-6"]["drills"], 60)
        self.assertEqual(set(result["reports_sha256"]), set(claims))
        with self.assertRaises(ValueError):
            review.collect(root, candidate, installed, gates, qualification="production")
        path = root / "RC-7.capture"
        recovery = fixtures.read(path)
        recovery["observations"]["operation"] = "read"
        pin = fixtures.write(path, recovery)
        fixtures.write(root / "RC-7", fixtures.read(root / "RC-7") | {"capture_sha256": pin})
        with self.assertRaisesRegex(ValueError, "RC-7 recovery"):
            review.collect(root, candidate, installed, gates, qualification=PROFILE)
