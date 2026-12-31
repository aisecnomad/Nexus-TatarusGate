"""Join the commissioning fixtures and check the operator and CI trust boundaries."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_private as private
import test_claim_installation as installation
import test_claim_publication as publication


class PrivateReview(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = self.root / "review"
        self.commit = "b" * 40
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def fixture(self, rehearsal=False):
        import test_private_observations

        sources = private.Sources()
        sources.publication, report, roots = publication.material()
        floor = report["review"]["floor_sha256"]
        self.enterContext(patch.object(private.checker, "floor_sha256_for_commit", return_value=floor))
        self.enterContext(patch.object(installation.fixtures, "ROOTS", roots))
        chart = installation.InstalledChart()
        self.addCleanup(chart.doCleanups)
        chart.setUp()
        for node in chart.nodes["items"]:
            node["metadata"]["uid"] = "node-" + node["metadata"]["name"]
        chart.values.update(testEnvironmentDelegationCheck=True, testEnvironmentPublicationCheck=True)
        for pod in chart.pods["items"]:
            for container in pod["spec"]["containers"]:
                probe = {"connector": "delegation", "processor": "publication"}.get(container["name"])
                if probe:
                    container["args"].append(f"--test-environment-{probe}-check")
        summary, deployment = chart.capture(sources.before)
        sources.after = sources.before.copy()
        image = installation.fixtures.SERVICES
        conformance = {"scope": "candidate-source", "commit": self.commit, "image": image,
                       "passed": list(private.claim_policy.CONFORMANCE)}
        if rehearsal:
            os.environ.update(GITHUB_SHA=self.commit, GITHUB_REPOSITORY="aisecnomad/Nexus-TatarusGate",
                              GITHUB_RUN_ID="321", GITHUB_RUN_ATTEMPT="2", GITHUB_ACTIONS="true", CI="true")
        with patch.object(private.claim_policy, "conformance", return_value=conformance):
            review = private.claim_policy.InstalledReview(
                chart.root, self.commit, image, chart.receipt["chart_sha256"], chart.receipt["distribution_sha256"],
                sources=sources, operator=not rehearsal)
        review.before, review.deployment, review.proofs = summary, deployment, self.root
        review.candidate = private._candidate(sources.before, self.commit)
        installation.fixtures.stage_cluster(self.root, review.candidate, chart.nodes, chart.pods)
        record = self.root / "cluster"
        record.write_bytes(private.encode({**private.parse(record.read_bytes()), "profile": private.PROFILE}))
        inputs, audit = test_private_observations.observations(
            self.commit, roots, chart.values["walAccess"]["sha256"], floor)
        sources.audit = inputs["records.json"]
        sources.policy = private.parse(inputs["policy-controls.json"])
        sources.publication["publication-recording.json"] = publication.encode(
            {**report["corpus"], "txn_sha256": sources.policy["transaction_sha256"]})
        sources.delegation = private.parse(inputs["delegation.json"])
        review.audit = audit["audit_export"]
        review.publication = report
        for claim, data in zip(private.CLAIMS, private._observations(inputs, audit), strict=True):
            review._check(claim, data, "Synthetic unit test")
        self.review = review
        (self.root / "credentials").write_bytes(b"excluded")
        return sources.freeze(review)

    def test_operator_review_can_be_rechecked_without_issuing_a_pass(self):
        files = self.fixture()
        private.preflight(self.target, self.root / "dist", self.root / "report")
        pin = private.save(self.target, files, self.commit)
        private.verify(self.target, self.commit, pin)
        self.assertEqual({p.name for p in self.target.iterdir()}, {*private.FILES, private.MARKER})
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        for path in self.target.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertNotIn(b"excluded", path.read_bytes())
        manifest = private.parse((self.target / private.MARKER).read_bytes())
        self.assertIs(manifest["release_authorized"], False)
        self.assertEqual(manifest["producer"], "operator-collector")
        for claim in ("RC-2", "RC-3", "RC-8"):
            self.assertNotIn(claim, manifest["files"])
        self.assertNotIn("RC-8.capture", manifest["files"])
        with self.assertRaises(RuntimeError):
            self.review.publish(self.root / "public")
        with self.assertRaises(ValueError):
            private.save(self.target, files, self.commit)
        with self.assertRaises(ValueError):
            private.verify(self.target, self.commit, pin, rehearsal=True)
        private.verify(self.target, self.commit, pin)

    def test_ci_rehearsal_is_not_operator_evidence(self):
        files = self.fixture(rehearsal=True)
        pin = private.save(self.target, files, self.commit, rehearsal=True)
        private.verify(self.target, self.commit, pin, rehearsal=True)
        with self.assertRaises(ValueError):
            private.verify(self.target, self.commit, pin)
        with self.assertRaises(ValueError):
            private.save(self.root / "operator", files, self.commit)

    def test_checker_rejects_changes_even_with_a_recomputed_manifest(self):
        files = self.fixture()
        pin = private.save(self.target, files, self.commit)
        for commit, supplied in ((self.commit, "f" * 64), ("a" * 40, pin)):
            with self.assertRaises(ValueError):
                private.verify(self.target, commit, supplied)
        for name, key, change in (
            ("policy-review.json", "release_authorized", True),
            ("RC-3.proposal", "status", "accepted"),
            ("RC-2.capture", "observations", {}),
            ("cluster", "profile", "production"),
            ("publication-recording.json", "txn_sha256", "1" * 64),
            ("final-pods.json", "items", []),
        ):
            changed = private.encode({**private.parse(files[name]), key: change})
            marker = private._manifest({**files, name: changed}, self.commit, "operator-collector")
            (self.target / name).write_bytes(changed)
            (self.target / private.MARKER).write_bytes(marker)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^private review refused$"):
                private.verify(self.target, self.commit, private.digest(marker))
            (self.target / name).write_bytes(files[name])

    def test_no_partial_marker_after_a_failed_write(self):
        files = self.fixture()
        original = private._write

        def fail(folder, name, data):
            if name == "records.json":
                raise OSError("private field")
            original(folder, name, data)

        with patch.object(private, "_write", fail), self.assertRaisesRegex(ValueError, "^private review refused$"):
            private.save(self.target, files, self.commit)
        self.assertFalse((self.target / private.MARKER).exists())
        with self.assertRaises(ValueError):
            private.verify(self.target, self.commit, "0" * 64)

    def test_preflight_rejects_unsafe_storage_and_ci(self):
        dist, report = self.root / "dist", self.root / "receipt"
        dist.mkdir(mode=0o700)
        link = self.root / "link"
        link.symlink_to(dist)
        for target in (dist, link, dist / "review", link / "review", self.root / ".." / "review",
                       Path("relative"), private.commission.REPO / "private"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                private.preflight(target, dist, report)
        for flag in ("CI", "GITHUB_ACTIONS"):
            with patch.dict(os.environ, {flag: ""}), self.assertRaises(ValueError):
                private.preflight(self.target, dist, report)
        with self.assertRaises(ValueError):
            private.preflight(self.target, dist, self.target / "record")
        self.root.chmod(0o750)
        with self.assertRaises(ValueError):
            private.preflight(self.target, dist, report)
        self.assertFalse(self.target.exists())

    def test_no_extra_linked_unsafe_or_unbounded_files(self):
        files = self.fixture()
        pin = private.save(self.target, files, self.commit)
        data = self.target / "cluster"
        other = self.root / "original"
        for problem in ("extra", "hardlink", "symlink", "fifo", "mode", "oversize", "missing"):
            with self.subTest(problem=problem):
                data.rename(other)
                if problem == "extra":
                    data.hardlink_to(other)
                    other.unlink()
                    (self.target / "RC-2").write_bytes(b"{}")
                elif problem == "hardlink":
                    data.hardlink_to(other)
                elif problem == "symlink":
                    data.symlink_to(other)
                elif problem == "fifo":
                    os.mkfifo(data, 0o600)
                elif problem in ("mode", "oversize"):
                    data.write_bytes(files["cluster"])
                    data.chmod(0o640 if problem == "mode" else 0o600)
                    if problem == "oversize":
                        os.truncate(data, private.limit("cluster") + 1)
                with self.assertRaises(ValueError):
                    private.verify(self.target, self.commit, pin)
                (self.target / "RC-2").unlink(missing_ok=True)
                if problem != "extra":
                    data.unlink(missing_ok=True)
                    other.rename(data)

    def test_cli_refusal_does_not_print_input_or_file_names(self):
        args = ["claim_private", str(self.root / "private-uid"), "--commit", self.commit,
                "--manifest-sha256", "private-token"]
        output = StringIO()
        with patch.object(sys, "argv", args), redirect_stderr(output), redirect_stdout(output):
            with self.assertRaisesRegex(SystemExit, "^private review refused$"):
                private.main()
        self.assertEqual(output.getvalue(), "")

    def test_runner_refuses_mixed_modes_before_creating_anything(self):
        base = ["kind_read", "dist", "--report", str(self.root / "receipt")]
        local = ["--private-review-dir", str(self.target)]
        for flags in (["--check-private-review"], [*local, "--check-private-review"],
                      [*local, "--qualification-report", "public"], ["--private", str(self.target)]):
            with self.subTest(flags=flags), patch.object(sys, "argv", base + flags), redirect_stderr(StringIO()):
                with self.assertRaisesRegex(SystemExit, "^2$"):
                    private.commission.main()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_failed_denial_control_cannot_leave_private_evidence(self):
        args = ["kind_read", "dist", "--report", str(self.root / "receipt"),
                "--private-review-dir", str(self.target)]
        runner = private.commission
        self.enterContext(patch.object(sys, "argv", args))
        self.enterContext(patch.object(sys, "path", list(sys.path)))
        self.enterContext(patch.object(runner, "output", side_effect=[self.commit.encode(), b""]))
        self.enterContext(patch.object(runner, "packaged", return_value=("chart", "archive", "svc", "manifest")))
        self.enterContext(patch.object(runner, "digest", return_value="0" * 64))
        self.enterContext(patch.object(runner, "public_image", return_value="image"))
        self.enterContext(patch.object(private.claim_policy, "InstalledReview"))
        self.enterContext(patch.object(runner, "run_installation", side_effect=[
            {"success": True, "installed_policy": {}}, {"success": False, "installed_policy": {}}]))
        self.addCleanup(os.umask, os.umask(0o077))
        with patch.object(private.Sources, "freeze") as freeze, self.assertRaises(SystemExit):
            runner.main()
        freeze.assert_not_called()
        self.assertFalse(self.target.exists())

    def test_rejects_noncanonical_private_json_and_malformed_pins(self):
        files = self.fixture()
        pin = private.save(self.target, files, self.commit)
        for bad_pin in ("", "short", "G" * 64, pin.upper(), None, 123):
            with self.subTest(bad_pin=bad_pin), self.assertRaisesRegex(ValueError, "^private review refused$"):
                private.verify(self.target, self.commit, bad_pin)
        for name in ("policy-controls.json", "delegation.json", "publication-recording.json"):
            spaced = files[name].replace(b":", b": ", 1)
            self.assertNotEqual(spaced, files[name])
            marker = private._manifest({**files, name: spaced}, self.commit, "operator-collector")
            (self.target / name).write_bytes(spaced)
            (self.target / private.MARKER).write_bytes(marker)
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "^private review refused$"):
                private.verify(self.target, self.commit, private.digest(marker))
            (self.target / name).write_bytes(files[name])
        (self.target / private.MARKER).write_bytes(private._manifest(files, self.commit, "operator-collector"))
        private.verify(self.target, self.commit, pin)

    def test_save_verifies_manifest_readback_after_publishing(self):
        files = self.fixture()
        real_read = private._read

        def corrupt_manifest_readback(folder, name):
            if name == private.MARKER:
                return b"{}\n"
            return real_read(folder, name)

        with patch.object(private, "_read", corrupt_manifest_readback):
            with self.assertRaisesRegex(ValueError, "^private review refused$"):
                private.save(self.target, files, self.commit)


if __name__ == "__main__":
    unittest.main()
