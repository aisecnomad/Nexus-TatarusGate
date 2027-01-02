"""Exercise installation through the signed-distribution test double, without network access."""

import contextlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parents[1] / "traceability")]
import install_verified as installer  # noqa: E402
import test_signed_distribution as fixtures  # noqa: E402
from test_cyclonedx_validate import sample_service_bom  # noqa: E402


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.build = fixtures.SignedDistributionTests()
        self.build.setUp()
        self.addCleanup(self.build.doCleanups)
        self.dest = self.build.root / "private"
        self.dest.mkdir(mode=0o700)
        prefix = fixtures.BUILD + "/candidate-build/candidate/"
        for name in installer.SERVICES:
            exe = self.build.write(prefix + "binaries/" + name, "program " + name)
            bom = sample_service_bom()
            subject = bom["metadata"]["component"]
            subject["name"] = name
            subject["hashes"][0]["content"] = installer.signed.sha256(exe)
            bom["metadata"]["properties"] = [{"name": "tatarus:commit", "value": fixtures.COMMIT}]
            self.bom = self.build.write(prefix + "attachments/" + name + ".cdx.json", json.dumps(bom))
        self.build.record()
        self.cosign = self.build.signed_build()

    def install(self, run=fixtures.RUN):
        return installer.install(self.cosign, self.build.expected, run, self.build.downloads,
                                 self.build.signatures, "tatarusctl", self.dest)

    def test_only_verified_cli_appears_and_overwrite_is_refused(self):
        digest = self.install()
        target = self.dest / "tatarusctl"
        self.assertEqual(list(self.dest.iterdir()), [target])
        self.assertEqual(installer.signed.sha256(target), digest)
        self.assertEqual(target.stat().st_mode & 0o777, 0o500)
        self.assertEqual(self.cosign.calls, ["signature", "provenance"])
        with self.assertRaises(FileExistsError):
            self.install()

    def test_another_run_or_changed_inventory_publishes_nothing(self):
        with self.assertRaisesRegex(ValueError, "another repository, commit or run"):
            self.install("17")
        self.bom.write_text("{}")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.install()
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_signed_but_misbound_sbom_of_another_service_blocks_cli(self):
        for change in ("commit", "digest", "missing"):
            with self.subTest(change=change):
                original = self.bom.read_bytes()
                bom = json.loads(original)
                if change == "commit":
                    bom["metadata"]["properties"][0]["value"] = "e" * 40
                else:
                    bom["metadata"]["component"]["hashes"][0]["content"] = "f" * 64
                self.bom.write_text(json.dumps(bom))
                if change == "missing":
                    self.bom.unlink()
                self.build.record()
                self.cosign = self.build.signed_build()
                with self.assertRaises(ValueError):
                    self.install()
                self.assertEqual(list(self.dest.iterdir()), [])
                self.bom.write_bytes(original)

    def test_changed_bytes_before_publication_never_become_executable(self):
        with self.assertRaisesRegex(ValueError, "signed digest"):
            installer.publish(self.bom, self.dest / "tatarusctl", "0" * 64)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_a_refusal_of_the_verifier_is_shown_as_printable_lines_only(self):
        refusal = installer.signed.Refused("x\r\x1b[2K\nVerified tatarusctl ##[error]x ##[add-mask]x")
        err = io.StringIO()
        with patch.object(installer.subprocess, "run"), patch.object(installer.signed, "Cosign"), \
                patch.object(installer, "install", side_effect=refusal), contextlib.redirect_stderr(err):
            self.assertEqual(installer.main(["--run", fixtures.RUN, "--commit", fixtures.COMMIT,
                                             "--directory", str(self.dest)]), 1)
        self.assertRegex(err.getvalue(), r"\A(?:Evaluation install refused: [ -~]+\n)+\Z")
        self.assertIn(r"\x1b[2K", err.getvalue())
        self.assertNotIn("##[", err.getvalue())

    def test_no_network_before_validating_identity(self):
        with patch.object(installer.subprocess, "run") as run:
            self.assertEqual(installer.main(["--run", "-1", "--commit", fixtures.COMMIT,
                                             "--directory", str(self.dest)]), 1)
            run.assert_not_called()
