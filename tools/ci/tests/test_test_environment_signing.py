"""Test the test-environment signature path, including both cosign invocations."""

import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools.ci import test_environment_signing as signing

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_release_on_main import code_lines  # noqa: E402
from test_signed_distribution import check_id_guard, downloads  # noqa: E402

signed = signing.signed
COMMIT = "b" * 40
REF = "refs/heads/test-environment/rc-1/attempt_2.3"
RUN = "12"
CANDIDATE = ["--commit", COMMIT, "--ref", REF, "--run", RUN]
WORKFLOW = ".github/workflows/test-environment-prerelease-signatures.yml"


class CandidateTests(unittest.TestCase):
    def test_only_full_test_environment_branch_refs(self):
        for ref in ("main", "refs/heads/main", "refs/heads/master", "refs/heads/Test-environment/rc",
                    "refs/tags/test-environment/rc", "refs/heads/test-environment", "refs/heads/feature/rc",
                    "test-environment/rc", REF + "/", REF + "/.bad", REF + "//next", REF + "/-x",
                    REF + "..x", REF + ".", REF + ".lock/more", REF + ".LOCK", REF + "@{1}",
                    REF + "?", REF + "\n", REF + " ", REF + "ø", REF + "x" * 256):
            with self.subTest(ref=ref), self.assertRaisesRegex(signed.Refused, "expected a branch"):
                signing.expected(COMMIT, ref, RUN)

    def test_full_commit_and_positive_decimal_run_required(self):
        for run in ("0", "-1", "012", "１２", "12 ", "x", "1" * 21):
            with self.subTest(run=run), self.assertRaisesRegex(signed.Refused, "run ID"):
                signing.expected(COMMIT, REF, run)
        with self.assertRaisesRegex(signed.Refused, "commit"):
            signing.expected(COMMIT[:7], REF, RUN)


class OriginTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.downloads = self.root / "downloads"
        self.signatures = self.root / "signatures"
        self.signatures.mkdir()
        self.pinned = signed.Expected.pinned(COMMIT)
        commissioned, build = (self.downloads / name for name in signed.artifacts(COMMIT))
        commissioned.mkdir(parents=True)
        build.mkdir()
        self.archive = commissioned / signed.PACKED
        self.archive.write_bytes(b"commissioned")
        recovery = commissioned / "backend-recovery.json"
        recovery.write_bytes(b'{"recovered":true}')
        scans = commissioned / "commissioned-scans"
        scans.mkdir()
        summary = scans / "summary.json"
        summary.write_bytes(b'{"clean":true}')
        self.receipt = commissioned / signed.REHEARSAL
        self.receipt.write_text(json.dumps({
            "source_commit": COMMIT, "run_id": RUN, "success": True,
            "archive_sha256": signed.sha256(self.archive),
            "commissioned_sha256": {
                "backend-recovery.json": signed.sha256(recovery),
                "commissioned-scans/summary.json": signed.sha256(summary),
            },
        }))
        self.binary = build / "binary"
        self.binary.write_bytes(b"build")
        self.record = build / signed.RECORD
        self.record.write_text(json.dumps({
            "source": {"repository": self.pinned.repository, "commit": COMMIT},
            "execution": {"run_id": RUN}, "sha256": {"binary": signed.sha256(self.binary)},
        }))
        self.sums = self.signatures / signed.SUMS
        self.sums.write_bytes(signed.stage(self.downloads, COMMIT, self.pinned.repository, RUN))
        self.statement = self.signatures / signing.STATEMENT
        self.create = ["statement", *CANDIDATE, "--sums", str(self.sums), "--output", str(self.statement)]
        self.call(self.create)
        self.bundle(self.sums)
        self.bundle(self.statement)

        # Exercise the real pinned argument construction. Only the external process is a stand-in.
        self.program = self.root / "cosign"
        self.program.write_bytes(b"stand-in")
        self.enterContext(mock.patch.object(signed, "COSIGN_SHA256", signed.sha256(self.program)))
        self.process = self.enterContext(mock.patch.object(subprocess, "run", side_effect=self.cosign))
        self.verify = ["verify", *CANDIDATE, "--downloads", str(self.downloads),
                       "--signatures", str(self.signatures), "--cosign", str(self.program)]

    @staticmethod
    def bundle(path, digest=None):
        """A stand-in bundle in the real form. Its signature is the digest of the signed file."""
        path.with_name(path.name + ".sigstore.json").write_text(json.dumps({
            "mediaType": signed.gate.BUNDLE_TYPE, "verificationMaterial": {},
            "messageSignature": digest or signed.sha256(path)}))

    def cosign(self, command, **kwargs):
        copied_program = Path(command[0])
        self.assertNotEqual(copied_program, self.program.resolve())
        self.assertEqual(copied_program.name, "cosign")
        self.assertEqual(copied_program.read_bytes(), b"stand-in")
        self.assertEqual(command[1], "verify-blob")
        for flag, value in (
            ("--certificate-identity", f"https://github.com/{self.pinned.repository}/{WORKFLOW}@{REF}"),
            ("--certificate-oidc-issuer", "https://token.actions.githubusercontent.com"),
            ("--certificate-github-workflow-repository", self.pinned.repository),
            ("--certificate-github-workflow-ref", REF),
            ("--certificate-github-workflow-sha", COMMIT),
        ):
            self.assertEqual(command[command.index(flag) + 1], value)
        subject = Path(command[-1])
        bundle = Path(command[command.index("--bundle") + 1])
        self.assertNotEqual(subject.parent, self.signatures)
        self.assertEqual(bundle, subject.with_name(subject.name + ".sigstore.json"))
        match = json.loads(bundle.read_text())["messageSignature"] == signed.sha256(subject)
        return subprocess.CompletedProcess(command, 0 if match else 1, "", "" if match else "invalid signature")

    def call(self, argv, refusal=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = signing.main(argv)
        self.assertEqual(status, int(refusal is not None), err.getvalue())
        if refusal is not None:
            # Every line starts as a refusal, and holds nothing that a terminal would obey.
            start = "test-environment signing refused: "
            self.assertRegex(err.getvalue(), rf"\A(?:{start}[ -~]+\n)+\Z")
            self.assertNotIn("##[", err.getvalue())
            self.assertIn(refusal, err.getvalue().replace("\n" + start, " "))
            self.assertEqual(out.getvalue(), "")
        return out.getvalue()

    def test_origin_only_with_two_pinned_signatures(self):
        document = {
            "schema": "tatarus.test-environment-signing.v1", "profile": "test-environment",
            "production_release": False, "qualified": False, "commit": COMMIT, "ref": REF,
            "run_id": RUN, "repository": self.pinned.repository, "repository_id": self.pinned.repository_id,
            "repository_owner_id": self.pinned.owner_id, "workflow": WORKFLOW,
            "sha256sums_sha256": hashlib.sha256(self.sums.read_bytes()).hexdigest(),
        }
        self.assertEqual(self.statement.read_text(), json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n")
        self.assertIn("build origin", self.call(self.verify))
        subjects = [Path(call.args[0][-1]).name for call in self.process.call_args_list]
        self.assertEqual(subjects, [signed.SUMS, signing.STATEMENT])

    def test_neither_identity_override_nor_unsigned_check_is_available(self):
        for arguments in (["check", *CANDIDATE], [*self.verify, "--workflow", signed.WORKFLOW],
                          [*self.verify, "--repository", "other/repository"]):
            with self.subTest(argv=arguments), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                signing.main(arguments)
        self.process.assert_not_called()

    def test_each_subject_and_signature_must_authenticate(self):
        for name in signing.LIMITS:
            path = self.signatures / name
            original = path.read_bytes()
            with self.subTest(name=name):
                if name.endswith(".sigstore.json"):
                    self.bundle(self.signatures / name.removesuffix(".sigstore.json"), "0" * 64)
                else:
                    path.write_bytes(original + b"x")
                self.call(self.verify, "invalid signature")
                path.unlink()
                self.call(self.verify, "missing")
                path.write_bytes(original)

    def test_a_signature_file_in_another_form_is_refused_before_cosign_reads_it(self):
        for name in (signed.BUNDLE, signing.STATEMENT_BUNDLE):
            path = self.signatures / name
            original = path.read_text()
            data = json.loads(original)
            for label, changed in (("the older form", {"base64Signature": "x", "cert": "x", "rekorBundle": {}}),
                                   ("older members beside the bundle", {**data, "base64Signature": "x"}),
                                   ("another media type", {**data, "mediaType": "x"}),
                                   ("another content", {**data, "dsseEnvelope": {}})):
                with self.subTest(name=name, label=label):
                    path.write_text(json.dumps(changed))
                    self.call(self.verify, f"{name} is not a Sigstore v0.3 bundle with one messageSignature")
                    self.process.assert_not_called()
            path.write_text(original)
        self.call(self.verify)

    def test_a_refusal_shows_what_cosign_wrote_as_printable_lines_only(self):
        success = f"Verified test-environment build origin for {COMMIT}"
        self.process.side_effect = lambda command, **kwargs: subprocess.CompletedProcess(
            command, 1, "", f"x\r\x1b[K\u202e\n{success}\n::error::x ##[error]x ##[add-mask]x v\u0435rified")
        self.call(self.verify, rf"\x1b[K\u202e {success}")

    def test_cosign_and_statement_checks_share_private_snapshots(self):
        root = self.root / "trusted-root.json"
        root.write_bytes(b"root bytes")

        def check(command, **kwargs):
            copied = Path(command[command.index("--trusted-root") + 1])
            self.assertNotEqual(copied, root)
            self.assertEqual(copied.read_bytes(), b"root bytes")
            result = self.cosign(command, **kwargs)
            # A later rewrite cannot change the bytes already passed to the verifier.
            for path in (root, self.sums, self.statement):
                path.write_bytes(b"replaced")
            return result

        self.process.side_effect = check
        self.call([*self.verify, "--trusted-root", str(root)])
        self.assertEqual(self.process.call_count, 2)

    def test_signed_contradictory_or_noncanonical_json_is_refused(self):
        original = self.statement.read_bytes()
        for data in (b'{"production_release":true,' + original[1:], original + b" ",
                     original.replace(b'"qualified":false', b'"qualified":true'),
                     original.replace(b'"production_release":false', b'"production_release":0'),
                     original.replace(WORKFLOW.encode(), signed.WORKFLOW.encode()),
                     original.replace(REF.encode(), b"refs/heads/main")):
            with self.subTest(data=data):
                self.statement.write_bytes(data)
                self.bundle(self.statement)
                self.call(self.verify, "signed statement does not match")

    def test_statement_binds_run_and_exact_signed_list(self):
        self.call(["13" if arg == RUN else arg for arg in self.verify], "signed statement does not match")
        self.sums.write_bytes(self.sums.read_bytes().replace(signed.sha256(self.binary).encode(), b"0" * 64))
        self.bundle(self.sums)
        self.call(self.verify, "signed statement does not match")

    def test_signed_list_must_cover_the_complete_download(self):
        extra = self.archive.parent / "extra"
        extra.write_text("new")
        self.call(self.verify, "commissioned file differs from the rehearsal receipt")
        data = json.loads(self.receipt.read_text())
        data["commissioned_sha256"]["extra"] = signed.sha256(extra)
        self.receipt.write_text(json.dumps(data))
        self.call(self.verify, "differs from the signed SHA256SUMS")

    def test_even_consistently_signed_bytes_need_a_valid_build_record_and_receipt(self):
        for path, reason in ((self.archive, "rehearsal receipt"), (self.binary, "build record"),
                             (self.record, "another repository, commit or run")):
            with self.subTest(path=path):
                original = path.read_bytes()
                before = signed.sha256(path)
                if path == self.record:
                    path.write_text(original.decode().replace('"12"', '"13"'))
                else:
                    path.write_bytes(b"changed")
                self.sums.write_text(self.sums.read_text().replace(before, signed.sha256(path)))
                self.bundle(self.sums)
                self.statement.unlink()
                self.call(self.create)
                self.bundle(self.statement)
                self.call(self.verify, reason)
                path.write_bytes(original)
                self.sums.write_bytes(signed.stage(self.downloads, COMMIT, self.pinned.repository, RUN))

    def test_no_output_overwrite_or_incomplete_list(self):
        self.statement.write_bytes(b"keep")
        self.call(self.create, "refused")
        self.assertEqual(self.statement.read_bytes(), b"keep")
        self.statement.unlink()
        self.sums.write_bytes(self.sums.read_bytes().splitlines(keepends=True)[0])
        self.call(self.create, "is missing")
        self.assertFalse(self.statement.exists())

    def test_extra_files_oversized_inputs_and_links_are_refused(self):
        extra = self.signatures / "extra"
        extra.touch()
        self.call(self.verify, "unexpected entry")
        extra.unlink()
        for name, limit in signing.LIMITS.items():
            with self.subTest(name=name):
                path = self.signatures / name
                content = path.read_bytes()
                path.write_bytes(b"x" * (limit + 1))
                self.call(self.verify, "larger than")
                path.write_bytes(content)
        self.statement.unlink()
        self.statement.symlink_to(self.sums)
        self.call(self.verify, "refused")
        self.process.assert_not_called()

    def test_symlink_parents_are_refused(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for argv, path in ((self.verify, self.downloads), (self.verify, self.signatures),
                           (self.verify, self.program), (self.create, self.sums), (self.create, self.statement)):
            with self.subTest(path=path):
                self.call([str(alias / path.relative_to(self.root)) if arg == str(path) else arg for arg in argv],
                          "plain directory")
        dotted = str(self.downloads / ".." / self.downloads.name)
        self.call([dotted if arg == str(self.downloads) else arg for arg in self.verify], "plain directory")

    def test_unpinned_program_is_not_invoked(self):
        self.program.write_bytes(b"different")
        self.call(self.verify, "unrecognised cosign executable")
        self.process.assert_not_called()


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.source = (Path(__file__).resolve().parents[3] / WORKFLOW).read_text()
        self.signer, self.verify = self.source.split("  signature:\n", 1)[1].split("  verify:\n", 1)

    def test_only_the_owner_can_dispatch_on_a_reviewed_test_ref(self):
        trigger = self.source.split("on:\n", 1)[1].split("permissions:", 1)[0]
        self.assertEqual([line.strip() for line in trigger.splitlines()
                          if line.startswith("  ") and not line.startswith("   ")], ["workflow_dispatch:"])
        self.assertIn("default: false", trigger)
        pins = signed.Expected.pinned(COMMIT)
        for guard in ("inputs.authorize_signing", f"github.actor_id == '{pins.owner_id}'",
                      f"github.repository_id == '{pins.repository_id}'",
                      "github.triggering_actor == github.repository_owner", "github.run_attempt == '1'",
                      "github.ref_protected", "github.ref_type == 'branch'",
                      "startsWith(github.ref, 'refs/heads/test-environment/')",
                      "inputs.expected_commit == github.sha"):
            self.assertIn(guard, self.signer)
        self.assertIn('git merge-base --is-ancestor "$GITHUB_SHA" refs/remotes/origin/main', self.source)
        self.assertIn('[[ "$GITHUB_REF" == refs/heads/test-environment/* ]]', self.signer)

    def test_signer_is_isolated_and_only_verification_can_promote_results(self):
        self.assertEqual(self.source.count("id-token: write"), 1)
        self.assertIn("id-token: write", self.signer)
        self.assertIn("needs: subjects", self.signer)
        self.assertIn(signed.COSIGN_SHA256, self.signer)
        self.assertNotIn("actions/checkout", self.signer)
        self.assertNotIn("tar ", self.signer)
        self.assertEqual(self.signer.count("./cosign sign-blob"), 2)
        self.assertIn("    needs: [distribution, signature]\n", self.verify)
        self.assertIn("contents: read", self.verify)
        self.assertLess(self.verify.index("test_environment_signing.py verify"),
                        self.verify.index("name: test-environment-prerelease-signature"))
        self.assertNotIn("continue-on-error", self.source)

    def test_builds_and_the_unverified_signature_are_taken_by_the_id_of_their_upload(self):
        code = code_lines(self.source)
        build = "artifact-ids: ${{ needs.distribution.outputs.build }}"
        archive = "artifact-ids: ${{ needs.distribution.outputs.archive }}"
        signature = "artifact-ids: ${{ needs.signature.outputs.artifact-id }}"
        where = "path: ${{ runner.temp }}/"
        built = where + "downloads/pre-release-1a-${{ github.sha }}"
        commissioned = where + "downloads/commissioned-engineering-${{ github.sha }}"
        self.assertEqual(downloads(code), [
            ("subjects", build, built), ("subjects", archive, commissioned),
            ("verify", build, built), ("verify", archive, commissioned),
            ("verify", signature, where + "signatures"),
        ])
        check_id_guard(self, code, "subjects", [build.split(": ")[1], archive.split(": ")[1]])
        check_id_guard(self, code, "verify",
                       [build.split(": ")[1], archive.split(": ")[1], signature.split(": ")[1]])
        self.assertIn("      artifact-id: ${{ steps.signed.outputs.artifact-id }}\n", self.signer)
        self.assertIn("        id: signed\n", self.signer)


if __name__ == "__main__":
    unittest.main()
