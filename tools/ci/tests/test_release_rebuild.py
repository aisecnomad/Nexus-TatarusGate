"""Exercise the independent source rebuild with real git archives and disposable SSH keys."""

import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_release_gate import envelope, good_statement, LOCK
from test_release_on_main import git

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import release_rebuild  # noqa: E402

COMMAND = Path(__file__).resolve().parents[1] / "release_rebuild.py"
NAMESPACE = "source-rebuild-v1@tatarusgate"


class IndependentRebuild(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        git(self.repo, "init", "--quiet", "--initial-branch=main")
        git(self.repo, "remote", "add", "origin", "https://github.com/" + LOCK["RELEASE_SOURCE_REPOSITORY"])
        (self.repo / "file").write_bytes(b"approved")
        git(self.repo, "add", "file")
        git(self.repo, "commit", "--quiet", "-m", "first")
        self.commit = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "update-ref", "refs/remotes/origin/main", self.commit)
        git(self.repo, "tag", "-a", "v1.2.3", "-m", "release")
        self.refs = ["--tag", "v1.2.3", "--commit", self.commit]
        self.options = ["--artifact", "source.tar.gz", "--signature", "record.sig", "--trusted-key", "independent.pub"]
        self.archive = self.repo / "source.tar.gz"
        git(self.repo, "archive", "--format=tar.gz", "--output", str(self.archive), "HEAD")
        self.keygen("-t", "ed25519", "-N", "", "-f", "independent")

    def keygen(self, *args):
        if not (shutil.which("ssh-keygen") or os.environ.get("CI")):
            self.skipTest("ssh-keygen is not installed (set CI=1 to fail instead of skipping)")
        subprocess.run(["ssh-keygen", "-q", *args], cwd=self.repo, capture_output=True, check=True)

    def run_cli(self, *args, expected=0, reason=b"REFUSED", cwd=None, command=COMMAND):
        result = subprocess.run([sys.executable, "-I", command, *args], cwd=cwd or self.repo,
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, expected, result.stderr)
        if expected:
            self.assertEqual(result.stdout, b"")
            self.assertIn(reason, result.stderr)
        return result.stdout

    def sign(self, namespace=NAMESPACE, key="independent"):
        (self.repo / "record").write_bytes(self.run_cli("build", *self.refs))
        self.keygen("-Y", "sign", "-n", namespace, "-f", key, "record")

    def test_same_tag_same_archive_and_one_byte_difference(self):
        # The second builder receives neither the primary archive nor a clean working tree.
        primary = self.archive.read_bytes()
        self.archive.unlink()
        (self.repo / "file").write_bytes(b"dirty")
        self.sign()
        record = json.loads((self.repo / "record").read_bytes())
        self.assertEqual(record["sha256"], hashlib.sha256(primary).hexdigest())
        self.assertEqual(record["repository_id"], LOCK["RELEASE_SOURCE_REPOSITORY_ID"])
        self.assertEqual(record["owner_id"], LOCK["RELEASE_SOURCE_OWNER_ID"])
        self.archive.write_bytes(primary)
        comparison = json.loads(self.run_cli("compare", *self.refs, *self.options))
        self.assertEqual(comparison["sha256"], record["sha256"])
        self.assertEqual(comparison["gate"], "rebuild-only")
        self.archive.write_bytes(primary + b"\x00")
        self.run_cli("compare", *self.refs, *self.options, expected=1)

    def test_never_sign_a_subtree(self):
        subdir = self.repo / "child"
        subdir.mkdir()
        self.run_cli("build", *self.refs, expected=1, reason=b"clone root", cwd=subdir)

    def test_reject_other_key(self):
        self.keygen("-t", "ed25519", "-N", "", "-f", "other")
        self.sign(key="other")
        self.run_cli("compare", *self.refs, *self.options, expected=1)

    def test_reject_other_namespace(self):
        self.sign(namespace="file")
        self.run_cli("compare", *self.refs, *self.options, expected=1)

    def test_reject_another_tag_for_identical_commit(self):
        self.sign()
        git(self.repo, "tag", "v1.2.4")
        self.run_cli("compare", "--tag", "v1.2.4", "--commit", self.commit, *self.options, expected=1)

    def test_reject_another_commit_even_with_original_bytes(self):
        self.sign()
        git(self.repo, "commit", "--allow-empty", "-m", "second")
        other = git(self.repo, "rev-parse", "HEAD")
        git(self.repo, "tag", "-f", "v1.2.3")
        self.run_cli("build", *self.refs, expected=1)  # moved tag
        self.run_cli("build", "--tag", "v1.2.3", "--commit", other, expected=1)  # outside main
        git(self.repo, "update-ref", "refs/remotes/origin/main", other)
        self.run_cli("compare", "--tag", "v1.2.3", "--commit", other, *self.options, expected=1)

    def test_refuse_dwim_fallbacks_for_tag_and_main(self):
        # rev-parse alone accepts refs/refs/... if the named ref is missing.
        for ref in ("refs/tags/v1.2.3", "refs/remotes/origin/main"):
            with self.subTest(ref=ref):
                git(self.repo, "update-ref", "refs/" + ref, self.commit)
                git(self.repo, "update-ref", "-d", ref)
                self.run_cli("build", *self.refs, expected=1)
                git(self.repo, "update-ref", ref, self.commit)

    def test_reject_another_source(self):
        self.sign()
        git(self.repo, "remote", "set-url", "origin", "https://github.com/other/Nexus-TatarusGate")
        self.run_cli("build", *self.refs, expected=1)
        self.run_cli("compare", *self.refs, *self.options, expected=1)

    def test_missing_signature_and_ambiguous_signers(self):
        self.run_cli("compare", *self.refs, *self.options, expected=1)
        self.sign()
        key = self.repo / "independent.pub"
        key.write_bytes(key.read_bytes() * 2)
        self.run_cli("compare", *self.refs, *self.options, expected=1)

    def test_verify_requires_primary_pins_even_when_rebuild_matches(self):
        self.sign()
        statement = good_statement()
        statement["subject"][0]["digest"]["sha256"] = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        (self.repo / "provenance").write_bytes(envelope(statement))  # different source commit
        self.run_cli("verify", *self.refs, *self.options, "--provenance", "provenance",
                     expected=1, reason=b"primary provenance differs")

    def test_no_primary_authenticator_no_success_even_if_claims_match(self):
        self.sign()
        statement = good_statement()
        statement["subject"][0]["digest"]["sha256"] = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        predicate = statement["predicate"]
        predicate["invocation"]["configSource"]["digest"]["sha1"] = self.commit
        predicate["invocation"]["environment"]["github_sha1"] = self.commit
        predicate["materials"][0]["digest"]["sha1"] = self.commit
        (self.repo / "provenance").write_bytes(envelope(statement))
        # Reproduce a missing verifier installer without fetching anything over the network.
        policy = self.repo / "policy"
        policy.mkdir()
        for name in (COMMAND.name, "release_gate.py", "release.lock", "release_on_main.sh"):
            shutil.copy(COMMAND.parent / name, policy)
        self.run_cli("verify", *self.refs, *self.options, "--provenance", "provenance", expected=1,
                     command=policy / COMMAND.name, reason=b"fetch_slsa_verifier.sh")


class SignatureKeyCustody(unittest.TestCase):
    """The detached-signature check accepts one key of two forms, and refuses a
    file-backed key wherever hardware custody is required."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pub = self.root / "role.pub"
        self.sig = self.root / "role.sig"
        self.sig.write_bytes(b"detached signature")
        self.record = b"record to sign"
        # verify_detached writes into a fresh workspace every time it runs.
        self.checked = 0

    def check(self, hardware):
        self.checked += 1
        workspace = self.root / f"workspace-{self.checked}"
        workspace.mkdir()
        return release_rebuild.verify_detached(
            self.pub, self.sig, workspace, self.record, NAMESPACE, hardware=hardware
        )

    def test_file_backed_key_is_refused_under_hardware_custody(self):
        self.pub.write_bytes(b"ssh-ed25519 " + b"A" * 68 + b"\n")
        with self.assertRaisesRegex(ValueError, "hardware-held FIDO2"):
            self.check(hardware=True)

    def test_fido2_form_passes_the_shape_check_under_both_custodies(self):
        import base64
        import struct
        from unittest.mock import patch

        # Wire-valid OpenSSH sk-ssh-ed25519@openssh.com public key blob (74 bytes
        # with default "ssh:" application string -> 100 base64 characters).
        blob = (
            struct.pack(">I", 26)
            + b"sk-ssh-ed25519@openssh.com"
            + struct.pack(">I", 32)
            + bytes(range(32))
            + struct.pack(">I", 4)
            + b"ssh:"
        )
        expected_key = b"sk-ssh-ed25519@openssh.com " + base64.b64encode(blob)
        self.pub.write_bytes(expected_key + b" reviewer@example\n")
        for hardware in (False, True):
            with self.subTest(hardware=hardware):
                with patch.object(release_rebuild, "run") as mock_run:
                    returned = self.check(hardware=hardware)
                self.assertEqual(returned, expected_key)
                mock_run.assert_called_once()
                call_args = mock_run.call_args.args
                self.assertEqual(call_args[1:4], ("ssh-keygen", "-Y", "verify"))
        with self.assertRaisesRegex(ValueError, "independent signature"):
            self.check(hardware=False)
        with self.assertRaisesRegex(ValueError, "independent signature"):
            self.check(hardware=True)

    def test_any_other_key_form_is_refused(self):
        for line in (
            b"ssh-ed25519 " + b"A" * 67 + b"\n",  # truncated body
            b"ecdsa-sha2-nistp256 " + b"A" * 80 + b"\n",
            b"sk-ecdsa-sha2-nistp256@openssh.com " + b"A" * 140 + b"\n",
            b"ssh-ed25519-sk " + b"A" * 99 + b"=\n",  # CLI flag name, not OpenSSH key type
            b"ssh-ed25519 " + b"A" * 68 + b" second@key\n" + b"ssh-ed25519 " + b"A" * 68 + b"\n",
            b"rebuild ssh-ed25519 " + b"A" * 68 + b"\n",  # allowed-signers line
            b"sk-ssh-ed25519@openssh.com " + b"A" * 60 + b"\n",  # FIDO2 body too short
            b"sk-ssh-ed25519@openssh.com " + b"A" * 50 + b"=" + b"A" * 49 + b"\n",  # interior '='
        ):
            with self.subTest(line=line[:36]):
                self.pub.write_bytes(line)
                with self.assertRaisesRegex(ValueError, "expected one trusted Ed25519"):
                    self.check(hardware=False)
