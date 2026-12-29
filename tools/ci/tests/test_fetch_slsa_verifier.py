"""tools/ci/fetch_slsa_verifier.sh with a stand-in for curl.

The script downloads the program that checks the release signature, so the
only thing that keeps a substituted download from being run as the verifier is
the SHA-256 comparison in the script. The workflow runs the script once per
release and nothing else tests it, so these tests run it on every Verified CI
run, with a `curl` on PATH that writes a chosen file instead of reaching the
network, and with a lock of the test's own.
"""

import hashlib
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1]

# What the stand-in "verifier" does when it is run: it leaves a marker, so a
# test can tell that it ran, and prints a version line.
GOOD_BINARY = b'#!/bin/sh\n: > "$STUB_RAN"\necho "stub-verifier 9.9.9"\n'
OTHER_BINARY = b'#!/bin/sh\n: > "$STUB_RAN"\necho "a different program"\n'

STUB_CURL = """#!/bin/bash
# Records its arguments, then writes $STUB_PAYLOAD to the --output path, or
# fails the way `curl --fail` does when $STUB_CURL_EXIT is set.
printf '%s\\n' "$@" > "$STUB_ARGS"
out=
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then out=$2; fi
  shift
done
if [ -n "${STUB_CURL_EXIT:-}" ]; then exit "$STUB_CURL_EXIT"; fi
cp "$STUB_PAYLOAD" "$out"
"""


class FetchSlsaVerifier(unittest.TestCase):
    # test_fetch_cosign.py runs the same tests on the other fetch script.
    SCRIPT, NAME, PREFIX = TOOLS / "fetch_slsa_verifier.sh", "slsa-verifier", "SLSA_VERIFIER_"
    RELEASES = "https://github.com/slsa-framework/slsa-verifier/releases/download"

    @classmethod
    def setUpClass(cls):
        for tool in ("bash", "sha256sum", "chmod"):
            if shutil.which(tool) is None:
                raise RuntimeError(f"{tool} is required for this test and is not on PATH")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix=f"fetch-{self.NAME}-")
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        # The script reads the lock that sits next to it, so it is run from a
        # copy of its own, beside a lock that the test controls.
        self.tool = root / "tool"
        self.tool.mkdir()
        shutil.copy(self.SCRIPT, self.tool / self.SCRIPT.name)
        # The script reads its lock through read_lock.sh, beside it.
        shutil.copy(TOOLS / "read_lock.sh", self.tool / "read_lock.sh")
        self.script = self.tool / self.SCRIPT.name
        bin_dir = root / "stub-bin"
        bin_dir.mkdir()
        curl = bin_dir / "curl"
        curl.write_text(STUB_CURL, encoding="utf-8")
        curl.chmod(0o755)
        self.bin_dir = bin_dir
        self.payload = root / "payload"
        self.args_file = root / "curl.args"
        self.ran = root / "ran"
        self.dest = root / "dest"
        self.write_lock(hashlib.sha256(GOOD_BINARY).hexdigest())

    def write_lock(self, sha256):
        (self.tool / f"{self.NAME}.lock").write_text(
            f"{self.PREFIX}VERSION=9.9.9\n"
            f"{self.PREFIX}ASSET={self.NAME}-linux-amd64\n"
            f"{self.PREFIX}SHA256={sha256}\n",
            encoding="utf-8",
        )

    def run_script(self, payload, curl_exit=None):
        self.payload.write_bytes(payload)
        env = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "STUB_PAYLOAD": str(self.payload),
            "STUB_ARGS": str(self.args_file),
            "STUB_RAN": str(self.ran),
        }
        if curl_exit is not None:
            env["STUB_CURL_EXIT"] = str(curl_exit)
        result = subprocess.run(
            ["bash", str(self.script), str(self.dest)],
            capture_output=True, text=True, env=env, cwd=self.tmp.name,
        )
        return result.returncode, result.stdout + result.stderr

    def test_the_pinned_binary_is_installed_executable_and_run(self):
        code, out = self.run_script(GOOD_BINARY)
        self.assertEqual(code, 0, out)
        self.assertIn("stub-verifier 9.9.9", out)
        self.assertTrue(self.ran.exists())
        mode = stat.S_IMODE((self.dest / self.NAME).stat().st_mode)
        self.assertEqual(mode, 0o500)

    def test_the_download_is_https_from_the_projects_release_page_for_the_pinned_version(self):
        self.run_script(GOOD_BINARY)
        args = self.args_file.read_text(encoding="utf-8").split("\n")
        self.assertIn(f"{self.RELEASES}/v9.9.9/{self.NAME}-linux-amd64", args)
        for flag in ("--fail", "--proto", "--proto-redir", "=https", "--tlsv1.2", "--max-filesize", "--retry"):
            with self.subTest(flag=flag):
                self.assertIn(flag, args)

    def test_a_download_that_does_not_match_the_pin_is_refused_and_never_run(self):
        code, out = self.run_script(OTHER_BINARY)
        self.assertNotEqual(code, 0, out)
        self.assertIn("FAILED", out)
        self.assertFalse(self.ran.exists(), "the substituted download was run")
        self.assertNotIn("a different program", out)
        self.assertFalse((self.dest / self.NAME).exists(), "unverified download was placed at destination")

    def test_an_empty_download_is_refused_and_never_run(self):
        code, out = self.run_script(b"")
        self.assertNotEqual(code, 0, out)
        self.assertFalse(self.ran.exists())

    def test_a_lock_without_a_usable_hash_refuses_instead_of_skipping_the_check(self):
        for hash_value in ("", "not-a-hash", hashlib.sha256(GOOD_BINARY).hexdigest()[:63]):
            with self.subTest(hash=hash_value):
                self.write_lock(hash_value)
                code, out = self.run_script(GOOD_BINARY)
                self.assertNotEqual(code, 0, out)
                self.assertFalse(self.ran.exists(), "the binary ran under an unusable pin")

    def test_a_failed_download_ends_the_script_before_anything_runs(self):
        code, out = self.run_script(GOOD_BINARY, curl_exit=22)
        self.assertNotEqual(code, 0, out)
        self.assertFalse(self.ran.exists())

    def test_a_missing_destination_argument_is_a_usage_error(self):
        result = subprocess.run(
            ["bash", str(self.script)], capture_output=True, text=True, cwd=self.tmp.name,
            env={"PATH": os.environ["PATH"]},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage", result.stderr)


if __name__ == "__main__":
    unittest.main()
