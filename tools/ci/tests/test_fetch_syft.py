"""Unit tests for tools/ci/fetch_syft.sh with a stub curl."""

import hashlib
import io
import os
import pathlib
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "fetch_syft.sh"
GOOD_BINARY = b'#!/bin/sh\n: > "$STUB_RAN"\necho "syft 9.9.9"\n'

STUB_CURL = """#!/bin/bash
printf '%s\\n' "$@" > "$STUB_ARGS"
out=
while [ $# -gt 0 ]; do
  if [ "$1" = "--output" ]; then out=$2; fi
  shift
done
if [ -n "${STUB_CURL_EXIT:-}" ]; then exit "$STUB_CURL_EXIT"; fi
cp "$STUB_PAYLOAD" "$out"
"""


def make_tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content, kind in entries:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))
            elif kind == tarfile.SYMTYPE:
                info.linkname = "/bin/sh"
                tar.addfile(info)
            else:
                tar.addfile(info)
    return buf.getvalue()


class FetchSyftTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="fetch-syft-")
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.tool = root / "tool"
        self.tool.mkdir()
        shutil.copy(SCRIPT, self.tool / SCRIPT.name)
        shutil.copy(SCRIPT.parent / "read_lock.sh", self.tool / "read_lock.sh")
        self.script = self.tool / SCRIPT.name
        bin_dir = root / "stub-bin"
        bin_dir.mkdir()
        curl = bin_dir / "curl"
        curl.write_text(STUB_CURL, encoding="utf-8")
        curl.chmod(0o755)
        self.bin_dir = bin_dir
        self.payload = root / "syft.tar.gz"
        self.args_file = root / "curl.args"
        self.ran = root / "ran"
        self.dest = root / "dest"

    def write_lock(self, sha256):
        (self.tool / "syft.lock").write_text(
            "SYFT_VERSION=9.9.9\n"
            "SYFT_ASSET=syft_9.9.9_linux_amd64.tar.gz\n"
            f"SYFT_SHA256={sha256}\n",
            encoding="utf-8",
        )

    def run_script(self, data):
        self.payload.write_bytes(data)
        env = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "STUB_PAYLOAD": str(self.payload),
            "STUB_ARGS": str(self.args_file),
            "STUB_RAN": str(self.ran),
        }
        res = subprocess.run(
            ["bash", str(self.script), str(self.dest)],
            capture_output=True, text=True, env=env, cwd=self.tmp.name,
        )
        return res.returncode, res.stdout + res.stderr

    def test_verified_archive_installs_mode_0500_with_hardened_curl_flags(self):
        archive = make_tar([("syft", GOOD_BINARY, tarfile.REGTYPE)])
        self.write_lock(hashlib.sha256(archive).hexdigest())
        code, out = self.run_script(archive)
        self.assertEqual(code, 0, out)
        self.assertTrue(self.ran.exists())
        self.assertEqual(stat.S_IMODE((self.dest / "syft").stat().st_mode), 0o500)
        args = self.args_file.read_text(encoding="utf-8").splitlines()
        for flag in ("--fail", "--proto", "--proto-redir", "=https", "--tlsv1.2", "--max-filesize", "--retry"):
            self.assertIn(flag, args)

    def test_mismatched_digest_is_refused(self):
        archive = make_tar([("syft", GOOD_BINARY, tarfile.REGTYPE)])
        self.write_lock("0" * 64)
        code, out = self.run_script(archive)
        self.assertNotEqual(code, 0)
        self.assertFalse(self.ran.exists())
        self.assertFalse((self.dest / "syft").exists())

    def test_symlink_member_named_syft_is_refused(self):
        archive = make_tar([("syft", b"", tarfile.SYMTYPE)])
        self.write_lock(hashlib.sha256(archive).hexdigest())
        code, out = self.run_script(archive)
        self.assertNotEqual(code, 0)
        self.assertIn("invalid syft executable", out)
        self.assertFalse(self.ran.exists())

    def test_mismatched_version_is_refused(self):
        wrong_bin = b'#!/bin/sh\necho "syft 9.9.90"\n'
        archive = make_tar([("syft", wrong_bin, tarfile.REGTYPE)])
        self.write_lock(hashlib.sha256(archive).hexdigest())
        code, out = self.run_script(archive)
        self.assertNotEqual(code, 0)
        self.assertIn("unexpected syft version", out)
        self.assertFalse((self.dest / "syft").exists())


if __name__ == "__main__":
    unittest.main()
