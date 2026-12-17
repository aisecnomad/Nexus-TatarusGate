"""Check the Debian archive with the native package tools on the amd64 builder."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engineering_deb as deb
import evaluation_bundle as bundle

REVISION = "a" * 40


class EngineeringDeb(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory(prefix="deb test ")))
        self.prefix = self.work / "evaluation"
        (self.prefix / "bin").mkdir(parents=True)
        shutil.copyfile(bundle.ROOT / "LICENSE", self.prefix / "LICENSE")
        # A small dynamically linked ELF fixture keeps the real dpkg checks cheap.
        for name in bundle.SERVICES:
            shutil.copyfile("/usr/bin/true", self.prefix / "bin" / name)
        self.manifest = self.prefix / bundle.MANIFEST
        self.manifest.write_bytes(bundle.manifest(self.prefix, REVISION))
        self.output = self.work / deb.FILENAME

    def members(self, archive):
        data = subprocess.check_output(["dpkg-deb", archive, self.output])
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            for member in tar:
                self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))
                if member.isdir():
                    self.assertEqual(member.mode, 0o755)
                    continue
                self.assertTrue(member.isreg())
                self.assertEqual(member.mode, 0o755 if member.name.startswith("./usr/bin/") else 0o644)
                yield member.name, tar.extractfile(member).read()

    def test_real_archive_is_reproducible_and_contains_only_the_allowlist(self):
        (self.prefix / "bin" / "extra").write_text("outside package")
        (self.prefix / "DEBIAN").mkdir()
        (self.prefix / "DEBIAN/postinst").write_text("outside package")
        digest = deb.build(self.prefix, self.output)
        self.assertEqual(digest, hashlib.sha256(self.output.read_bytes()).hexdigest())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)

        control, = self.members("--ctrl-tarfile")
        self.assertEqual(control[0], "./control")
        fields = control[1].decode().splitlines()
        self.assertIn("Package: tatarusgate", fields)
        self.assertIn("Version: 0.1.0~1a.1", fields)
        self.assertIn("Architecture: amd64", fields)
        self.assertIn("X-TatarusGate-Release-Authorized: no", fields)
        self.assertIn(f"X-TatarusGate-Revision: {REVISION}", fields)
        self.assertTrue(any(f.startswith("Depends: libc6") for f in fields))

        docs = "./usr/share/doc/tatarusgate"
        contents = dict(self.members("--fsys-tarfile"))
        self.assertEqual(contents.pop(f"{docs}/evaluation.json"), self.manifest.read_bytes())
        self.assertEqual(contents.pop(f"{docs}/copyright"), (bundle.ROOT / "LICENSE").read_bytes())
        self.assertIn(REVISION.encode(), contents.pop(f"{docs}/README.Debian"))
        self.assertEqual(contents, {f"./usr/bin/{n}": (self.prefix / "bin" / n).read_bytes()
                                    for n in bundle.SERVICES})

        for path in (self.prefix / "bin").iterdir():
            path.chmod(0o755)
            os.utime(path, (123, 456))
        second = self.work / "other.deb"
        old = os.umask(0o077)
        try:
            self.assertEqual(deb.build(self.prefix, second), digest)
        finally:
            os.umask(old)
        self.assertEqual(self.output.read_bytes(), second.read_bytes())

    def test_modified_payload_and_forged_release_status_are_refused(self):
        data = self.manifest.read_bytes()
        self.manifest.write_bytes(data.replace(b"false", b"true"))
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            deb.build(self.prefix, self.output)
        self.manifest.write_bytes(data)
        (self.prefix / "bin/tatarusctl").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "manifest mismatch"):
            deb.build(self.prefix, self.output)
        self.assertFalse(self.output.exists())

    def test_links_and_non_elf_payloads_are_refused(self):
        binary = self.prefix / "bin/tatarusctl"
        binary.rename(self.work / "moved")
        binary.symlink_to(self.work / "moved")
        with self.assertRaises(OSError):
            deb.build(self.prefix, self.output)
        binary.unlink()
        binary.write_bytes(b"#!/bin/sh\nexit 0\n")
        self.manifest.write_bytes(bundle.manifest(self.prefix, REVISION))
        with self.assertRaises((ValueError, subprocess.CalledProcessError)):
            deb.build(self.prefix, self.output)
        self.assertFalse(self.output.exists())

    def test_no_overwrite_or_partial_deb(self):
        with mock.patch.object(deb, "dependencies", return_value="libc6"), \
                mock.patch.object(deb.subprocess, "run", side_effect=subprocess.CalledProcessError(1, [])):
            with self.assertRaises(subprocess.CalledProcessError):
                deb.build(self.prefix, self.output)
        self.assertFalse(self.output.exists())
        self.output.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "new output"):
            deb.build(self.prefix, self.output)
        self.assertEqual(self.output.read_bytes(), b"keep")

    def test_command_checks_archive_before_packaging(self):
        archive = self.work / "input.tar"
        digest = bundle.pack(self.prefix, REVISION, archive)
        for revision, sha in [(REVISION, "0" * 64), ("0" * 40, digest)]:
            result = subprocess.run(
                [sys.executable, "-I", "-B", deb.__file__, archive, self.output,
                 "--revision", revision, "--sha256", sha], capture_output=True, text=True
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("Debian package refused", result.stderr)
            self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
