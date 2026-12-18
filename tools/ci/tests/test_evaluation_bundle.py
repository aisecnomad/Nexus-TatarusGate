"""Exercise the unsigned evaluation package independently of the release gates."""

import hashlib
import json
import os
import shlex
from pathlib import Path
import sys
import tarfile
import tempfile
import tomllib
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evaluation_bundle as bundle

REVISION = "f" * 40


class BuildRecipe(unittest.TestCase):
    @mock.patch.dict(os.environ, {"RUSTFLAGS": "--cfg=custom", "RUSTC_WRAPPER": "wrapper"})
    @mock.patch.object(bundle.subprocess, "run")
    @mock.patch.object(bundle.subprocess, "check_output")
    def test_frozen_build_with_pinned_host_and_fixed_targets(self, output, run):
        channel = tomllib.loads((bundle.ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        output.side_effect = ["host: other", f"host: {bundle.TARGET}\nrelease: {channel}", "1234"]
        target = Path("/fresh build/target")
        with self.assertRaisesRegex(ValueError, "pinned Rust"):
            bundle.compile_services(target)
        run.assert_not_called()
        self.assertEqual(bundle.compile_services(target), target / bundle.TARGET / "release")
        command = run.call_args.args[0]
        self.assertEqual(command[:7], ["cargo", "build", "--frozen", "--release", "--target",
                                      bundle.TARGET, "--target-dir"])
        self.assertEqual(command[7], target)
        self.assertEqual(command[8:], [item for name in bundle.SERVICES for item in ("-p", name, "--bin", name)])
        env = run.call_args.kwargs["env"]
        self.assertNotIn("RUSTFLAGS", env)
        self.assertNotIn("RUSTC_WRAPPER", env)
        self.assertEqual(env["SOURCE_DATE_EPOCH"], "1234")
        self.assertEqual(env["CC_SHELL_ESCAPED_FLAGS"], "1")
        self.assertIn("-ffile-prefix-map=/fresh build/target=/target", shlex.split(env["CFLAGS"]))
        self.assertIn("--remap-path-prefix=/fresh build/target=/target", env["CARGO_ENCODED_RUSTFLAGS"])


class EvaluationBundle(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.binaries = self.work / "binaries"
        self.binaries.mkdir()
        for service in bundle.SERVICES:
            (self.binaries / service).write_bytes(service.encode())
        self.outputs = self.enterContext(mock.patch.object(bundle, "compile_services", return_value=self.binaries))
        self.source = self.enterContext(mock.patch.object(bundle, "source", return_value={"revision": REVISION}))
        self.archive = self.work / "evaluation.tar"
        self.prefix = self.work / "installed"
        self.digest = bundle.build(self.archive, REVISION)

    def test_deterministic_bytes_and_private_installation(self):
        for path in self.binaries.iterdir():
            path.chmod(0o600)
            os.utime(path, (100, 100))
        second = self.work / "second.tar"
        self.assertEqual(bundle.build(second, REVISION), self.digest)
        self.assertEqual(second.read_bytes(), self.archive.read_bytes())
        self.assertEqual(hashlib.sha256(second.read_bytes()).hexdigest(), self.digest)
        bundle.verify(self.archive, REVISION, self.digest)
        self.assertFalse(self.prefix.exists())
        bundle.verify(self.archive, REVISION, self.digest, self.prefix)
        self.assertEqual(self.prefix.stat().st_mode & 0o777, 0o700)
        record = json.loads((self.prefix / "evaluation.json").read_bytes())
        self.assertIs(record["release_authorized"], False)
        self.assertEqual(record["revision"], REVISION)
        for name in bundle.SERVICES:
            installed = self.prefix / "bin" / name
            self.assertEqual(installed.read_bytes(), name.encode())
            self.assertEqual(installed.stat().st_mode & 0o777, 0o755)
            self.assertEqual(record["sha256"][f"bin/{name}"], hashlib.sha256(name.encode()).hexdigest())
        with tarfile.open(self.archive) as archive:
            self.assertEqual(archive.getnames(), list(bundle.MEMBERS))
            self.assertTrue(all(m.mtime == m.uid == m.gid == 0 for m in archive))

    def test_no_overwrites_or_following_links(self):
        with self.assertRaisesRegex(ValueError, "new output"):
            bundle.build(self.archive, REVISION)
        self.prefix.mkdir()
        (self.prefix / "keep").touch()
        with self.assertRaises(FileExistsError):
            bundle.verify(self.archive, REVISION, self.digest, self.prefix)
        self.assertEqual(list(self.prefix.iterdir()), [self.prefix / "keep"])
        alias = self.work / "alias"
        alias.symlink_to(self.archive)
        with self.assertRaises(OSError):
            bundle.verify(alias, REVISION, self.digest)
        alias.unlink()
        alias.symlink_to(self.prefix)
        with self.assertRaises(FileExistsError):
            bundle.verify(self.archive, REVISION, self.digest, alias)

    def test_revision_and_digest_required_even_for_intact_archive(self):
        for revision, digest in (("HEAD", self.digest), ("d" * 40, self.digest), (REVISION, "0" * 64)):
            with self.subTest(revision=revision), self.assertRaises(ValueError):
                bundle.verify(self.archive, revision, digest, self.prefix)
            self.assertFalse(self.prefix.exists())

    def test_inconsistent_or_noncanonical_input_is_refused_before_install(self):
        with tarfile.open(self.archive) as archive:
            member = archive.getmember("bin/tatarusctl")
        data = self.archive.read_bytes()
        offset = member.offset_data
        alias = tarfile.TarInfo(member.name)
        alias.type = tarfile.SYMTYPE
        alias.linkname = "LICENSE"
        for case, altered in {
            "different bytes under the same manifest": data[:offset] + b"X" + data[offset + 1:],
            "file missing": data[:member.offset] + data[member.offset_data + 512:],
            "link": data[:member.offset] + alias.tobuf() + data[offset:],
            "short": data[:offset + 1],
            "missing trailer": data[:-1],
            "extra data": data + b"unexpected",
        }.items():
            with self.subTest(case=case):
                self.archive.write_bytes(altered)
                with self.assertRaises((ValueError, tarfile.TarError)):
                    bundle.verify(self.archive, REVISION, hashlib.sha256(altered).hexdigest(), self.prefix)
                self.assertFalse(self.prefix.exists())

    def test_changed_sources_and_incomplete_builds_leave_no_archive(self):
        other = self.work / "other.tar"
        self.source.side_effect = [{"revision": REVISION}, {"revision": "changed"}]
        with self.assertRaisesRegex(ValueError, "changed"):
            bundle.build(other, REVISION)
        self.assertFalse(other.exists())
        self.source.side_effect = None
        (self.binaries / "tatarusctl").unlink()
        with self.assertRaises(FileNotFoundError):
            bundle.build(other, REVISION)
        self.assertFalse(other.exists())


if __name__ == "__main__":
    unittest.main()
