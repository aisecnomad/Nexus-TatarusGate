"""Offline checks of image contents, chart normalization and distribution integrity."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import engineering_distribution as dist
import engineering_image as image
import evaluation_bundle as bundle

REV = "e" * 40


class EngineeringArtifacts(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.src = self.tmp / "verified"
        (self.src / "bin").mkdir(parents=True)
        (self.src / "LICENSE").write_bytes((bundle.ROOT / "LICENSE").read_bytes())
        for name in bundle.SERVICES:
            (self.src / "bin" / name).write_bytes(name.encode("ascii"))
        (self.src / bundle.MANIFEST).write_bytes(bundle.manifest(self.src, REV))

    @mock.patch.object(image, "runtime", return_value={"lib/test": b"runtime"})
    def test_oci_docker_and_direct_binaries_agree(self, _runtime):
        first, second = self.tmp / "one", self.tmp / "two"
        (self.src / "unexpected").write_bytes(b"not part of the distribution")
        identity = image.assemble(self.src, REV, first)
        image.assemble(self.src, REV, second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            def read(name):
                return archive.extractfile(name).read()

            def checked(desc):
                data = read(image.blob(desc))
                self.assertEqual(desc["size"], len(data))
                self.assertEqual(desc["digest"], "sha256:" + hashlib.sha256(data).hexdigest())
                return data

            self.assertEqual(json.loads(read("oci-layout"))["imageLayoutVersion"], "1.0.0")
            entry, = json.loads(read("index.json"))["manifests"]
            self.assertEqual(identity["manifest"], entry["digest"])
            manifest = json.loads(checked(entry))
            cfg = json.loads(checked(manifest["config"]))
            self.assertEqual(identity["config"], manifest["config"]["digest"])
            self.assertEqual(cfg["config"]["User"], "65532:65532")
            labels = cfg["config"]["Labels"]
            self.assertEqual(labels["io.tatarusgate.release-authorized"], "false")
            self.assertEqual(labels["org.opencontainers.image.revision"], REV)
            layer, = manifest["layers"]
            legacy, = json.loads(read("manifest.json"))
            self.assertEqual(legacy["Config"], image.blob(manifest["config"]))
            self.assertEqual(legacy["Layers"], [image.blob(layer)])
            raw = gzip.decompress(checked(layer))
            self.assertEqual(cfg["rootfs"]["diff_ids"], ["sha256:" + hashlib.sha256(raw).hexdigest()])
        with tarfile.open(fileobj=io.BytesIO(raw)) as fs:
            self.assertEqual(set(fs.getnames()), {"usr/local/bin/" + n for n in bundle.SERVICES} | {
                "lib/test", "tmp", "usr/share/tatarusgate/evaluation.json",
                "usr/share/tatarusgate/release-1a.cedar", "usr/share/tatarusgate/LICENSE"})
            for name in bundle.SERVICES:
                member = fs.getmember("usr/local/bin/" + name)
                self.assertEqual(member.mode, 0o755)
                self.assertEqual(fs.extractfile(member).read(), (self.src / "bin" / name).read_bytes())

    @mock.patch.object(image, "runtime")
    def test_no_image_from_stale_binaries(self, runtime):
        (self.src / "bin/tatarusctl").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            image.assemble(self.src, REV, self.tmp / "archive")
        runtime.assert_not_called()

    @mock.patch.object(image.subprocess, "check_output")
    def test_pinned_runtime_only(self, call):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as tar:
            image.add(tar, next(iter(image.RUNTIME)), b"unreviewed runtime")
        call.return_value = data.getvalue()
        with self.assertRaisesRegex(ValueError, "runtime mismatch"):
            image.runtime()
        command = call.call_args.args[0]
        for flag in (image.BASE, "--network=none", "--read-only", "--cap-drop=ALL"):
            self.assertIn(flag, command)

    def test_chart_bytes_ignore_timestamps_and_refuse_ambiguous_paths(self):
        contents = ["Chart.yaml", "values.yaml", "values.schema.json"]
        def chart(index, members):
            src, out = self.tmp / f"src{index}", self.tmp / f"out{index}"
            with tarfile.open(src, "w:gz") as archive:
                for name in members:
                    info = tarfile.TarInfo("tatarusgate/" + name)
                    info.mtime = index
                    archive.addfile(info)
            dist.normalize_chart(src, out)
            return out.read_bytes()

        self.assertEqual(chart(1, contents), chart(2, reversed(contents)))
        for index, extra in enumerate(["../other", "values.yaml", "./shadow"], start=3):
            with self.assertRaises(ValueError):
                chart(index, [*contents, extra])

    def test_chart_rejects_an_invalid_oci_manifest_before_packaging(self):
        for digest in ("sha256:" + "0" * 64, "f" * 64, "sha256:" + "f" * 64 + "\n"):
            with self.subTest(digest=digest), self.assertRaisesRegex(ValueError, "OCI manifest"):
                dist.package_chart(self.src, digest)
            self.assertFalse((self.src / dist.VALUES).exists())

    def distribution(self):
        for name in dist.FILES:
            path = self.src / name
            if not path.exists():
                path.write_bytes(image.FLOOR.read_bytes() if path.name == image.FLOOR.name else b"fixture")
        pins = dist.sums(self.src)
        (self.src / dist.SUMS).write_bytes(pins)
        return hashlib.sha256(pins).hexdigest()

    def test_pins_bind_all_source_and_artifacts(self):
        digest = self.distribution()
        self.assertEqual(dist.verify(self.src, REV, digest), digest)
        with self.assertRaises(ValueError):
            dist.verify(self.src, "f" * 40, digest)
        (self.src / dist.HELM_PACKAGE).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "artifact digest"):
            dist.verify(self.src, REV, digest)
        (self.src / dist.SUMS).write_bytes(dist.sums(self.src))
        with self.assertRaisesRegex(ValueError, "checksum list"):
            dist.verify(self.src, REV, digest)

    def test_reject_extra_files_and_links(self):
        digest = self.distribution()
        extra = self.src / "extra"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "file set"):
            dist.verify(self.src, REV, digest)
        other = self.tmp / "elsewhere"
        extra.rename(other)
        package = self.src / dist.deb.FILENAME
        package.rename(self.tmp / "original")
        package.symlink_to(self.tmp / "original")
        with self.assertRaisesRegex(ValueError, "invalid artifact"):
            dist.verify(self.src, REV, digest)

    def test_refuse_existing_output_and_irrelevant_digest(self):
        with self.assertRaisesRegex(ValueError, "new output"):
            dist.build(self.src, REV)
        with self.assertRaisesRegex(ValueError, "supply both"):
            dist.build(self.tmp / "build", REV, checksum="a" * 64)


if __name__ == "__main__":
    unittest.main()
