"""Verify the disposable OCI derivative without a daemon, network access or extraction."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import write_image as image


PROGRAMS = {"probe/harness": b"synthetic harness", "probe/envoy": b"synthetic proxy"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def add(archive, name, data, mode=0o644):
    member = tarfile.TarInfo(name)
    member.mode = mode
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


def descriptor(media, data):
    return {"mediaType": media, "size": len(data), "digest": "sha256:" + sha(data)}


def payload():
    result = io.BytesIO()
    with tarfile.open(fileobj=result, mode="w:") as layer:
        add(layer, "usr/local/bin/tatarus-connector", b"candidate connector", 0o555)
    return result.getvalue()


def candidate(path, *, docker=False, compressed=False, arch="amd64", wrong_diff=False):
    """Exercise the same single-image export conversion used by build-image.sh."""
    raw = payload()
    packed = gzip.compress(raw, mtime=0) if compressed else raw
    layer_type = image.DOCKER + "image.rootfs.diff.tar" if docker else image.RAW
    if compressed:
        layer_type += ".gzip" if docker else "+gzip"
    config_type = image.DOCKER + "container.image.v1+json" if docker else image.OCI + "config.v1+json"
    media = image.DOCKER + "distribution.manifest.v2+json" if docker else image.OCI + "manifest.v1+json"
    diff = "sha256:" + sha(b"wrong" if wrong_diff else raw)
    config = json.dumps({
        "config": {"User": "65532:65532", "Labels": {"version": "release"}, "Cmd": ["--help"],
                   "Entrypoint": ["/usr/local/bin/tatarusctl"], "Env": ["MARKER=original"]},
        "rootfs": {"type": "layers", "diff_ids": [diff]},
        "os": "linux", "architecture": arch,
    }).encode()
    manifest = json.dumps({"mediaType": media, "schemaVersion": 2, "config": descriptor(config_type, config),
                           "layers": [descriptor(layer_type, packed)]}).encode()
    desc = descriptor(media, manifest)
    export = path.with_suffix(".export")
    with tarfile.open(export, "w:") as archive:
        add(archive, "oci-layout", json.dumps(image.LAYOUT).encode())
        add(archive, "index.json", json.dumps({"schemaVersion": 2, "manifests": [desc]}).encode())
        for body in (manifest, config, packed):
            add(archive, "blobs/sha256/" + sha(body), body)
    if arch == "amd64":
        writer = runpy.run_path(str(image.REPO / "deploy/distribution/oci-archive.py"))["write_layout"]
        writer(export, path, image.SERVICE + ":release", desc["digest"])
    else:
        export.rename(path)
    return image.SERVICE + "@" + desc["digest"], (manifest, config, packed)


class WriteImage(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.archive = self.directory / "service.tar"
        self.output = self.directory / "probe.tar"
        self.envoy = self.directory / "envoy"
        self.harness = self.directory / "harness"
        self.envoy.write_bytes(PROGRAMS["probe/envoy"])
        self.harness.write_bytes(PROGRAMS["probe/harness"])
        self.pin = self.directory / "examples/envoy-baseline/main.go"
        self.pin.parent.mkdir(parents=True)
        self.pin.write_text(f'\tenvoySHA = "{sha(self.envoy.read_bytes())}"\n', encoding="ascii")

    def build(self, reference):
        with patch.object(image, "REPO", self.directory):
            return image.build(self.archive, reference, self.harness, self.envoy, self.output)

    def blob(self, archive, desc):
        raw = archive.extractfile("blobs/sha256/" + desc["digest"][7:]).read()
        self.assertEqual(len(raw), desc["size"])
        self.assertEqual("sha256:" + sha(raw), desc["digest"])
        return raw

    def verify_derivative(self, **options):
        reference, (_, _, original) = candidate(self.archive, **options)
        before = self.archive.read_bytes()
        result = self.build(reference)
        self.assertEqual(before, self.archive.read_bytes())
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        with tarfile.open(self.output, "r:") as archive:
            self.assertEqual(len(archive.getmembers()), 6)
            index = json.load(archive.extractfile("index.json"))
            entry, = index["manifests"]
            self.assertEqual(result, {"image": image.IMAGE + "@" + entry["digest"],
                                      "harness_sha256": sha(self.harness.read_bytes()),
                                      "envoy_sha256": sha(self.envoy.read_bytes())})
            self.assertEqual(entry["annotations"]["io.containerd.image.name"], image.IMAGE + ":probe")
            self.assertEqual(entry["platform"], {"os": "linux", "architecture": "amd64"})
            manifest = json.loads(self.blob(archive, entry))
            base, probe = manifest["layers"]
            self.assertEqual(self.blob(archive, base), original)
            self.assertEqual(probe["mediaType"], image.RAW)
            config = json.loads(self.blob(archive, manifest["config"]))
            self.assertEqual(config, {**entry["platform"], "config": {"User": "65532:65532"},
                                      "rootfs": {"type": "layers", "diff_ids": [
                                          "sha256:" + sha(payload()), probe["digest"]]}})
            with tarfile.open(fileobj=io.BytesIO(self.blob(archive, probe)), mode="r:") as layer:
                self.assertEqual(layer.getnames(), list(PROGRAMS))
                for member in layer:
                    self.assertTrue(member.isfile())
                    self.assertEqual((member.mode, member.uid, member.gid, member.mtime), (0o555, 0, 0, 0))
                    self.assertEqual(layer.extractfile(member).read(), PROGRAMS[member.name])
        first, self.output = self.output, self.directory / "second.tar"
        self.assertEqual(self.build(reference), result)
        self.assertEqual(first.read_bytes(), self.output.read_bytes())

    def test_raw_oci(self):
        self.verify_derivative()

    def test_compressed_docker(self):
        self.verify_derivative(docker=True, compressed=True)

    def test_manifest_config_and_layer_corruption_cannot_publish(self):
        reference, bodies = candidate(self.archive)
        original = self.archive.read_bytes()
        for body in bodies:
            with self.subTest(digest=sha(body)):
                self.archive.write_bytes(original.replace(body, b"!" + body[1:], 1))
                with self.assertRaises(ValueError):
                    self.build(reference)
                self.assertFalse(self.output.exists())

    def test_rejects_pinned_but_inconsistent_compressed_filesystem(self):
        reference, _ = candidate(self.archive, compressed=True, wrong_diff=True)
        with self.assertRaisesRegex(ValueError, "filesystem layer"):
            self.build(reference)
        self.assertFalse(self.output.exists())

    def test_rejects_wrong_platform(self):
        reference, _ = candidate(self.archive, arch="arm64")
        with self.assertRaisesRegex(ValueError, "platform"):
            self.build(reference)
        self.assertFalse(self.output.exists())

    def test_rejects_wrong_reference_and_unreviewed_envoy(self):
        reference, _ = candidate(self.archive)
        for wrong in (image.SERVICE + "@sha256:" + "0" * 64, reference.replace("aisecnomad", "other")):
            with self.assertRaises(ValueError):
                self.build(wrong)
        self.envoy.write_bytes(b"different proxy")
        with self.assertRaisesRegex(ValueError, "Envoy"):
            self.build(reference)
        self.assertFalse(self.output.exists())

    def test_rejects_duplicate_layout_and_symlinks(self):
        reference, _ = candidate(self.archive)
        self.harness.unlink()
        self.harness.symlink_to(self.envoy)
        with self.assertRaises(OSError):
            self.build(reference)
        self.harness.unlink()
        self.harness.write_bytes(b"test")
        with tarfile.open(self.archive, "a:") as source:
            add(source, "index.json", b"{}")
        with self.assertRaisesRegex(ValueError, "archive member"):
            self.build(reference)
        self.assertFalse(self.output.exists())

    def test_never_replaces_an_existing_destination(self):
        reference, _ = candidate(self.archive)
        self.output.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            self.build(reference)
        self.assertEqual(self.output.read_bytes(), b"existing")
        self.output.unlink()
        self.output.symlink_to("absent")
        with self.assertRaises(FileExistsError):
            self.build(reference)
        self.assertFalse((self.directory / "absent").exists())


if __name__ == "__main__":
    unittest.main()
