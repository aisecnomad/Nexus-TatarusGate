"""Check Docker and OCI image identity without running a container runtime."""

import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

CONVERTER = Path(__file__).resolve().parents[3] / "deploy/distribution/oci-archive.py"
OCI = "application/vnd.oci.image.manifest.v1+json"
DOCKER = "application/vnd.docker.distribution.manifest.v2+json"
TAG = "example.invalid/fixture:1"


class ImageExport(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "docker.tar"
        self.out = self.root / "output.tar"
        self.convert = runpy.run_path(str(CONVERTER))["write_layout"]

    def exported(self, media_type, **overrides):
        with tarfile.open(self.source, "w") as archive:
            def store(data, name=None):
                raw = json.dumps(data).encode()
                digest = hashlib.sha256(raw).hexdigest()
                entry = tarfile.TarInfo(name or "blobs/sha256/" + digest)
                entry.size = len(raw)
                archive.addfile(entry, io.BytesIO(raw))
                return {"digest": "sha256:" + digest, "size": len(raw)}

            config = store({"os": "linux", "architecture": "amd64"})
            manifest = store({"schemaVersion": 2, "mediaType": media_type,
                              "config": config, "layers": [store("payload")], **overrides})
            store({"imageLayoutVersion": "1.0.0"}, "oci-layout")
            store({"schemaVersion": 2, "manifests": [{**manifest, "mediaType": media_type}]},
                  "index.json")
        return manifest["digest"], config["digest"]

    def test_buildx_can_address_the_same_image_by_config_or_manifest(self):
        for media in (OCI, DOCKER):
            manifest, config = self.exported(media)
            for tested in (config, manifest):
                with self.subTest(media=media, tested=tested):
                    self.assertEqual(self.convert(self.source, self.out, TAG, tested, config), manifest)
                    with tarfile.open(self.out) as result:
                        descriptor, = json.load(result.extractfile("index.json"))["manifests"]
                        self.assertEqual(descriptor["digest"], manifest)
                        self.assertEqual(descriptor["mediaType"], media)
                    self.out.unlink()

    def test_metadata_cannot_substitute_a_different_build(self):
        manifest, config = self.exported(DOCKER)
        other = "sha256:" + "0" * 64
        for tested, built in ((manifest, other), (other, config), (config, manifest)):
            with self.subTest(tested=tested, built=built), self.assertRaises(SystemExit):
                self.convert(self.source, self.out, TAG, tested, built)
            self.assertFalse(self.out.exists())

    def test_unknown_format_or_inconsistent_descriptor_is_refused(self):
        for media, changes in (("unknown", {}), (DOCKER, {"schemaVersion": 1}),
                               (DOCKER, {"mediaType": OCI})):
            manifest, config = self.exported(media, **changes)
            with self.subTest(media=media, changes=changes), self.assertRaises(SystemExit):
                self.convert(self.source, self.out, TAG, manifest, config)
            self.assertFalse(self.out.exists())
