"""Distribution boundary, deterministic archive and OCI subject regression tests."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import package_candidate as packaging


def runtime_layer():
    header = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00"
    return packaging.tar_bytes({"usr/lib/x86_64-linux-gnu/" + name: (header + name.encode(), 0o755)
                                for name in packaging.RUNTIME_LIBRARIES}, 1700000000)


class Packaging(unittest.TestCase):
    def test_container_template_names_the_locked_runtime_digest(self):
        base = packaging.runtime_policy()["image"]
        template = packaging.container_template(base)
        self.assertEqual(template.splitlines()[1], "FROM " + base)
        self.assertIn("@sha256:", base)
        with self.assertRaises(ValueError):
            packaging.container_template("gcr.io/distroless/cc-debian13:nonroot")
        with self.assertRaises(ValueError):
            packaging.container_template("@BASE@")

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "candidate"
        self.source.mkdir()
        for name in ("binaries", "attachments"):
            (self.source / name).mkdir()
        pins = packaging.builder.gate.read_lock(packaging.builder.rebuild.HERE / "release.lock")
        inventory = {"schema": packaging.builder.ENGINEERING,
                     "repository": pins["RELEASE_SOURCE_REPOSITORY"],
                     "repository_id": pins["RELEASE_SOURCE_REPOSITORY_ID"],
                     "owner_id": pins["RELEASE_SOURCE_OWNER_ID"],
                     "commit": "a" * 40, "sha256": {}}
        sboms = {}
        for name in packaging.candidate.BINARIES:
            binary = b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00" + name.encode()
            inventory["sha256"][name] = packaging.sha(binary)
            (self.source / "binaries" / name).write_bytes(binary)
            bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                   "metadata": {"component": {
                       "bom-ref": f"app:{name}@0.1.0", "type": "application", "name": name, "version": "0.1.0",
                       "hashes": [{"alg": "SHA-256", "content": packaging.sha(binary)}],
                   }},
                   "components": [{
                       "bom-ref": "pkg:cargo/test-dependency@1.0", "type": "library",
                       "name": "test-dependency", "version": "1.0",
                       "purl": "pkg:cargo/test-dependency@1.0",
                       "hashes": [{"alg": "SHA-256", "content": "b" * 64}],
                       "licenses": [{"expression": "MIT"}],
                   }],
                   "dependencies": [{"ref": f"app:{name}@0.1.0", "dependsOn": ["pkg:cargo/test-dependency@1.0"]}]}
            data = packaging.candidate.encode(bom)
            sboms[name] = packaging.sha(data)
            (self.source / "attachments" / (name + ".cdx.json")).write_bytes(data)
        record = {"schema": packaging.builder.SCHEMA, "status": "unsigned-unqualified",
                  "target": packaging.builder.TARGET, "source_date_epoch": "1700000000",
                  "build": inventory, "unsigned_sbom_sha256": sboms, "rustc": "rustc 1.100.0", "cargo": "cargo 1.100.0"}
        (self.source / "build.json").write_bytes(packaging.candidate.encode(record))
        (self.source / "inventory.json").write_bytes(packaging.candidate.encode(inventory))
        self.output = self.root / "distribution"
        self.args = argparse.Namespace(candidate=self.source, output=self.output, version=None,
                                       images=False, docker_host=None)

    def build(self):
        return packaging.package(self.args)

    def test_reproducible_independent_of_source_permissions_and_mtimes(self):
        first = self.build()
        self.args.output = self.root / "second"
        for path in self.source.rglob("*"):
            os.utime(path, (1800000000, 1800000000))
            if path.is_file():
                path.chmod(0o700)
        second = self.build()
        self.assertEqual(first, second)
        self.assertEqual((self.output / "distribution.json").read_bytes(),
                         (self.args.output / "distribution.json").read_bytes())
        for name in first["sha256"]:
            self.assertEqual((self.output / name).read_bytes(), (self.args.output / name).read_bytes())

    def test_binary_archive_preserves_exact_subjects_and_metadata(self):
        record = self.build()
        archive = next(self.output.glob("*.tar.gz"))
        with tarfile.open(archive) as packed:
            names = set(packed.getnames())
            self.assertEqual({name for name in names if name.startswith("bin/")},
                             {"bin/" + name for name in packaging.candidate.BINARIES})
            self.assertEqual(json.load(packed.extractfile("share/tatarusgate/build.json")), record["build"])
            for name in packaging.candidate.BINARIES:
                member = packed.getmember("bin/" + name)
                self.assertEqual((member.mode, member.uid, member.gid, member.mtime),
                                 (0o555, 0, 0, 1700000000))
                self.assertEqual(packaging.sha(packed.extractfile(member).read()),
                                 record["build"]["build"]["sha256"][name])

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb unavailable")
    def test_debian_package_is_native_and_has_no_maintainer_scripts(self):
        self.build()
        archive = next(self.output.glob("*.deb"))
        info = subprocess.run(["dpkg-deb", "--info", archive], check=True, capture_output=True, text=True)
        self.assertIn("Package: tatarusgate", info.stdout)
        self.assertIn("Architecture: amd64", info.stdout)
        for script in ("preinst", "postinst", "prerm", "postrm"):
            self.assertNotIn(script, info.stdout)
        dest = self.root / "unpacked"
        subprocess.run(["dpkg-deb", "--extract", archive, dest], check=True)
        for name in packaging.candidate.BINARIES:
            self.assertEqual((dest / "usr/bin" / name).read_bytes(), (self.source / "binaries" / name).read_bytes())
        size = subprocess.check_output(["dpkg-deb", "--field", archive, "Installed-Size"], text=True)
        self.assertGreater(int(size), 0)
        expected = 1 + sum(1 if path.is_dir() else (path.stat().st_size + 1023) // 1024
                           for path in dest.rglob("*"))
        self.assertEqual(int(size), expected)

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb unavailable")
    def test_debian_installed_size_rounds_files_separately_and_counts_directories(self):
        files = {"usr/bin/one": (b"a" * 1024, 0o555),
                 "usr/bin/two": (b"b" * 1025, 0o555),
                 "usr/share/example/empty": (b"", 0o444)}
        archive = self.root / "size.deb"
        archive.write_bytes(packaging.deb_bytes(files, "0.1.0~pre1a.test", 1700000000))
        size = subprocess.check_output(["dpkg-deb", "--field", archive, "Installed-Size"], text=True)
        # 1 + 2 KiB of file contents, four parent directories and the root.
        self.assertEqual(size.strip(), "8")

    @unittest.skipUnless(shutil.which("dpkg-deb"), "dpkg-deb unavailable")
    def test_debian_package_explicitly_creates_install_directories(self):
        self.build()
        result = subprocess.run(["dpkg-deb", "--fsys-tarfile", next(self.output.glob("*.deb"))],
                                check=True, capture_output=True)
        with tarfile.open(fileobj=io.BytesIO(result.stdout)) as archive:
            entries = archive.getmembers()
        directories = {entry.name for entry in entries if entry.isdir()}
        self.assertTrue({"usr", "usr/bin", "usr/share", "usr/share/tatarusgate"} <= directories)
        for entry in entries:
            if entry.isfile():
                for parent in Path(entry.name).parents:
                    if str(parent) != ".":
                        self.assertIn(str(parent), directories)
            else:
                self.assertEqual((entry.type, entry.mode, entry.uid, entry.gid), (tarfile.DIRTYPE, 0o755, 0, 0))

    def test_hash_mismatch_refuses_all_output(self):
        (self.source / "binaries/tatarusctl").write_bytes(b"altered")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_sbom_tampering_refused(self):
        path = self.source / "attachments/tatarusctl.cdx.json"
        path.write_bytes(path.read_bytes().replace(b"test-dependency", b"other-dependency"))
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            self.build()
        self.assertFalse(self.output.exists())

    def test_extra_subject_and_symlink_refused(self):
        extra = self.source / "binaries/unreviewed"
        extra.write_bytes(b"unexpected")
        with self.assertRaisesRegex(ValueError, "subjects"):
            self.build()
        extra.unlink()
        original = self.source / "binaries/tatarusctl"
        original.rename(self.root / "saved")
        original.symlink_to(self.root / "saved")
        with self.assertRaisesRegex(ValueError, "symlinks"):
            self.build()

    def test_invalid_platform_and_release_schema_refused(self):
        path = self.source / "build.json"
        for key, value in (("target", "aarch64-unknown-linux-gnu"), ("status", "qualified")):
            record = json.loads(path.read_bytes())
            original = path.read_bytes()
            record[key] = value
            path.write_bytes(packaging.candidate.encode(record))
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "engineering candidate"):
                self.build()
            path.write_bytes(original)

    def test_version_cannot_inject_package_fields_or_dockerfile(self):
        for value in ("1.0\nRUN malicious", "1.0\nDepends: surprise", "../x", '1.0"', "1.0/evil", "1.0-"):
            self.args.version = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "version"):
                self.build()
            self.assertFalse(self.output.exists())

    def test_existing_output_preserved(self):
        self.output.mkdir()
        sentinel = self.output / "preserve"
        sentinel.write_bytes(b"existing")
        with self.assertRaisesRegex(ValueError, "must not exist"):
            self.build()
        self.assertEqual(sentinel.read_bytes(), b"existing")

    def test_symlink_parent_cannot_put_output_inside_checkout(self):
        link = self.root / "checkout-link"
        link.symlink_to(packaging.ROOT, target_is_directory=True)
        self.args.output = link / "unwanted-package-output"
        with self.assertRaisesRegex(ValueError, "outside the source checkout"):
            self.build()
        self.assertFalse(self.args.output.exists())

    def test_verifier_refuses_changed_missing_and_extra_files(self):
        self.build()
        path = next(self.output.glob("*.deb"))
        original = path.read_bytes()
        path.write_bytes(original + b"changed")
        with self.assertRaisesRegex(ValueError, "hash mismatch"):
            packaging.verify(self.output)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "file set"):
            packaging.verify(self.output)
        path.write_bytes(original)
        (self.output / "extra").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "file set"):
            packaging.verify(self.output)

    def rehash(self, path):
        manifest = json.loads((self.output / "distribution.json").read_bytes())
        manifest["sha256"][str(path.relative_to(self.output))] = packaging.builder.gate.sha256_file(path)
        (self.output / "distribution.json").write_bytes(packaging.candidate.encode(manifest))
        lines = "".join(digest + "  " + name + "\n" for name, digest in sorted(manifest["sha256"].items()))
        lines += packaging.builder.gate.sha256_file(self.output / "distribution.json") + "  distribution.json\n"
        (self.output / "SHA256SUMS").write_text(lines)

    def test_empty_self_consistent_distribution_cannot_pass(self):
        self.output.mkdir()
        (self.output / "distribution.json").write_bytes(packaging.candidate.encode({
            "schema": packaging.SCHEMA, "status": "unsigned-unqualified", "sha256": {}, "images": {}}))
        with self.assertRaisesRegex(ValueError, "invalid engineering distribution"):
            packaging.verify(self.output)

    def test_rehashed_wrong_archive_binary_still_refused(self):
        self.build()
        path = next(self.output.glob("*.tar.gz"))
        with tarfile.open(path) as archive:
            files = {entry.name: (archive.extractfile(entry).read(), entry.mode) for entry in archive.getmembers()}
        files["bin/tatarusctl"] = (b"wrong binary", 0o555)
        path.write_bytes(packaging.compressed(packaging.tar_bytes(files, 1700000000)))
        self.rehash(path)
        with self.assertRaisesRegex(ValueError, "package archive metadata differs"):
            packaging.verify(self.output)

    def test_rehashed_wrong_debian_binary_still_refused(self):
        record = self.build()
        with tarfile.open(next(self.output.glob("*.tar.gz"))) as archive:
            files = {"usr/" + entry.name: (archive.extractfile(entry).read(), entry.mode)
                     for entry in archive.getmembers()}
        files["usr/bin/tatarusctl"] = (b"wrong binary", 0o555)
        path = next(self.output.glob("*.deb"))
        path.write_bytes(packaging.deb_bytes(files, record["version"], record["source_date_epoch"]))
        self.rehash(path)
        with self.assertRaisesRegex(ValueError, "package archive metadata differs"):
            packaging.verify(self.output)

    def test_rehashed_wrong_debian_installed_size_still_refused(self):
        record = self.build()
        with tarfile.open(next(self.output.glob("*.tar.gz"))) as archive:
            files = {"usr/" + entry.name: (archive.extractfile(entry).read(), entry.mode)
                     for entry in archive.getmembers()}
        control = packaging.debian_control(record["version"], files)
        forged = b"\n".join(b"Installed-Size: 0" if line.startswith(b"Installed-Size: ") else line
                            for line in control.split(b"\n"))
        path = next(self.output.glob("*.deb"))
        with patch.object(packaging, "debian_control", return_value=forged):
            path.write_bytes(packaging.deb_bytes(files, record["version"], record["source_date_epoch"]))
        self.rehash(path)
        with self.assertRaisesRegex(ValueError, "package archive (metadata|payload) differs"):
            packaging.verify(self.output)

    def test_rehashed_wrong_context_binary_still_refused(self):
        self.build()
        path = self.output / "docker-contexts/tatarusctl/binary"
        path.write_bytes(b"wrong binary")
        self.rehash(path)
        with self.assertRaisesRegex(ValueError, "packaged binary differs"):
            packaging.verify(self.output)

    def test_context_has_only_verified_service_inputs_and_nonroot_entrypoint(self):
        self.build()
        for name in packaging.candidate.BINARIES:
            context = self.output / "docker-contexts" / name
            text = (context / "Dockerfile").read_text()
            self.assertIn("USER 65532:65532", text)
            self.assertIn('ENTRYPOINT ["/usr/local/bin/' + name + '"]', text)
            self.assertIn("CMD []", text)
            self.assertIn("@sha256:", text)
            self.assertNotIn("RUN ", text)
            self.assertEqual((context / "binary").read_bytes(), (self.source / "binaries" / name).read_bytes())

    def docker_archive(self, corrupt=False, zipped=False, base=True, with_runtime=True):
        layer = packaging.tar_bytes({"usr/local/bin/tatarusctl": (b"executable", 0o555)}, 1700000000)
        files = {"runtime.tar": runtime_layer()} if with_runtime else {}
        files["layer.tar"] = layer
        labels = {"org.opencontainers.image.revision": "a" * 40}
        if base:
            labels["org.opencontainers.image.base.name"] = packaging.runtime_policy()["image"]
        config = {"architecture": "amd64", "os": "linux", "rootfs": {
                  "type": "layers", "diff_ids": ["sha256:" + packaging.sha(raw) for raw in files.values()]},
                  "config": {"User": "65532:65532", "Entrypoint": ["/usr/local/bin/tatarusctl"], "Labels": labels}}
        manifest = [{"Config": "config.json", "Layers": list(files),
                     "RepoTags": ["tatarusgate-engineering/tatarusctl:" + "a" * 12]}]
        if corrupt:
            files["layer.tar"] += b"corruption"
        saved = self.root / "saved.tar"
        entries = {name: (gzip.compress(data, mtime=1234) if zipped else data, 0o644)
                   for name, data in files.items()}
        entries.update({"config.json": (json.dumps(config).encode(), 0o644),
                        "manifest.json": (json.dumps(manifest).encode(), 0o644)})
        saved.write_bytes(packaging.tar_bytes(entries, 1700000000))
        return saved, layer

    def test_gzip_and_plain_saves_produce_same_oci_and_both_verify(self):
        results = []
        for zipped in (False, True):
            saved, layer = self.docker_archive(zipped=zipped)
            archive = self.root / "docker.tar.gz"
            target = self.root / "image.oci.tar"
            packaging.docker_archive(saved, archive, 1700000000)
            packaging.docker_to_oci(saved, target, 1700000000)
            info = packaging.inspect_oci(target, "tatarusctl", "a" * 40)
            packaging.verify_docker(archive, info, "tatarusctl", "a" * 40, 1700000000)
            results.append(target.read_bytes())
        self.assertEqual(*results)
        for data in (gzip.compress(layer)[:-3], gzip.compress(b"other"), gzip.compress(layer)):
            with self.assertRaises(ValueError):
                packaging.docker_layer(data, "sha256:" + packaging.sha(layer), limit=100)

    def test_inspected_id_must_name_the_config_or_verified_source_manifest(self):
        saved, _ = self.docker_archive(zipped=True)
        with tarfile.open(saved) as tar:
            files = {m.name: (tar.extractfile(m).read(), 0o644) for m in tar}

        def descriptor(data):
            return {"digest": "sha256:" + packaging.sha(data), "size": len(data)}

        config = descriptor(files["config.json"][0])
        media = "application/vnd.docker.distribution.manifest.v2+json"
        source = {"schemaVersion": 2, "mediaType": media, "config": config,
                  "layers": [descriptor(files[name][0]) for name in ("runtime.tar", "layer.tar")]}
        raw = json.dumps(source).encode()
        ref = {**descriptor(raw), "mediaType": media}
        files["index.json"] = (json.dumps({"schemaVersion": 2, "manifests": [ref]}).encode(), 0o644)
        files["blobs/sha256/" + ref["digest"][7:]] = (raw, 0o644)
        saved.write_bytes(packaging.tar_bytes(files, 1700000000))
        target = self.root / "out.tar"
        for tested in (config["digest"], ref["digest"]):
            packaging.docker_to_oci(saved, target, 1700000000, tested_id=tested)
            result = packaging.inspect_oci(target, "tatarusctl", "a" * 40)
            self.assertEqual(result["image_config_digest"], config["digest"])
        with self.assertRaises(ValueError):
            packaging.docker_to_oci(saved, target, 1700000000, tested_id="sha256:" + "f" * 64)
        files["config.json"] = (files["config.json"][0] + b" ", 0o644)
        saved.write_bytes(packaging.tar_bytes(files, 1700000000))
        with self.assertRaisesRegex(ValueError, "differs from tested"):
            packaging.docker_to_oci(saved, target, 1700000000, tested_id=ref["digest"])

    def test_base_label_and_runtime_must_be_present(self):
        for options, reason in (({"base": False}, "runtime configuration"), ({"with_runtime": False}, "runtime libraries")):
            saved, _ = self.docker_archive(**options)
            target = self.root / "image.oci.tar"
            packaging.docker_to_oci(saved, target, 1700000000)
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, reason):
                packaging.inspect_oci(target, "tatarusctl", "a" * 40)

    def test_oci_export_cryptographically_binds_config_and_layers(self):
        saved, layer = self.docker_archive()
        target = self.root / "image.oci.tar"
        digest = packaging.docker_to_oci(saved, target, 1700000000)
        with tarfile.open(target) as archive:
            index = json.load(archive.extractfile("index.json"))
            descriptor = index["manifests"][0]
            self.assertEqual(descriptor["digest"], digest)
            data = archive.extractfile("blobs/sha256/" + digest.split(":")[1]).read()
            self.assertEqual("sha256:" + packaging.sha(data), digest)
            manifest = json.loads(data)
            layer_descriptor = manifest["layers"][-1]
            payload = archive.extractfile("blobs/sha256/" + layer_descriptor["digest"].split(":")[1]).read()
            self.assertEqual(packaging.sha(payload), layer_descriptor["digest"].split(":")[1])
            self.assertEqual(gzip.decompress(payload), layer)

    def test_oci_verifier_checks_graph_and_rejects_extra_content(self):
        saved, _ = self.docker_archive()
        target = self.root / "image.oci.tar"
        digest = packaging.docker_to_oci(saved, target, 1700000000)
        with tarfile.open(saved) as archive:
            config_digest = "sha256:" + packaging.sha(archive.extractfile("config.json").read())
        expected = {"manifest_digest": digest, "image_config_digest": config_digest}
        packaging.verify_oci(target, expected, "tatarusctl", "a" * 40)
        with self.assertRaisesRegex(ValueError, "runtime configuration"):
            packaging.verify_oci(target, expected, "tatarusctl", "b" * 40)
        with tarfile.open(target) as archive:
            contents = {member.name: (archive.extractfile(member).read(), 0o644)
                        for member in archive.getmembers()}
        contents["unexpected"] = (b"not part of the image", 0o644)
        target.write_bytes(packaging.tar_bytes(contents, 1700000000))
        with self.assertRaisesRegex(ValueError, "unexpected OCI members"):
            packaging.verify_oci(target, expected, "tatarusctl", "a" * 40)

    def test_docker_import_archive_is_reproducible_and_preserves_members(self):
        saved, layer = self.docker_archive()
        first, second = self.root / "one.tar.gz", self.root / "two.tar.gz"
        packaging.docker_archive(saved, first, 1700000000)
        packaging.docker_archive(saved, second, 1700000000)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        with tarfile.open(first) as archive:
            self.assertEqual(archive.extractfile("layer.tar").read(), layer)
            self.assertEqual(set(archive.getnames()), {"manifest.json", "config.json", "layer.tar", "runtime.tar"})

    def test_oci_file_hash_and_parent_permissions_are_checked(self):
        payload = {"usr/share/tatarusgate/build.json": (b"metadata", 0o444)}
        layer = packaging.tar_bytes(payload, 1700000000)
        seen = set()
        packaging.check_image_layer(layer, payload, seen)
        self.assertEqual(seen, set(payload))
        changed = packaging.tar_bytes({"usr/share/tatarusgate/build.json": (b"tampered", 0o444)}, 1700000000)
        seen = set(payload)
        packaging.check_image_layer(changed, payload, seen)
        self.assertFalse(seen)
        packaging.check_image_layer(layer, payload, seen)
        self.assertEqual(seen, set(payload))
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w") as archive:
            entry = tarfile.TarInfo("usr/share/tatarusgate")
            entry.type, entry.mode = tarfile.DIRTYPE, 0o444
            archive.addfile(entry)
        with self.assertRaisesRegex(ValueError, "not traversable"):
            packaging.check_image_layer(stream.getvalue(), payload, set())

    def test_whiteout_removes_verified_image_payload(self):
        payload = {"usr/bin/example": (b"binary", 0o555)}
        seen = set(payload)
        layer = packaging.tar_bytes({"usr/bin/.wh.example": (b"", 0o644)}, 1700000000)
        packaging.check_image_layer(layer, payload, seen)
        self.assertFalse(seen)
        seen = set(payload)
        root_opaque = packaging.tar_bytes({".wh..wh..opq": (b"", 0o644)}, 1700000000)
        packaging.check_image_layer(root_opaque, payload, seen)
        self.assertFalse(seen)

    def test_archive_member_budget_refuses_excess_entries(self):
        data = packaging.tar_bytes({str(index): (b"", 0o644) for index in range(8)}, 1700000000)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            with self.assertRaisesRegex(ValueError, "member budget"):
                packaging.members(archive, 4)

    def test_base_inventory_is_sorted_and_requires_runtime_libraries(self):
        files = {"status.d/" + name: (("Package: " + name + "\nVersion: " + version +
                                     "\nArchitecture: amd64\n").encode(), 0o644)
                 for name, version in (("libgcc-s1", "14.2.0-1"), ("libc6", "2.41-12+deb13u6"))}
        data = packaging.packages_from_status(packaging.tar_bytes(files, 1700000000))
        self.assertEqual(data.splitlines()[0], b"libc6\t2.41-12+deb13u6\tamd64")
        del files["status.d/libc6"]
        with self.assertRaisesRegex(ValueError, "lacks required runtime"):
            packaging.packages_from_status(packaging.tar_bytes(files, 1700000000))

    def test_corrupt_docker_layer_cannot_be_exported(self):
        saved, _ = self.docker_archive(corrupt=True)
        with self.assertRaisesRegex(ValueError, "layer hash mismatch"):
            packaging.docker_to_oci(saved, self.root / "image.oci.tar", 1700000000)

    def test_docker_rejects_remote_host_and_strips_ambient_docker_env(self):
        import argparse
        from unittest.mock import patch

        for bad_host in ("tcp://evil.example:2375", "ssh://root@evil.example", "unix:///var/run/docker.sock --evil"):
            args = argparse.Namespace(docker_host=bad_host)
            with self.assertRaisesRegex(ValueError, "local unix://"):
                packaging.docker(args, "info")

        captured = {}

        class FakeCompleted:
            stdout = b"ok"

        def fake_run(invocation, **kwargs):
            captured["invocation"] = invocation
            captured["env"] = kwargs.get("env", {})
            return FakeCompleted()

        with patch.dict(packaging.os.environ, {"DOCKER_HOST": "tcp://attacker:2375", "DOCKER_CONTEXT": "remote"}):
            with patch.object(packaging.subprocess, "run", side_effect=fake_run):
                out = packaging.docker(argparse.Namespace(docker_host=None), "info")
        self.assertEqual(out, b"ok")
        self.assertEqual(captured["invocation"], ["docker", "--host", "unix:///var/run/docker.sock", "info"])
        self.assertFalse(any(k.startswith("DOCKER_") for k in captured["env"]))

    def test_oci_rejects_env_injection_preload_and_unexpected_app_layer_files(self):
        # 1. Dangerous Env / WorkingDir / extra config keys
        for mutator_name, cfg_patch in (
            ("ld_preload", {"Env": ["LD_PRELOAD=/tmp/evil.so"]}),
            ("ld_library_path", {"Env": ["LD_LIBRARY_PATH=/tmp"]}),
            ("evil_path", {"Env": ["PATH=/tmp:/usr/bin"]}),
            ("evil_ssl_cert", {"Env": ["SSL_CERT_FILE=/tmp/ca.pem"]}),
            ("bad_workdir", {"WorkingDir": "/tmp"}),
            ("healthcheck", {"Healthcheck": {"Test": ["CMD", "/bin/sh"]}}),
            ("args_escaped_non_bool", {"ArgsEscaped": "yes"}),
        ):
            with self.subTest(config=mutator_name):
                saved, _ = self.docker_archive()
                with tarfile.open(saved) as tar:
                    files = {m.name: (tar.extractfile(m).read(), 0o644) for m in tar}
                cfg = json.loads(files["config.json"][0])
                cfg["config"].update(cfg_patch)
                files["config.json"] = (json.dumps(cfg).encode(), 0o644)
                saved.write_bytes(packaging.tar_bytes(files, 1700000000))
                target = self.root / f"bad-{mutator_name}.oci.tar"
                packaging.docker_to_oci(saved, target, 1700000000)
                with self.assertRaisesRegex(ValueError, "runtime configuration"):
                    packaging.inspect_oci(target, "tatarusctl", "a" * 40)

        # 2. Benign distroless Env passes
        saved, _ = self.docker_archive()
        with tarfile.open(saved) as tar:
            files = {m.name: (tar.extractfile(m).read(), 0o644) for m in tar}
        cfg = json.loads(files["config.json"][0])
        cfg["config"]["Env"] = [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
        ]
        cfg["config"]["WorkingDir"] = "/"
        files["config.json"] = (json.dumps(cfg).encode(), 0o644)
        saved.write_bytes(packaging.tar_bytes(files, 1700000000))
        ok_target = self.root / "ok-env.oci.tar"
        packaging.docker_to_oci(saved, ok_target, 1700000000)
        packaging.inspect_oci(ok_target, "tatarusctl", "a" * 40)

        # 3. /etc/ld.so.preload in any layer is forbidden
        preload_layer = packaging.tar_bytes({"etc/ld.so.preload": (b"/tmp/evil.so\n", 0o644)}, 1700000000)
        with self.assertRaisesRegex(ValueError, "preload"):
            packaging.check_image_layer(preload_layer, {}, set())

        # 4. Extra unreviewed file in application layer is refused when payload is checked
        saved, _ = self.docker_archive()
        with tarfile.open(saved) as tar:
            files = {m.name: (tar.extractfile(m).read(), 0o644) for m in tar}
        trojan_layer = packaging.tar_bytes({
            "usr/local/bin/tatarusctl": (b"executable", 0o555),
            "usr/local/bin/backdoor": (b"evil", 0o555),
        }, 1700000000)
        files["layer.tar"] = (trojan_layer, 0o644)
        cfg = json.loads(files["config.json"][0])
        cfg["rootfs"]["diff_ids"][1] = "sha256:" + packaging.sha(trojan_layer)
        files["config.json"] = (json.dumps(cfg).encode(), 0o644)
        saved.write_bytes(packaging.tar_bytes(files, 1700000000))
        trojan_target = self.root / "trojan.oci.tar"
        packaging.docker_to_oci(saved, trojan_target, 1700000000)
        with self.assertRaisesRegex(ValueError, "unexpected file in OCI application layer"):
            packaging.inspect_oci(
                trojan_target, "tatarusctl", "a" * 40, {"usr/local/bin/tatarusctl": (b"executable", 0o555)}
            )


if __name__ == "__main__":
    unittest.main()

