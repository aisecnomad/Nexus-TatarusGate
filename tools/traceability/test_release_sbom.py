"""Exercise the producer against the consumer's exact CycloneDX subject checks."""

import argparse
from contextlib import chdir
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

import release_sbom as producer


class Inventory(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.enterContext(chdir(self.root))
        self.target = self.root / "target"
        (self.target / "release").mkdir(parents=True)
        self.metadata = self.root / "metadata.json"
        self.messages = self.root / "build.jsonl"
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("remote", "add", "origin", "https://github.com/aisecnomad/Nexus-TatarusGate.git")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def commit(self):
        self.git("add", "Cargo.lock")
        self.git("commit", "-q", "-m", "test lock")
        self.revision = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.revision)
        self.git("tag", "-a", "v1.2.3", "-m", "candidate")

    def prepare(self, service):
        return producer.prepare(argparse.Namespace(
            service=service, tag="v1.2.3", commit=self.revision, metadata=self.metadata,
            messages=self.messages, target_dir=self.target,
        ))

    def fixture(self, service):
        exe = self.target / "release" / service
        exe.write_bytes(service.encode())
        package = {"name": service, "version": "0.1.0", "source": None, "id": "app",
                   "dependencies": [{"name": "dep", "kind": None, "optional": False, "target": None}]}
        library = {"name": "dep", "version": "1.0.0", "source": producer.REGISTRY, "id": "crate"}
        self.metadata.write_text(json.dumps({
            "version": 1, "target_directory": str(self.target), "workspace_root": str(self.root),
            "workspace_members": ["app"], "packages": [package, library],
        }))
        artifact = {"reason": "compiler-artifact", "package_id": "app",
                    "target": {"kind": ["bin"], "name": service}, "executable": str(exe),
                    "fresh": False, "profile": {"test": False, "debug_assertions": False}}
        return [
            {**artifact, "package_id": "crate", "target": {"kind": ["lib"]}, "executable": None},
            artifact, {"reason": "build-finished", "success": True},
        ]

    def seed(self):
        lines = [f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n' for name in producer.candidate.BINARIES]
        lines.append('[[package]]\nname = "dep"\nversion = "1.0.0"\n'
                     f'source = "{producer.REGISTRY}"\nchecksum = "{"a" * 64}"\n')
        Path("Cargo.lock").write_text("".join(lines))
        self.commit()

    def capture(self, messages):
        self.messages.write_text("".join(json.dumps(row) + "\n" for row in messages))

    def test_deterministic_subjects_for_every_release_service(self):
        self.seed()
        for name in producer.candidate.BINARIES:
            with self.subTest(service=name):
                self.capture(self.fixture(name))
                first = self.prepare(name)
                self.assertEqual(first, self.prepare(name))
                self.assertNotIn(str(self.root).encode(), first)
                self.assertEqual(json.loads(first)["components"][0]["hashes"][0]["content"], "a" * 64)
                sbom = self.root / (name + ".cdx.json")
                sbom.write_bytes(first)
                producer.distribution.check_sbom(sbom, name, hashlib.sha256(name.encode()).hexdigest())
                with self.assertRaises(ValueError):
                    producer.distribution.check_sbom(sbom, name, "0" * 64)

    def test_changed_checkout_refused(self):
        self.seed()
        self.capture(self.fixture("tatarusctl"))
        Path("Cargo.lock").write_text("changed")
        with self.assertRaisesRegex(ValueError, "clean tracked files"):
            self.prepare("tatarusctl")
        self.git("checkout", "--", "Cargo.lock")
        Path(".cargo").mkdir()
        Path(".cargo/config.toml").write_text("[build]\n")
        with self.assertRaisesRegex(ValueError, "cargo configuration"):
            self.prepare("tatarusctl")
        shutil.rmtree(".cargo")
        metadata = json.loads(self.metadata.read_bytes())
        metadata["version"] = True
        self.metadata.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "metadata version"):
            self.prepare("tatarusctl")

    def test_missing_inputs_and_wrong_build_refused(self):
        self.seed()
        dep, app, end = self.fixture("tatarusctl")
        for messages in (
            [app, end], [dep, end], [dep, app], [dep, app, app, end],
            [dep, app, dict(end, success=False)], [dep, app, end, end],
            [dep, dict(app, fresh=True), end], [dep, dict(app, executable="elsewhere"), end],
            [dict(dep, package_id="another"), app, end],
        ):
            self.capture(messages)
            with self.subTest(capture=messages), self.assertRaises(ValueError):
                self.prepare("tatarusctl")
        self.capture([dep, app, end])
        metadata = json.loads(self.metadata.read_bytes())
        metadata["packages"][1]["version"] = "1.0.1"
        self.metadata.write_text(json.dumps(metadata))
        with self.assertRaisesRegex(ValueError, "tagged lock"):
            self.prepare("tatarusctl")

    @unittest.skipUnless(shutil.which("cargo") and shutil.which("rustc"), "requires a Rust toolchain")
    def test_real_frozen_cargo_capture(self):
        # A local workspace exercises Cargo's actual JSON messages without a registry.
        Path("Cargo.toml").write_text(
            '[workspace]\nmembers = ["dep"]\n[package]\nname = "tatarusctl"\n'
            'version = "0.1.0"\nedition = "2021"\n[dependencies]\ndep = {path = "dep"}\n'
        )
        Path("dep/src").mkdir(parents=True)
        Path("dep/Cargo.toml").write_text('[package]\nname = "dep"\nversion = "0.1.0"\nedition = "2021"\n')
        Path("dep/src/lib.rs").write_text('pub fn value() -> u8 { 1 }\n')
        Path("src").mkdir()
        Path("src/main.rs").write_text('fn main() { println!("{}", dep::value()) }\n')

        def cargo(*args):
            env = {**os.environ, "CARGO_NET_OFFLINE": "true", "CARGO_TARGET_DIR": str(self.target)}
            return subprocess.run(["cargo", *args], env=env, check=True, stdout=subprocess.PIPE).stdout

        cargo("generate-lockfile", "--offline")
        self.commit()
        self.metadata.write_bytes(cargo("metadata", "--format-version", "1", "--frozen"))
        self.messages.write_bytes(cargo("build", "--frozen", "--release", "--bin", "tatarusctl",
                                         "--message-format=json-render-diagnostics"))
        sbom = self.root / "tatarusctl.cdx.json"
        sbom.write_bytes(self.prepare("tatarusctl"))
        digest = producer.gate.sha256_file(self.target / "release" / "tatarusctl")
        producer.distribution.check_sbom(sbom, "tatarusctl", digest)
        self.assertEqual([row["name"] for row in json.loads(sbom.read_bytes())["components"]], ["dep"])
