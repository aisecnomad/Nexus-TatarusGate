"""Exercise candidate orchestration with real Git and a deterministic Cargo stand-in.

The stand-in tests orchestration and refusal behavior, not Rust compilation.
The existing release_sbom real-Cargo test covers its compiler-message consumer.
"""

import argparse
from contextlib import chdir
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import build_candidate as builder


CARGO = r'''
import json, os, pathlib, sys
args = sys.argv[1:]
log = pathlib.Path(__file__).parent / "calls.jsonl"
with log.open("a") as stream:
    stream.write(json.dumps({"args": args, "env": dict(os.environ)}) + "\n")
if args == ["--version"]:
    print("cargo 1.99.0 (fixture)")
    sys.exit(0)
assert "--frozen" in args
assert os.environ["CARGO_NET_OFFLINE"] == "true"
assert os.environ["RUSTUP_AUTO_INSTALL"] == "0"
assert os.environ["RUSTUP_TOOLCHAIN"] == "1.99.0"
target = pathlib.Path(os.environ["CARGO_TARGET_DIR"])
service = target.name.removeprefix("target-")
package = {"name": service, "version": "0.1.0", "source": None, "id": "app",
           "dependencies": [{"name": "dep", "kind": None, "optional": False, "target": None}]}
library = {"name": "dep", "version": "1.0.0", "id": "crate",
           "source": "registry+https://github.com/rust-lang/crates.io-index"}
if args[0] == "metadata":
    print(json.dumps({"version": 1, "target_directory": str(target),
        "workspace_root": str(pathlib.Path.cwd()), "workspace_members": ["app"],
        "packages": [package, library]}))
elif args[0] == "build":
    assert args == ["build", "--frozen", "--release", "-p", service,
                    "--bin", service, "--message-format=json-render-diagnostics"]
    # FAILURE_HOOK
    (target / "release").mkdir()
    executable = target / "release" / service
    executable.write_bytes(service.encode())
    common = {"reason": "compiler-artifact", "fresh": False,
              "profile": {"test": False, "debug_assertions": False}}
    print(json.dumps({**common, "package_id": "crate", "target": {"kind": ["lib"]}}))
    print(json.dumps({**common, "package_id": "app", "target": {"kind": ["bin"], "name": service},
                      "executable": str(executable)}))
    print(json.dumps({"reason": "build-finished", "success": True}))
else:
    raise SystemExit("unexpected command")
'''


class CandidateBuild(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        self.enterContext(chdir(self.source))
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.tool("rustc", 'print("rustc 1.99.0\\nhost: x86_64-unknown-linux-gnu\\nrelease: 1.99.0")\n')
        self.tool("cargo", CARGO)
        self.cache = self.root / "cargo-home"
        self.cache.mkdir()
        self.enterContext(patch.dict(os.environ, {
            "PATH": str(self.tools) + ":/usr/bin:/bin", "CARGO_HOME": str(self.cache),
            "RUSTFLAGS": "unreviewed flags", "RUSTC_WRAPPER": "unreviewed wrapper",
            "GH_TOKEN": "test-only-not-a-credential",
        }))
        self.git("init", "--quiet", "--initial-branch=main")
        self.git("remote", "add", "origin", "https://github.com/aisecnomad/Nexus-TatarusGate.git")
        Path("rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.99.0"\n')
        Path("Cargo.lock").write_text("".join(
            f'[[package]]\nname = "{name}"\nversion = "0.1.0"\n' for name in builder.candidate.BINARIES
        ) + '[[package]]\nname = "dep"\nversion = "1.0.0"\n'
          f'source = "{builder.sbom.REGISTRY}"\nchecksum = "{"a" * 64}"\n')
        Path(".gitignore").write_text("ignored\n")
        self.git("add", ".")
        self.git("commit", "--quiet", "-m", "source")
        self.commit = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.commit)
        self.git("tag", "-a", "v1.2.3", "-m", "release candidate")
        self.output = self.root / "output"
        self.args = argparse.Namespace(tag=None, commit=self.commit, output=self.output)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=test@invalid", *args],
                              check=True, capture_output=True, text=True).stdout.strip()

    def tool(self, name, code):
        path = self.tools / name
        path.write_text("#!" + sys.executable + "\n" + code)
        path.chmod(0o700)

    def calls(self):
        return [json.loads(line) for line in (self.tools / "calls.jsonl").read_text().splitlines()]

    def test_engineering_build_has_exact_subjects_and_cannot_be_a_release_inventory(self):
        tags = self.git("show-ref", "--tags")
        record = builder.build(self.args)
        self.assertEqual(record["status"], "unsigned-unqualified")
        self.assertEqual(record["build"]["schema"], builder.ENGINEERING)
        self.assertNotIn("tag", record["build"])
        self.assertNotEqual(record["build"]["schema"], builder.candidate.BUILD)
        self.assertEqual(self.git("show-ref", "--tags"), tags)
        staged = self.output / "candidate"
        self.assertEqual(set(p.name for p in (staged / "binaries").iterdir()), set(builder.candidate.BINARIES))
        self.assertEqual(json.loads((staged / "build.json").read_bytes()), record)
        self.assertEqual(json.loads((staged / "inventory.json").read_bytes()), record["build"])
        for name in builder.candidate.BINARIES:
            digest = hashlib.sha256(name.encode()).hexdigest()
            self.assertEqual(record["build"]["sha256"][name], digest)
            builder.sbom.distribution.check_sbom(staged / "attachments" / (name + ".cdx.json"), name, digest)
        calls = self.calls()
        self.assertEqual(len([c for c in calls if c["args"][0] == "build"]), 5)
        for call in calls:
            self.assertFalse({"GH_TOKEN", "RUSTFLAGS", "RUSTC_WRAPPER"} & call["env"].keys())
            self.assertEqual(call["env"]["CARGO_NET_OFFLINE"], "true")
        self.assertFalse(list(self.output.glob(".incomplete-*")))

    def test_no_builder_path_reaches_the_compilers_unmapped(self):
        builder.build(self.args)
        builds = [c for c in self.calls() if c["args"][0] in ("build", "metadata")]
        self.assertEqual(len(builds), 10)
        for call in builds:
            env = call["env"]
            target = env["CARGO_TARGET_DIR"]
            self.assertEqual(Path(target).parent, self.output)
            self.assertEqual(env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f"), [
                f"--remap-path-prefix={target}=/target", f"--remap-path-prefix={self.source}=/src",
                f"--remap-path-prefix={self.cache}=/cargo"])
            self.assertEqual(env["CFLAGS"], f"-ffile-prefix-map={target}=/target "
                             f"-ffile-prefix-map={self.source}=/src -ffile-prefix-map={self.cache}=/cargo")
            self.assertEqual(env["CC_SHELL_ESCAPED_FLAGS"], "1")
        # The version probes run before any target exists and compile nothing.
        for call in self.calls():
            if call["args"][0] not in ("build", "metadata"):
                self.assertFalse({"CARGO_ENCODED_RUSTFLAGS", "CFLAGS"} & call["env"].keys())

    def test_remapping_covers_a_linked_cache_and_refuses_ambiguous_paths(self):
        real = self.root / "real cache"
        real.mkdir()
        link = self.root / "linked-cache"
        link.symlink_to(real)
        target = self.root / "out" / "target-x"
        flags = builder.remap(self.source, str(link), target)
        self.assertEqual(flags["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")[2:], [
            f"--remap-path-prefix={link}=/cargo", f"--remap-path-prefix={real}=/cargo"])
        # One shell word for each mapping, even with a space in the path.
        self.assertIn(f"'-ffile-prefix-map={real}=/cargo'", flags["CFLAGS"])
        for checkout, cache, out in (
            (self.source, str(self.source / "cache"), target),
            (self.source / "nested", str(self.cache), self.source),
            (self.source, str(self.cache), self.cache / "target"),
            (self.source, str(self.source), target),
            (self.root / "a=b", str(self.cache), target),
            (self.source, str(self.root / "cache=x"), target),
            (self.source, str(self.cache), self.root / "line\nbreak"),
        ):
            with self.subTest(checkout=checkout, cache=cache, out=out):
                with self.assertRaisesRegex(ValueError, "separate paths"):
                    builder.remap(checkout, cache, out)
        # A shared prefix in the name is not nesting.
        builder.remap(self.root / "src", str(self.root / "src-cache"), self.root / "src-out")

    def test_private_home_preserves_default_rustup_location(self):
        with patch.dict(os.environ, {"HOME": str(self.root)}):
            os.environ.pop("RUSTUP_HOME", None)
            builder.build(self.args)
        for call in self.calls():
            self.assertEqual(call["env"]["HOME"], str(self.output / "home"))
            self.assertEqual(call["env"]["RUSTUP_HOME"], str(self.root / ".rustup"))

    def test_rustup_home_override_must_be_absolute(self):
        self.output.mkdir()
        with patch.dict(os.environ, {"RUSTUP_HOME": "relative"}):
            with self.assertRaisesRegex(ValueError, "RUSTUP_HOME"):
                builder.environment(self.output, "1.99.0", "0")
        custom = str(self.root / "rustup-cache")
        with patch.dict(os.environ, {"RUSTUP_HOME": custom}):
            env = builder.environment(self.output, "1.99.0", "0")
        self.assertEqual(env["RUSTUP_HOME"], custom)
        self.assertEqual(env["HOME"], str(self.output / "home"))

    def test_tagged_build_uses_existing_release_inventory_and_exact_tag_object(self):
        self.args.tag = "v1.2.3"
        record = builder.build(self.args)
        self.assertEqual(record["build"]["schema"], builder.candidate.BUILD)
        self.assertEqual(record["build"]["tag_oid"], self.git("rev-parse", "refs/tags/v1.2.3"))
        self.assertEqual(record["build"], builder.candidate.inventory(
            self.output / "candidate/binaries", self.args.tag, self.commit))

    def test_wrong_commit_dirty_or_ignored_source_refused_before_build(self):
        self.args.commit = "0" * 40
        with self.assertRaisesRegex(ValueError, "checkout"):
            builder.build(self.args)
        self.args.commit = self.commit
        for path in ("untracked", "ignored", "Cargo.lock"):
            original = Path(path).read_bytes() if Path(path).exists() else None
            Path(path).write_bytes(b"changed")
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "clean checkout"):
                builder.build(self.args)
            if original is None:
                Path(path).unlink()
            else:
                Path(path).write_bytes(original)
        self.assertFalse(self.output.exists())
        self.assertFalse((self.tools / "calls.jsonl").exists())

    def test_engineering_mode_refuses_wrong_origin_and_subdirectory(self):
        self.git("remote", "set-url", "origin", "https://github.com/other/repository.git")
        with self.assertRaisesRegex(ValueError, "pinned source"):
            builder.build(self.args)
        self.git("remote", "set-url", "origin", "https://github.com/aisecnomad/Nexus-TatarusGate.git")
        child = self.source / "child"
        child.mkdir()
        with chdir(child), self.assertRaisesRegex(ValueError, "clone root"):
            builder.build(self.args)
        self.assertFalse(self.output.exists())

    def test_failed_cli_emits_no_success_record(self):
        self.tool("cargo", CARGO.replace("# FAILURE_HOOK", "raise SystemExit(2)"))
        result = subprocess.run(
            [sys.executable, "-I", "-B", builder.__file__, "--commit", self.commit,
             "--output", str(self.output)], capture_output=True, check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"candidate build refused", result.stderr)
        self.assertFalse((self.output / "candidate").exists())

    def test_existing_output_preserved_and_in_tree_or_symlink_output_refused(self):
        self.output.mkdir()
        marker = self.output / "preserve"
        marker.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            builder.build(self.args)
        self.assertEqual(marker.read_bytes(), b"existing")
        self.assertEqual(list(self.output.iterdir()), [marker])
        self.args.output = self.source / "build"
        with self.assertRaisesRegex(ValueError, "outside"):
            builder.build(self.args)
        self.args.output = self.root / "link"
        self.args.output.symlink_to(self.output, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            builder.build(self.args)

    def test_failure_cleans_partial_candidate_and_retains_diagnostics(self):
        self.tool("cargo", CARGO.replace("# FAILURE_HOOK", 'if service == "tatarus-tokend": raise SystemExit(2)'))
        with self.assertRaisesRegex(ValueError, "build failed"):
            builder.build(self.args)
        self.assertFalse((self.output / "candidate").exists())
        self.assertFalse(list(self.output.glob(".incomplete-*")))
        self.assertTrue((self.output / "captures/tatarus-tokend.messages.jsonl.stderr").is_file())
        self.assertTrue((self.output / "target-tatarus-connector/release/tatarus-connector").is_file())

    def test_build_that_changes_source_is_not_completed(self):
        self.tool("cargo", CARGO.replace("# FAILURE_HOOK", 'if service == "tatarusctl": pathlib.Path("untracked").write_text("changed")'))
        with self.assertRaisesRegex(ValueError, "clean checkout"):
            builder.build(self.args)
        self.assertFalse((self.output / "candidate").exists())

    def test_wrong_installed_toolchain_or_missing_cache_does_not_build(self):
        self.tool("rustc", 'print("host: x86_64-unknown-linux-gnu\\nrelease: 1.98.0")\n')
        with self.assertRaisesRegex(ValueError, "installed tools"):
            builder.build(self.args)
        self.assertEqual([c["args"] for c in self.calls()], [["--version"]])
        self.args.output = self.root / "second-output"
        with patch.dict(os.environ, {"CARGO_HOME": "relative-cache"}):
            with self.assertRaisesRegex(ValueError, "CARGO_HOME"):
                builder.build(self.args)
        self.assertFalse((self.args.output / "candidate").exists())

    def test_tagged_mode_refuses_off_main_while_engineering_mode_keeps_explicit_scope(self):
        self.git("commit", "--quiet", "--allow-empty", "-m", "engineering branch")
        self.args.commit = self.git("rev-parse", "HEAD")
        self.git("tag", "-a", "v1.2.4", "-m", "unqualified")
        self.args.tag = "v1.2.4"
        with self.assertRaisesRegex(ValueError, "main ancestry"):
            builder.build(self.args)
        self.assertFalse(self.output.exists())
        self.args.tag = None
        record = builder.build(self.args)
        self.assertEqual(record["build"]["schema"], builder.ENGINEERING)
        self.assertEqual(record["build"]["commit"], self.args.commit)
