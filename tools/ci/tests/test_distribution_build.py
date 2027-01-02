"""The unified image holds the programs of the per-service candidate and no others."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_governance import job_parts  # noqa: E402
from test_release_on_main import code_lines  # noqa: E402

ROOT = Path(__file__).resolve().parents[3]
RECIPE = ROOT / "deploy/distribution"
sys.path.insert(0, str(ROOT))
from deploy.rehearsal.commission import kind_read  # noqa: E402
from tools.ci import check_image_scan  # noqa: E402

sys.path.insert(0, str(ROOT / "tools/traceability"))
import deployment_manifest  # noqa: E402
import build_candidate  # noqa: E402

COMMIT = "a" * 40
VERSION = "0.1.0-pre.1a.1"
PROGRAMS = ("tatarus-connector", "tatarus-extproc-server", "tatarus-tokend", "tatarus-wald", "tatarusctl")
ENVOY = "docker.io/envoyproxy/envoy@sha256:" + "e" * 64


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def executable(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n" + text)
    path.chmod(0o755)


class ProgramSource(unittest.TestCase):
    """build.sh takes its programs from one candidate and never compiles them in another way."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source, self.candidate = self.root / "source", self.root / "candidate"
        recipe = self.source / "deploy/distribution"
        recipe.mkdir(parents=True)
        shutil.copy(RECIPE / "build.sh", recipe)
        # Keep what the image would be built from, and end the build there.
        (recipe / "build-image.sh").write_text('cp -r -- "$1" "$ROOT/input"\nexit 1\n')
        git = ["git", "-C", str(self.source), "-c", "user.name=CI test", "-c", "user.email=ci@example.invalid"]
        for command in (["init", "-q"], ["add", "--all"], ["commit", "-qm", "test"]):
            subprocess.run([*git, *command], check=True)
        self.commit = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        (self.candidate / "binaries").mkdir(parents=True)
        for name in PROGRAMS:
            (self.candidate / "binaries" / name).write_text(name)
        args = argparse.Namespace(commit=self.commit, tag=None)
        inventory = build_candidate.unsigned_inventory(args, self.candidate / "binaries")
        self.encoded = build_candidate.candidate.encode(inventory)
        (self.candidate / "inventory.json").write_bytes(self.encoded)
        for name in ("cargo", "helm", "python3"):
            executable(self.root / "tools" / name, f'printf "{name} %s\\n" "$*" >> "$ROOT/calls"\n')
        # The last argument of build_candidate.py is its output directory.
        with (self.root / "tools/python3").open("a") as stream:
            stream.write('case "$3" in deploy/distribution/stage_candidate.py) '
                         'exec "$PYTHON" -I -B "$STAGER" "$4" "$5" "$6" ;; esac\n')
            stream.write('case "$*" in *build_candidate.py*) ;; *) exit 0 ;; esac\n'
                         'for output; do :; done\nmkdir -p "$output/captures"\n'
                         'echo "error: the compiler said why" > "$output/captures/service.messages.jsonl.stderr"\n'
                         'cp -r "$ROOT/candidate" "$output/"\n')

    def build(self, *candidate):
        (self.root / "calls").unlink(missing_ok=True)
        shutil.rmtree(self.root / "input", ignore_errors=True)
        result = subprocess.run(
            ["bash", self.source / "deploy/distribution/build.sh", self.root / "out", *candidate],
            capture_output=True, text=True,
            env=os.environ | {"PATH": f"{self.root}/tools:{os.environ['PATH']}", "ROOT": str(self.root),
                              "PYTHON": sys.executable, "STAGER": str(RECIPE / "stage_candidate.py")})
        self.assertNotEqual(result.returncode, 0)
        self.messages = result.stderr
        calls = self.root / "calls"
        return calls.read_text().splitlines() if calls.exists() else []

    def test_one_candidate_supplies_every_program(self):
        recipe = f"python3 -I -B tools/traceability/build_candidate.py --commit {self.commit} --output "
        for given in ((), (self.candidate,)):
            with self.subTest(given=given):
                calls = self.build(*given)
                self.assertEqual([call for call in calls if call.startswith("cargo")], ["cargo fetch --locked"])
                self.assertEqual(sum(call.startswith(recipe) for call in calls), 0 if given else 1)
                self.assertEqual({path.name: path.read_text() for path in (self.root / "input").iterdir()},
                                 {**{name: name for name in PROGRAMS}, "inventory.json": self.encoded.decode()})

    def test_irregular_or_unverified_inputs_fail_before_any_packaging(self):
        path = self.candidate / "binaries" / PROGRAMS[0]
        saved = path.read_bytes()
        for malformed in ("wrong-bytes", "symlink", "duplicate", "extra", "fifo"):
            with self.subTest(malformed=malformed):
                if malformed == "wrong-bytes":
                    path.write_bytes(b"different")
                elif malformed == "symlink":
                    replacement = self.root / "other"
                    replacement.write_bytes(saved)
                    path.unlink()
                    path.symlink_to(replacement)
                elif malformed == "duplicate":
                    (self.candidate / "inventory.json").write_bytes(b'{"commit":"other",' + self.encoded[1:])
                elif malformed == "extra":
                    (path.parent / "extra").write_bytes(saved)
                else:
                    path.unlink()
                    os.mkfifo(path)
                calls = self.build(self.candidate)
                self.assertIn("could not stage candidate", self.messages)
                self.assertFalse(any("build-packages.py" in call for call in calls))
                self.assertFalse((self.root / "input").exists())
                path.unlink()
                path.write_bytes(saved)
                (self.candidate / "inventory.json").write_bytes(self.encoded)
                (path.parent / "extra").unlink(missing_ok=True)

    def test_a_named_candidate_that_is_absent_is_not_replaced_by_a_build(self):
        for given in ("", self.root / "absent"):
            with self.subTest(given=given):
                self.assertEqual(self.build(given), [])

    def test_a_failed_candidate_build_shows_the_compiler_messages(self):
        shutil.rmtree(self.candidate)
        self.build()
        self.assertIn("error: the compiler said why", self.messages)
        self.assertFalse((self.root / "input").exists())


class ImageInputs(unittest.TestCase):
    """build-image.sh compares each program with the candidate inventory before it calls Docker."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.inputs = self.root / "input"
        self.inputs.mkdir()
        for name in PROGRAMS:
            executable(self.inputs / name, f"# {name}\n")
        for name in ("THIRD-PARTY-NOTICES.txt", "cargo.cdx.json"):
            (self.inputs / name).write_text("{}\n")
        self.inventory = {"commit": COMMIT, "sha256": {
            name: sha256((self.inputs / name).read_bytes()) for name in PROGRAMS}}
        # This stand-in records the call and fails, so no image is built here.
        executable(self.root / "tools/docker", 'printf "%s\\n" "$*" >> "$ROOT/called"\nexit 1\n')

    def build(self):
        (self.root / "called").unlink(missing_ok=True)
        (self.inputs / "inventory.json").write_text(json.dumps(self.inventory))
        result = subprocess.run(
            ["bash", RECIPE / "build-image.sh", self.inputs, self.root / "out"], capture_output=True, text=True,
            env=os.environ | {"PATH": f"{self.root}/tools:{os.environ['PATH']}", "ROOT": str(self.root),
                              "SOURCE_COMMIT": COMMIT, "SOURCE_DATE_EPOCH": "0"})
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(list((self.root / "out").iterdir()), [])
        return (self.root / "called").exists(), result.stderr

    def test_any_other_program_is_refused_before_docker_runs(self):
        self.assertTrue(self.build()[0])
        for name in PROGRAMS:
            with self.subTest(name=name):
                path = self.inputs / name
                saved = path.read_bytes()
                path.write_bytes(saved + b"\n")
                called, message = self.build()
                self.assertFalse(called)
                self.assertIn("a program differs from the candidate inventory", message)
                path.write_bytes(saved)
        self.assertTrue(self.build()[0])

    def test_the_inventory_must_list_the_five_programs_of_the_commit(self):
        saved = self.inventory
        hashes = saved["sha256"]
        for change in ({"commit": "b" * 40}, {"commit": None}, {"sha256": {}}, {"sha256": None},
                       {"sha256": {**hashes, "other": "0" * 64}}, {"sha256": {**hashes, "tatarusctl": "0" * 63}},
                       {"sha256": {name: hashes[name] for name in PROGRAMS[:4]}}):
            with self.subTest(change=change):
                self.inventory = {**saved, **change}
                called, message = self.build()
                self.assertFalse(called)
                self.assertIn("the candidate inventory does not list the five programs of this commit", message)


class BuildRecord(unittest.TestCase):
    """manifest.py records what the finished image holds and which containers run it."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.root / "bin").mkdir()
        self.programs = {name: f"program {name}".encode() for name in PROGRAMS}
        for name, data in self.programs.items():
            (self.root / "bin" / name).write_bytes(data)
        for name in ("nexus-tatarusgate_0.1.0~pre.1a.1_amd64.deb", f"tatarusgate-{VERSION}.tgz",
                     f"tatarusgate-{VERSION}-engineering-floor.tar.gz"):
            (self.root / name).write_text(name)
        self.write("cargo-inventory.json", {"notices_sha256": "1" * 64})
        native = {"version": VERSION, "source_commit": COMMIT, "target": "x86_64-unknown-linux-gnu",
                  "debian_depends": "libc6", "sha256": {name: sha256(data) for name, data in self.programs.items()},
                  "asset_sha256": {"THIRD-PARTY-NOTICES.txt": "1" * 64,
                                   "share/tatarusgate/policy/release-1a.cedar": "2" * 64}}
        name = f"nexus-tatarusgate-{VERSION}-linux-amd64"
        with tarfile.open(self.root / f"{name}.tar.gz", "w:gz") as archive:
            self.add(archive, f"{name}/build-info.json", json.dumps(native).encode())
        self.layers = [{"usr/bin/base": b"base"}, {f"usr/local/bin/{name}": data for name, data in self.programs.items()}]
        self.image()
        self.index_path = self.root / "envoy-index.json"
        self.amd64 = {"platform": {"os": "linux", "architecture": "amd64"},
                      "digest": ENVOY.split("@")[1], "size": 100,
                      "mediaType": "application/vnd.oci.image.manifest.v1+json"}
        self.arm64 = {**self.amd64, "platform": {"os": "linux", "architecture": "arm64"},
                      "digest": "sha256:" + "a" * 64}
        self.index([self.arm64, self.amd64])
        self.opa_digest = "sha256:" + "f" * 64
        self.opa_ref = "docker.io/openpolicyagent/opa@" + self.opa_digest
        self.opa_index_path = self.root / "opa-index.json"
        self.opa_amd64 = {"platform": {"os": "linux", "architecture": "amd64"},
                          "digest": self.opa_digest, "size": 100,
                          "mediaType": "application/vnd.oci.image.manifest.v1+json"}
        self.opa_arm64 = {**self.opa_amd64, "platform": {"os": "linux", "architecture": "arm64"},
                          "digest": "sha256:" + "b" * 64}
        self.set_opa_index([self.opa_arm64, self.opa_amd64])

    def index(self, children, media_type="application/vnd.oci.image.index.v1+json"):
        raw = json.dumps({"schemaVersion": 2, "mediaType": media_type, "manifests": children}).encode()
        self.index_path.write_bytes(raw)
        self.envoy_index = "docker.io/envoyproxy/envoy@sha256:" + sha256(raw)

    def set_opa_index(self, children, media_type="application/vnd.oci.image.index.v1+json"):
        raw = json.dumps({"schemaVersion": 2, "mediaType": media_type, "manifests": children}).encode()
        self.opa_index_path.write_bytes(raw)
        self.opa_index = "docker.io/openpolicyagent/opa@sha256:" + sha256(raw)

    def write(self, name, value):
        (self.root / name).write_text(json.dumps(value))

    @staticmethod
    def add(archive, name, data):
        """Bytes become a regular file. Text becomes a symbolic link to that name."""
        info = tarfile.TarInfo(name)
        if isinstance(data, str):
            info.type, info.linkname = tarfile.SYMTYPE, data
            archive.addfile(info)
        else:
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

    def image(self, damaged=None):
        """Write an OCI layout of ``self.layers``. ``damaged`` names one blob whose bytes change."""
        blobs = {}

        def blob(data, role):
            digest = sha256(data)
            blobs[digest] = data + b"\n" if role == damaged else data
            return {"digest": "sha256:" + digest, "size": len(data)}

        layers = []
        for index, files in enumerate(self.layers):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                for name, data in files.items():
                    self.add(archive, name, data)
            layers.append(blob(buffer.getvalue(), f"layer {index}"))
        config = blob(json.dumps({"os": "linux", "architecture": "amd64", "config": {"Labels": {
            "org.opencontainers.image.revision": COMMIT, "org.opencontainers.image.version": VERSION}}}).encode(), "config")
        manifest = blob(json.dumps({"config": config, "layers": layers}).encode(), "manifest")
        name = f"tatarusgate-{VERSION}-linux-amd64.oci"
        with tarfile.open(self.root / f"{name}.tar", "w") as archive:
            self.add(archive, "index.json", json.dumps({"manifests": [manifest]}).encode())
            for digest, data in blobs.items():
                self.add(archive, "blobs/sha256/" + digest, data)
        (self.root / f"{name}.digest").write_text(manifest["digest"] + "\n")
        return manifest["digest"]

    def record(self, envoy=None, opa=None):
        (self.root / "distribution.json").unlink(missing_ok=True)
        result = subprocess.run(
            [sys.executable, "-I", RECIPE / "manifest.py", self.root, "--binary-source", COMMIT,
             "--packaging-source", COMMIT, "--envoy-image", self.envoy_index if envoy is None else envoy,
             "--envoy-index", self.index_path,
             "--opa-image", self.opa_index if opa is None else opa,
             "--opa-index", self.opa_index_path], capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, (self.root / "distribution.json").exists())
        return result.stderr

    def test_the_cluster_check_reads_the_programs_and_every_container(self):
        services = self.image()
        self.assertEqual(self.record(), "")
        inventory = json.loads((self.root / "distribution.json").read_bytes())
        self.assertEqual(inventory["envoy_index"], self.envoy_index)
        self.assertEqual(inventory["opa_index"], self.opa_index)
        self.assertEqual(inventory["opa_image"], self.opa_ref)
        self.assertEqual(inventory["containers"]["gateway"]["gateway"], ENVOY)
        self.assertEqual(inventory["security_adapter_containers"], {
            "stage-opa": inventory["oci_image"],
            "stage-receipt-ledger": inventory["oci_image"],
            "opa": self.opa_ref,
            "receipt-ledger": inventory["oci_image"],
        })
        values = (self.root / "image-values.yaml").read_bytes()
        self.assertEqual(
            values.decode(),
            f"images:\n  services: {inventory['oci_image']}\n  envoy: {ENVOY}\n  opa: {self.opa_ref}\n",
        )
        self.assertEqual(inventory["files"]["image-values.yaml"]["sha256"], sha256(values))
        commit, chart, containers, adapters, programs = deployment_manifest.read_images(
            (self.root / "distribution.json").read_bytes())
        self.assertEqual((commit, chart), (COMMIT, sha256((self.root / f"tatarusgate-{VERSION}.tgz").read_bytes())))
        self.assertEqual(programs, {name: sha256(data) for name, data in self.programs.items()})
        self.assertEqual(containers["gateway"], {"stage-gateway": services, "gateway": "sha256:" + "e" * 64})
        self.assertEqual(containers["wal-2"], {"stage-inputs": services, "wal": services})
        self.assertEqual(adapters, {
            "stage-opa": services, "stage-receipt-ledger": services,
            "opa": self.opa_digest, "receipt-ledger": services,
        })
        self.assertEqual(sorted(containers),
                         ["connector", "gateway", "processor", "revocation", "tokend", "wal-0", "wal-1", "wal-2"])

    def test_an_image_with_other_programs_has_no_record(self):
        payload = self.layers[1]
        for name, layers in {
            "changed": [{**payload, "usr/local/bin/tatarusctl": b"other"}],
            "added": [{**payload, "usr/local/bin/other": b"other"}],
            "missing": [{key: data for key, data in payload.items() if key != "usr/local/bin/tatarusctl"}],
            "replaced by a later layer": [payload, {"./usr/local/bin/tatarusctl": b"other"}],
            "removed by a later layer": [payload, {"usr/local/bin/.wh.tatarusctl": b""}],
        }.items():
            with self.subTest(name):
                self.layers = layers
                self.image()
                self.assertIn("the image does not hold exactly the programs of this build", self.record())
        self.layers = [{**payload, "usr/local/bin/tatarusctl": "tatarus-wald"}]
        self.image()
        self.assertIn("the image holds a program that is not a regular file", self.record())

    def test_a_damaged_image_has_no_record(self):
        for name in ("manifest", "config", "layer 0", "layer 1"):
            with self.subTest(name):
                self.image(damaged=name)
                self.assertIn("OCI blob digest mismatch", self.record())

    def test_the_envoy_image_needs_a_digest(self):
        for envoy in ("", "docker.io/envoyproxy/envoy:v1.38.4", "envoy@sha256:" + "e" * 63):
            with self.subTest(envoy=envoy):
                self.assertIn("name the Envoy image by digest", self.record(envoy))

    def test_the_opa_image_needs_a_digest(self):
        for opa in ("", "docker.io/openpolicyagent/opa:1.23.3-static", "opa@sha256:" + "f" * 63):
            with self.subTest(opa=opa):
                self.assertIn("name the OPA image by digest", self.record(opa=opa))

    def test_the_index_bytes_must_match_the_packaged_chart_pin(self):
        self.index_path.write_bytes(self.index_path.read_bytes() + b"\n")
        self.assertEqual(self.record(), "")
        self.index_path.write_bytes(self.index_path.read_bytes() + b" ")
        self.assertIn("Envoy image index does not match", self.record())

    def test_the_scanner_and_kind_rehearsal_agree_with_the_inventory(self):
        self.assertEqual(check_image_scan.read_envoy_pin(ROOT / "deploy/helm/tatarusgate/values.yaml"),
                         kind_read.ENVOY)
        self.assertTrue(check_image_scan.read_opa_pin(ROOT / "deploy/helm/tatarusgate/values.yaml")
                        .startswith("docker.io/openpolicyagent/opa@sha256:"))
        self.assertEqual(self.record(), "")
        inventory = json.loads((self.root / "distribution.json").read_bytes())
        with patch.object(kind_read, "output", return_value=self.index_path.read_bytes()):
            self.assertEqual(kind_read.public_image(self.envoy_index), inventory["containers"]["gateway"]["gateway"])

    def test_ambiguous_index_documents_are_rejected_even_when_pinned(self):
        raw = b'{"manifests":[],' + self.index_path.read_bytes()[1:]
        self.index_path.write_bytes(raw)
        self.assertIn("duplicate key", self.record("docker.io/envoyproxy/envoy@sha256:" + sha256(raw)))

    def test_the_envoy_pin_selects_exactly_one_linux_amd64_manifest(self):
        for children in ([self.arm64], [self.amd64, self.amd64],
                         [{**self.amd64, "platform": {"os": "windows", "architecture": "amd64"}}]):
            with self.subTest(children=children):
                self.index(children)
                self.assertIn("expected exactly one linux/amd64 Envoy manifest", self.record())
        for change in ({"digest": "sha256:" + "e" * 63}, {"digest": None},
                       {"mediaType": "application/vnd.oci.image.index.v1+json"}):
            with self.subTest(change=change):
                self.index([{**self.amd64, **change}])
                self.assertIn("invalid linux/amd64 Envoy manifest", self.record())

    def test_docker_manifest_lists_also_select_the_linux_amd64_child(self):
        self.index([{**self.amd64, "mediaType": "application/vnd.docker.distribution.manifest.v2+json"}],
                   media_type="application/vnd.docker.distribution.manifest.list.v2+json")
        self.assertEqual(self.record(), "")
        self.assertEqual(json.loads((self.root / "distribution.json").read_bytes())["containers"]["gateway"]["gateway"],
                         ENVOY)


class Workflow(unittest.TestCase):
    """The rehearsal runs the programs that the first job built, checked and retained."""

    def test_the_rehearsal_takes_the_retained_candidate(self):
        code = code_lines((ROOT / ".github/workflows/engineering-distribution.yml").read_text(encoding="utf-8"))
        name = "          name: pre-release-1a-${{ github.sha }}"
        retained = next(step for step in job_parts(code, "distribution")[1] if name in step)
        for part in ("inventory.json", "binaries"):
            self.assertIn("            ${{ runner.temp }}/candidate-build/candidate/" + part, retained)
        self.assertIn("        id: build", retained)
        self.assertIn("      build: ${{ steps.build.outputs.artifact-id }}", job_parts(code, "distribution")[0])
        header, steps = job_parts(code, "commissioned-rehearsal")
        self.assertIn("    needs: distribution", header)
        taken = "          artifact-ids: ${{ needs.distribution.outputs.build }}"
        download = next(index for index, step in enumerate(steps) if taken in step)
        self.assertIn("actions/download-artifact@", steps[download][0])
        self.assertIn("          path: ${{ runner.temp }}/per-service", steps[download])
        self.assertIn('          bash deploy/distribution/build.sh "$RUNNER_TEMP/engineering-distribution" \\\n'
                      '            "$RUNNER_TEMP/per-service/candidate-build/candidate"',
                      "\n".join(steps[download + 1]))
        for step in steps:
            self.assertNotRegex("\n".join(step), r"cargo (\S+ )?build|build_candidate\.py")

    def test_the_scan_checks_both_envoy_pins_before_pulling(self):
        code = code_lines((ROOT / ".github/workflows/engineering-distribution.yml").read_text(encoding="utf-8"))
        _, steps = job_parts(code, "commissioned-rehearsal")
        scan = next("\n".join(step) for step in steps if "docker pull --platform linux/amd64" in "\n".join(step))
        guard = scan[scan.index('jq -e --arg index "$envoy_ref"'):scan.index('docker pull --platform linux/amd64 "$envoy_amd64_ref"')]
        self.assertIn(' --arg child "$envoy_amd64_ref"', guard)
        self.assertIn(".envoy_index == $index and .containers.gateway.gateway == $child", guard)
        self.assertIn('"$RUNNER_TEMP/engineering-distribution/distribution.json"', guard)
        opa_guard = scan[scan.index('jq -e --arg index "$opa_ref"'):scan.index('docker pull --platform linux/amd64 "$opa_amd64_ref"')]
        self.assertIn(' --arg child "$opa_amd64_ref"', opa_guard)
        self.assertIn(".opa_index == $index and .opa_image == $child and .security_adapter_containers.opa == $child", opa_guard)


if __name__ == "__main__":
    unittest.main()
