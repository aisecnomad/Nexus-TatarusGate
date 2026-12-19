"""Safety checks for the disposable cluster runner's downloaded executables."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cluster_runner", HERE / "run_cluster.py")
assert spec and spec.loader
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class DownloadChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.destination = Path(self.temporary.name) / "tool"
        self.bytes = b"verified executable fixture\n"
        self.entry = {"url": "https://example.invalid/tool", "sha256": hashlib.sha256(self.bytes).hexdigest()}

    def download(self, command, **kwargs):
        self.assertEqual(command[:2], ["curl", "--disable"])
        self.assertEqual(kwargs["env"], {"PATH": "/usr/bin"})
        self.assertIn("--proto-redir", command)
        self.assertEqual(command[command.index("--proto-redir") + 1], "=https")
        Path(command[command.index("--output") + 1]).write_bytes(self.bytes)

    def test_hash_checked_before_executable_permission(self):
        with patch.object(runner.subprocess, "run", self.download):
            runner.fetch(self.entry, self.destination, environment={"PATH": "/usr/bin"})
        self.assertEqual(self.destination.read_bytes(), self.bytes)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o500)

    def test_wrong_digest_removes_download_and_refuses(self):
        with patch.object(runner.subprocess, "run", self.download), self.assertRaises(ValueError):
            runner.fetch({**self.entry, "sha256": "0" * 64}, self.destination, environment={"PATH": "/usr/bin"})
        self.assertFalse(self.destination.exists())

    def test_existing_file_and_plain_http_are_not_touched(self):
        self.destination.write_bytes(b"existing")
        with patch.object(runner.subprocess, "run") as called:
            with self.assertRaises(ValueError):
                runner.fetch(self.entry, self.destination, environment={"PATH": "/usr/bin"})
            self.destination.unlink()
            with self.assertRaises(ValueError):
                runner.fetch({**self.entry, "url": "http://example.invalid/tool"}, self.destination, environment={"PATH": "/usr/bin"})
            called.assert_not_called()

    def test_lock_has_exact_images_and_matches_existing_envoy_pin(self):
        lock = json.loads((HERE / "cluster-tools.lock.json").read_text())
        for name in ("kind", "kubectl", "envoy", "calico"):
            self.assertRegex(lock[name]["sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(lock[name]["url"].startswith("https://"))
        self.assertRegex(lock["node_image"], r"@sha256:[0-9a-f]{64}$")
        self.assertEqual(len(lock["calico"]["images"]), 3)
        for digest in lock["calico"]["images"].values():
            self.assertRegex(digest, r"^sha256:[0-9a-f]{64}$")
        baseline = (runner.ROOT / "examples/envoy-baseline/main.go").read_text()
        envoy = re.search(r'envoySHA\s*=\s*"([0-9a-f]{64})"', baseline)
        self.assertIsNotNone(envoy)
        self.assertEqual(lock["envoy"]["sha256"], envoy.group(1))


class EvidenceBoundaryChecks(unittest.TestCase):
    def test_private_environment_discards_ambient_credentials_and_contexts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = runner.private_environment(root, root / "tools", {
                "PATH": "/usr/bin", "AWS_SECRET_ACCESS_KEY": "test-secret", "GITHUB_TOKEN": "test-token",
                "SSH_AUTH_SOCK": "/caller/agent.sock", "HOME": "/caller/home", "PYTHONPATH": "/caller/modules",
                "HELM_DRIVER": "sql", "DOCKER_CONTEXT": "production", "DOCKER_CONFIG": "/caller/docker",
                "HTTPS_PROXY": "http://proxy.example.invalid:3128", "DOCKER_HOST": "unix:///var/run/docker.sock",
            })
            for name in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "SSH_AUTH_SOCK", "PYTHONPATH", "HELM_DRIVER", "DOCKER_CONTEXT"):
                self.assertNotIn(name, environment)
            self.assertEqual(environment["HOME"], str(root / "private-home"))
            self.assertEqual(Path(environment["DOCKER_CONFIG"]).stat().st_mode & 0o777, 0o700)
            self.assertEqual(environment["HTTPS_PROXY"], "http://proxy.example.invalid:3128")
            self.assertEqual(environment["DOCKER_HOST"], "unix:///var/run/docker.sock")
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            runner.private_environment(Path(directory), Path(directory) / "tools", {"DOCKER_HOST": "ssh://production"})

    def test_connection_failure_is_distinct_from_exec_and_tool_failure(self):
        self.assertTrue(runner.tcp_result(subprocess.CompletedProcess([], 0, b"TATARUS_TCP_RESULT=0\n")))
        self.assertFalse(runner.tcp_result(subprocess.CompletedProcess([], 0, b"TATARUS_TCP_RESULT=1\n")))
        for status, output in ((1, b"TATARUS_TCP_RESULT=1\n"), (0, b""), (0, b"TATARUS_TCP_RESULT=127\n"),
                               (0, b"TATARUS_TCP_RESULT=0\nTATARUS_TCP_RESULT=1\n")):
            with self.subTest(status=status, output=output), self.assertRaises(RuntimeError):
                runner.tcp_result(subprocess.CompletedProcess([], status, output))

    def inventory(self, root):
        (root / "chart").mkdir()
        chart = root / "chart" / "candidate.tgz"
        chart.write_bytes(b"test chart bytes")
        record = {"schema": "tatarusgate/engineering-ci-inventory/v1", "status": "unsigned-unqualified",
                  "source": {"commit": "a" * 40}, "sha256": {"chart/candidate.tgz": runner.sha(chart)}}
        (root / "engineering-build.json").write_text(json.dumps(record))
        return record, chart

    def test_chart_must_belong_to_complete_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record, chart = self.inventory(root)
            self.assertEqual(runner.verify_inventory(root, "a" * 40)[1], chart)
            record["sha256"].clear()
            (root / "engineering-build.json").write_text(json.dumps(record))
            with self.assertRaises(ValueError):
                runner.verify_inventory(root, "a" * 40)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.inventory(root)
            (root / "undeclared").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                runner.verify_inventory(root, "a" * 40)

    def test_symlink_parent_and_duplicate_json_are_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            root = parent / "artifacts"
            root.mkdir()
            self.inventory(root)
            (root / "chart").rename(parent / "outside")
            (root / "chart").symlink_to(parent / "outside", target_is_directory=True)
            with self.assertRaises(ValueError):
                runner.verify_inventory(root, "a" * 40)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "record.json"
            path.write_text('{"sha256":{},"sha256":{}}')
            with self.assertRaises(ValueError):
                runner.strict_object(path)
            with path.open("wb") as stream:
                stream.truncate(8 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                runner.strict_object(path)


class RequiredRehearsalChecks(unittest.TestCase):
    """The live rehearsal is the `commissioned-rehearsal` job of the engineering
    distribution workflow, which Verified CI calls. The former `deployment-rehearsal`
    workflow was folded into it; these checks follow the fold."""

    WORKFLOW = ".github/workflows/engineering-distribution.yml"

    def setUp(self):
        self.workflow = runner.yaml.safe_load((runner.ROOT / self.WORKFLOW).read_text())
        self.job = self.workflow["jobs"]["commissioned-rehearsal"]

    def test_rehearsal_is_gated_by_verified_ci_and_cannot_be_softened(self):
        verified = runner.yaml.safe_load((runner.ROOT / ".github/workflows/verified-ci.yml").read_text())
        caller = verified["jobs"]["engineering-distribution"]
        self.assertEqual(caller["uses"], "$/" + self.WORKFLOW)
        self.assertNotIn("continue-on-error", caller)
        self.assertNotIn("if", self.job)
        self.assertNotIn("continue-on-error", self.job)
        self.assertNotIn("secrets", self.job)
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", self.job)

    def test_rehearsal_builds_the_checked_out_revision_and_uploads_only_evidence(self):
        steps = self.job["steps"]
        checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(len(checkouts), 1)
        self.assertIs(checkouts[0]["with"]["persist-credentials"], False)
        downloaded = [step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")]
        self.assertEqual(downloaded, [], "the rehearsal must build the revision it checks out, not fetch one")
        uploaded = [step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")]
        self.assertEqual(len(uploaded), 1)
        self.assertEqual(uploaded[0]["with"]["name"], "commissioned-engineering-${{ github.sha }}")
        paths = uploaded[0]["with"]["path"].splitlines()
        self.assertTrue(paths and all(path.startswith("${{ runner.temp }}/") for path in paths), paths)
        for path in paths:
            self.assertNotRegex(path, r"identity|secret|private|fixture|\.key|\.pem",
                                "generated test authority must never leave the runner")


class ProbeImageArgument(unittest.TestCase):
    def test_only_a_digest_pinned_reference_is_accepted(self):
        good = "docker.io/library/alpine@sha256:" + "a" * 64
        self.assertEqual(runner.digest_reference(good), good)
        for bad in ("alpine:3.25", "alpine@sha256:abc", "Alpine@sha256:" + "a" * 64, "alpine@sha256:" + "g" * 64):
            with self.subTest(bad=bad), self.assertRaises(runner.argparse.ArgumentTypeError):
                runner.digest_reference(bad)


if __name__ == "__main__":
    unittest.main()
