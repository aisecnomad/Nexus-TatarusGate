"""Safety checks for the disposable cluster runner's downloaded executables."""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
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


class RunnerWithoutItsChart(unittest.TestCase):
    """The per-service chart was folded into deploy/helm/tatarusgate and this
    runner was not ported (known limit DOC-6). It must say so and create
    nothing, instead of failing part-way with a cluster already up."""

    def test_a_missing_chart_stops_the_run_and_names_the_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "charts/tatarusgate"
            with patch.object(runner, "ROOT", Path(directory)):
                with self.assertRaises(SystemExit) as stopped:
                    runner.require_per_service_chart(missing)
        message = str(stopped.exception)
        self.assertIn("charts/tatarusgate", message)
        self.assertIn("Nothing was created", message)
        self.assertIn("deploy/rehearsal/commission/README.md", message)
        self.assertIn("DOC-6", message)

    def test_a_present_chart_lets_the_run_start(self):
        with tempfile.TemporaryDirectory() as directory:
            chart = Path(directory) / "charts/tatarusgate"
            chart.mkdir(parents=True)
            (chart / "Chart.yaml").write_text("name: tatarusgate\n")
            (chart / "values.yaml").write_text("{}\n")
            runner.require_per_service_chart(chart)

    def test_main_checks_for_the_chart_before_it_reads_or_creates_anything(self):
        arguments = ["run_cluster.py", "--artifacts", "/nonexistent/artifacts",
                     "--fixture-helper", "/nonexistent/helper", "--helm", "/nonexistent/helm",
                     "--output", "/nonexistent/output"]
        with patch.object(sys, "argv", arguments), \
                patch.object(runner, "require_per_service_chart",
                                  side_effect=SystemExit("stopped first")) as guard:
            with self.assertRaises(SystemExit) as stopped:
                runner.main()
        guard.assert_called_once_with()
        self.assertEqual(str(stopped.exception), "stopped first")

    def test_the_guard_and_the_tree_agree(self):
        # While the chart is absent the guard refuses; once a port restores a
        # chart at this path it passes. Either way the runner tells the truth.
        present = (runner.PER_SERVICE_CHART / "Chart.yaml").is_file()
        if present:
            runner.require_per_service_chart()
        else:
            with self.assertRaises(SystemExit):
                runner.require_per_service_chart()


if __name__ == "__main__":
    unittest.main()
