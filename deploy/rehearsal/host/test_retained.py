"""Retained host lifecycle checks with a simulated Docker inventory and Kubernetes API."""

import json
import os
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

import retained


class RetainedHostTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.fd = os.open(self.root, os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.args = SimpleNamespace(state=self.root, name="tatarus-review", kind="kind",
                                    kubectl="kubectl", action="setup", ready_timeout=8)
        self.config = self.root / "kubeconfig"
        self.record = self.root / "identity.json"
        self.names = {f"tatarus-review-{role}": f"{index:064x}"
                      for index, role in enumerate(("control-plane", "worker", "worker2"), 1)}
        self.nodes = {}
        self.status = {node: "running" for node in self.names.values()}
        self.uid = str(UUID(int=17))
        self.api_failures = 0
        self.ready_failures = 0
        self.commands = []
        self.enterContext(patch.object(retained, "run", side_effect=self.command))
        self.enterContext(patch.object(retained, "node_ids", side_effect=lambda _name: self.nodes.copy()))
        self.enterContext(patch.object(retained.time, "sleep"))

    def command(self, *args, **options):
        self.commands.append((args, options))
        if args[:2] == ("kind", "create"):
            self.assertFalse(self.nodes)
            self.nodes = self.names.copy()
            self.config.write_text("fixture")
            self.config.chmod(0o600)
        elif args[:2] == ("docker", "inspect"):
            return self.status[args[-1]]
        elif args[:2] == ("docker", "start"):
            self.status[args[-1]] = "running"
        elif "view" in args:
            ctx = "kind-tatarus-review"
            return json.dumps({"current-context": ctx, "contexts": [{"name": ctx}],
                               "clusters": [{"name": ctx, "cluster": {"server": "https://127.0.0.1:12345"}}]})
        elif "get" in args:
            if self.api_failures:
                self.api_failures -= 1
                raise subprocess.CalledProcessError(1, args)
            return self.uid
        elif "wait" in args:
            if self.ready_failures:
                self.ready_failures -= 1
                raise subprocess.CalledProcessError(1, args)
        else:
            self.fail(f"unexpected command {args}")
        return ""

    def setup_cluster(self):
        return retained.manage(self.args, self.fd)

    def test_cold_resume_starts_only_stopped_verified_ids_and_waits_for_api(self):
        self.assertEqual(self.setup_cluster()["result"], "created")
        self.commands.clear()
        stopped = self.names["tatarus-review-control-plane"]
        self.status[stopped] = "exited"
        self.status[self.names["tatarus-review-worker"]] = "restarting"
        self.api_failures = 1
        self.assertEqual(self.setup_cluster()["result"], "resumed")
        commands = [args for args, _options in self.commands]
        self.assertEqual([args for args in commands if args[:2] == ("docker", "start")],
                         [("docker", "start", stopped)])
        self.assertEqual(len([args for args in commands if "get" in args]), 2)
        self.assertLess(commands.index(("docker", "start", stopped)),
                        next(i for i, args in enumerate(commands) if "get" in args))
        self.assertIn("wait", commands[-1])

    def test_first_api_timeout_can_finish_registration_without_recreating(self):
        self.api_failures = 1
        with patch.object(retained.time, "monotonic", side_effect=[0, 0, 7, 8]):
            with self.assertRaisesRegex(TimeoutError, "within 8 seconds"):
                self.setup_cluster()
        create, options = self.commands[0]
        self.assertIn("--wait", create)
        self.assertIn("8s", create)
        self.assertIsNone(options["timeout"])
        pending = json.loads(self.record.read_text())
        self.assertIsNone(pending["kube_system_uid"])
        self.assertEqual(pending["nodes"], self.names)
        self.args.action = "delete"
        with self.assertRaisesRegex(ValueError, "finish initial setup"):
            self.setup_cluster()
        self.args.action = "setup"
        self.commands.clear()
        self.assertEqual(self.setup_cluster()["result"], "created")
        self.assertFalse(any(args[:2] == ("kind", "create") for args, _ in self.commands))
        self.assertEqual(json.loads(self.record.read_text())["kube_system_uid"], self.uid)

    def test_first_node_readiness_timeout_preserves_the_verified_uid(self):
        self.ready_failures = 1
        with self.assertRaises(subprocess.CalledProcessError):
            self.setup_cluster()
        self.assertEqual(json.loads(self.record.read_text())["kube_system_uid"], self.uid)
        self.commands.clear()
        self.assertEqual(self.setup_cluster()["result"], "resumed")
        self.assertFalse(any(args[:2] == ("kind", "create") for args, _ in self.commands))

    def test_changed_node_or_kubeconfig_cannot_start_a_container(self):
        self.setup_cluster()
        self.commands.clear()
        self.nodes["tatarus-review-worker"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "Docker node identity changed"):
            self.setup_cluster()
        self.nodes = self.names.copy()
        self.config.write_text("changed fixture")
        with self.assertRaisesRegex(ValueError, "kubeconfig changed"):
            self.setup_cluster()
        self.assertEqual(self.commands, [])

    def test_changed_live_uid_is_rejected_without_retry_or_replacement(self):
        self.setup_cluster()
        original = self.record.read_bytes()
        self.commands.clear()
        self.uid = str(UUID(int=19))
        with self.assertRaisesRegex(ValueError, "Kubernetes cluster identity changed"):
            self.setup_cluster()
        self.assertEqual(self.record.read_bytes(), original)
        self.assertEqual(sum("get" in args for args, _ in self.commands), 1)
        self.assertFalse(any("wait" in args for args, _ in self.commands))

    def test_delete_does_not_boot_an_unreachable_cluster(self):
        self.setup_cluster()
        self.args.action = "delete"
        self.commands.clear()
        self.api_failures = 1
        with self.assertRaises(subprocess.CalledProcessError):
            self.setup_cluster()
        self.assertFalse(any(args[:2] in {("docker", "start"), ("kind", "delete")}
                             for args, _ in self.commands))


if __name__ == "__main__":
    unittest.main()
