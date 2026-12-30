"""Offline checks for the commissioned processor's mounted policy."""

import json
import subprocess
import unittest
from unittest.mock import call, patch

import claim_floor as floor
import kind_read as commission


ROOTS = "a" * 64
COMMIT = "b" * 40
IMAGE = "ghcr.io/aisecnomad/tatarusgate@sha256:" + "c" * 64
FLOOR = "d" * 64
KUBE = ["kubectl", "--kubeconfig", "/private/kubeconfig", "--context", "kind-tg-read-" + "1" * 16,
        "--namespace", commission.NAMESPACE, "--request-timeout", "30s"]
NAME = commission.stateful_pod_name("processor")
SUMMARY = {
    "trust_domain": "drill.example", "bundle_kind": "platform", "version": 1,
    "is_rollback": False, "floor_sha256": FLOOR, "signers": ["person:7f3a9c02", "person:7f3a9c01"],
}


def pod(name):
    return {
        "metadata": {"name": name, "uid": name + "-uid", "namespace": commission.NAMESPACE,
                     "labels": {"app.kubernetes.io/name": "tatarusgate",
                                "app.kubernetes.io/instance": commission.RELEASE,
                                "app.kubernetes.io/component": "processor"}},
        "spec": {
            "initContainers": [{"name": "stage-inputs", "image": IMAGE,
                                "command": ["/usr/local/bin/tatarusctl"], "args": ["stage-runtime"]}],
            "containers": [{
                "name": "processor", "image": IMAGE, "command": ["/usr/local/bin/tatarus-extproc-server"],
                "args": ["serve", "--trust-domain", "drill.example", "--trust-roots", floor.ROOTS,
                         "--trust-roots-sha256", ROOTS, "--policy-bundle", floor.BUNDLE],
                "volumeMounts": [{"name": "inputs", "mountPath": "/run/tatarus", "readOnly": True},
                                 {"name": "state", "mountPath": "/var/lib/tatarus/private",
                                  "subPath": "private"}],
            }],
        },
        "status": {
            "phase": "Running", "conditions": [{"type": "Ready", "status": "True"}],
            "initContainerStatuses": [{"name": "stage-inputs", "imageID": IMAGE,
                                       "state": {"terminated": {"exitCode": 0}}}],
            "containerStatuses": [{"name": "processor", "imageID": IMAGE.partition("@")[2],
                                   "ready": True, "state": {"running": {}}}],
        },
    }


class InstalledFloor(unittest.TestCase):
    def setUp(self):
        self.pods = {NAME: pod(NAME)}
        self.uids = {NAME: NAME + "-uid"}
        self.source = self.enterContext(patch.object(floor.review, "floor_sha256_for_commit", return_value=FLOOR))
        self.run = self.enterContext(patch.object(commission, "bounded_output",
                                                  return_value=(0, json.dumps(SUMMARY).encode())))

    def verify(self, kube=KUBE):
        return floor.verify_installed_floor(kube, self.pods, self.uids, {"services": IMAGE}, COMMIT, ROOTS)

    def test_optional_publication_pin_is_enforced_inside_the_processor(self):
        def check(pin):
            return floor.verify_installed_floor(KUBE, self.pods, self.uids, {"services": IMAGE},
                                                COMMIT, ROOTS, bundle_digest=pin)

        with self.assertRaises(RuntimeError):
            check("bad")
        self.run.assert_not_called()
        pin = "ab" * 32
        check(pin)
        self.assertEqual(self.run.call_args.args[0][-2:], ["--bundle-digest", pin])

    def test_every_commissioned_processor_checks_its_own_mounted_policy(self):
        second = "r1a-processor-1"
        self.pods[second] = pod(second)
        self.uids[second] = second + "-uid"
        expected = {"floor_sha256": FLOOR, "processors": 2, "version": 1, "verified_distinct_signers": 2}
        self.assertEqual(self.verify(), expected)
        self.source.assert_called_once_with(COMMIT, repo=commission.REPO)
        self.assertEqual(self.run.call_args_list, [
            call([*KUBE, "exec", name, "-c", "processor", "--", "/usr/local/bin/tatarusctl", "policy", "verify",
                  "--trust-roots", "/run/tatarus/config/trust-roots.json", "--trust-roots-digest", ROOTS,
                  "--bundle", "/run/tatarus/config/policy-bundle.json"], 4096, 30)
            for name in (NAME, second)
        ])
        self.assertEqual(self.verify(KUBE[:5] + KUBE[7:] + KUBE[5:7]), expected)
        self.run.side_effect = [(0, json.dumps(SUMMARY).encode()), (1, b"private failure")]
        with self.assertRaisesRegex(RuntimeError, "^" + floor.REFUSED + "$"):
            self.verify()

    def test_invalid_cli_result_never_reaches_the_receipt(self):
        raw = json.dumps(SUMMARY).encode()
        results = [(1, raw), (0, raw + b" " * floor.LIMIT), (0, b"private text"), (0, b"\xff"),
                   (0, b'{"version":1,' + raw[1:]), (0, b"{}")]
        for change in ({"version": True}, {"version": 2}, {"is_rollback": 0}, {"is_rollback": True},
                       {"trust_domain": "elsewhere"}, {"floor_sha256": "e" * 64}, {"bundle_kind": "team"},
                       {"signers": ["person:7f3a9c01"] * 2}, {"signers": ["person:a", "person:b"]},
                       {"signers": SUMMARY["signers"] * 2}, {"extra": "private text"}):
            results.append((0, json.dumps(SUMMARY | change).encode()))
        self.run.side_effect = [*results, subprocess.TimeoutExpired("private command", 1)]
        for n in range(len(results) + 1):
            with self.subTest(n=n), self.assertRaisesRegex(RuntimeError, "^" + floor.REFUSED + "$"):
                self.verify()

    def test_only_the_exact_writable_private_state_bind_can_invoke_the_policy_cli(self):
        self.assertEqual(self.verify()["processors"], 1)
        self.run.assert_called_once()
        self.run.reset_mock()
        exact = {"name": "state", "mountPath": "/var/lib/tatarus/private", "subPath": "private"}
        refused = [
            {"name": "state", "mountPath": "/var/lib/tatarus"},
            exact | {"mountPath": "/var/lib/tatarus"},
            exact | {"mountPath": "/var/lib/tatarus/other"},
            {"name": "state", "mountPath": "/var/lib/tatarus/private"},
            exact | {"subPath": "other"},
            exact | {"subPath": None},
            exact | {"subPathExpr": "private"},
            {"name": "state", "mountPath": "/var/lib/tatarus/private", "subPathExpr": "private"},
            exact | {"readOnly": True},
            exact | {"readOnly": False},
            exact | {"mountPropagation": "Bidirectional"},
        ]
        for binding in refused:
            self.pods[NAME] = pod(NAME)
            self.pods[NAME]["spec"]["containers"][0]["volumeMounts"][1] = binding
            with self.subTest(binding=binding), self.assertRaisesRegex(RuntimeError, "^" + floor.REFUSED + "$"):
                self.verify()
            self.run.assert_not_called()

    def test_changed_inputs_never_run_a_command_in_the_pod(self):
        for path, value in (
            (("metadata", "uid"), "replacement"), (("metadata", "namespace"), "other"),
            (("metadata", "labels", "app.kubernetes.io/component"), "connector"),
            (("spec", "containers", 0, "args", -1), "/other/bundle"),
            (("spec", "containers", 0, "args", 6), "0" * 64),
            (("spec", "containers", 0, "volumeMounts", 0, "readOnly"), False),
            (("spec", "containers", 0, "image"), IMAGE + "-different"),
            (("status", "containerStatuses", 0, "imageID"), "sha256:" + "0" * 64),
            (("status", "containerStatuses", 0, "ready"), False),
            (("status", "initContainerStatuses", 0, "state", "terminated", "exitCode"), 1),
        ):
            self.pods[NAME] = item = pod(NAME)
            for key in path[:-1]:
                item = item[key]
            item[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                self.verify()
        self.pods[NAME] = pod(NAME)
        self.pods[NAME]["spec"]["containers"][0]["args"].append("--policy-bundle=/other")
        with self.assertRaises(RuntimeError):
            self.verify()
        self.pods[NAME] = pod(NAME)
        with self.assertRaises(RuntimeError):
            self.verify(KUBE[:4] + ["production"] + KUBE[5:])
        self.source.side_effect = ValueError("unavailable Git blob")
        with self.assertRaises(RuntimeError):
            self.verify()
        self.run.assert_not_called()
