"""Check the deployment boundary and exact terminal outcome of the isolated write."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import write_pilot as pilot


CLUSTER = "tg-read-1122334455667788"
NODE = CLUSTER + "-worker"
IMAGE = pilot.write_image.IMAGE + "@sha256:" + "a" * 64
PIN = "b" * 64
KUBE = ["kubectl", "--kubeconfig", "/private/kubeconfig", "--context", "kind-" + CLUSTER,
        "--namespace", "commissioned-read", "--request-timeout", "30s"]
LOG = (f"running 1 test\ntest {pilot.CASE} ... ok\n"
       "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 36 filtered out; finished in 3.21s\n").encode()


class IsolatedWrite(unittest.TestCase):
    def setUp(self):
        self.namespace, self.policy, self.pod = pilot.resources(NODE, IMAGE, PIN)
        self.live = copy.deepcopy(self.pod)
        self.live["metadata"]["uid"] = "observed"
        self.live["spec"]["nodeName"] = NODE
        self.live["status"] = {
            "phase": "Succeeded",
            "initContainerStatuses": [{
                "name": "stage-scratch", "imageID": IMAGE, "restartCount": 0,
                "state": {"terminated": {"exitCode": 0}}}],
            "containerStatuses": [{
                "name": "pilot", "imageID": IMAGE, "restartCount": 0,
                "state": {"terminated": {"exitCode": 0}}}],
        }
        self.review = SimpleNamespace(reports=[{"claim": "RC-2"}, {"claim": "RC-3"}],
                                      publication={"claim": "RC-8", "scope": "rehearsal", "accepted": False},
                                      build={"service_image": "service"}, candidate={"commit": "a" * 40},
                                      deployment=SimpleNamespace(programs={"tatarus-connector": PIN}))

    def check(self, live, log=LOG):
        pilot.check_success(live, "observed", NODE, self.pod, log)

    def test_restricted_namespace_only_loopback_no_secrets_and_no_retry(self):
        self.assertNotEqual(pilot.NAMESPACE, pilot.commission.NAMESPACE)
        self.assertNotEqual(pilot.NAMESPACE, pilot.commission.OBSERVERS_NAMESPACE)
        self.assertEqual(self.namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"], "restricted")
        self.assertEqual(self.policy["spec"], {"podSelector": {}, "policyTypes": ["Ingress", "Egress"],
                                               "ingress": [], "egress": []})
        spec = self.pod["spec"]
        self.assertIs(spec["automountServiceAccountToken"], False)
        self.assertEqual(spec["restartPolicy"], "Never")
        self.assertEqual(spec["volumes"], [{"name": "scratch", "emptyDir": {"sizeLimit": "512Mi"}}])
        self.assertEqual([c["name"] for c in spec["initContainers"]], ["stage-scratch"])
        self.assertEqual(spec["initContainers"][0]["args"], ["stage-runtime", "--mkdir", "0700:/work/private"])
        self.assertEqual(spec["initContainers"][0]["securityContext"]["capabilities"], {"drop": ["ALL"]})
        self.assertEqual(spec["containers"][0]["volumeMounts"],
                         [{"name": "scratch", "mountPath": "/tmp", "subPath": "private"}])
        self.assertEqual(spec["containers"][0]["securityContext"]["capabilities"], {"drop": ["ALL"]})
        for ref, digest in ((IMAGE.split("@")[0] + ":latest", PIN), (IMAGE, "x")):
            with self.assertRaises(RuntimeError):
                pilot.resources(NODE, ref, digest)

    def test_replacement_restarts_command_change_and_other_image_do_not_count(self):
        self.check(self.live)
        for path, value in (
            (("metadata", "uid"), "replacement"), (("spec", "hostNetwork"), True),
            (("spec", "nodeName"), "different"), (("spec", "containers", 0, "args"), []),
            (("spec", "initContainers", 0, "args"), []),
            (("spec", "initContainers", 0, "restartPolicy"), "Always"),
            (("spec", "initContainers", 0, "env"), [{"name": "X", "value": "1"}]),
            (("spec", "containers", 0, "envFrom"), [{}]), (("spec", "securityContext", "runAsUser"), 0),
            (("spec", "containers", 0, "securityContext", "privileged"), True),
            (("spec", "containers", 0, "securityContext", "runAsUser"), 1001),
            (("spec", "containers", 0, "securityContext", "seccompProfile"), {"type": "Unconfined"}),
            (("spec", "containers", 0, "lifecycle"), {"postStart": {"exec": {"command": ["other"]}}}),
            (("spec", "enableServiceLinks"), True),
            (("spec", "automountServiceAccountToken"), True), (("status", "phase"), "Running"),
            (("status", "initContainerStatuses", 0, "imageID"), "other"),
            (("status", "initContainerStatuses", 0, "restartCount"), 1),
            (("status", "containerStatuses", 0, "imageID"), "other"),
            (("status", "containerStatuses", 0, "state", "terminated", "exitCode"), False),
            (("status", "containerStatuses", 0, "restartCount"), 1),
        ):
            live = copy.deepcopy(self.live)
            item = live
            for key in path[:-1]:
                item = item[key]
            item[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                self.check(live)

    def test_no_pass_for_a_skipped_or_unrelated_case(self):
        for data in (LOG * 2, LOG[:-80], b"", LOG.replace(b"1 passed", b"0 passed"),
                     LOG.replace(b" ... ok", b" ... ignored"), LOG.replace(pilot.CASE.encode(), b"other"),
                     LOG + b"x" * pilot.LIMIT):
            with self.assertRaises(RuntimeError):
                self.check(self.live, data)

    def run_pilot(self):
        return pilot.run(KUBE, Path("/private/fixture"), None, "service", None, self.review)

    def test_failed_preceding_review_prevents_even_building_the_pilot(self):
        for field, bad in (("reports", [{"claim": "RC-3"}]), ("publication", None),
                           ("build", {"service_image": "other"})):
            with patch.object(self.review, field, bad), patch.object(pilot.commission, "output") as cmd:
                with self.assertRaises(RuntimeError):
                    self.run_pilot()
                cmd.assert_not_called()

    def collect(self, final):
        responses = [(CLUSTER + "-control-plane\n" + NODE + "\n" + NODE + "2\n").encode(),
                     *(json.dumps(x).encode() for x in [self.namespace, self.policy, self.live, self.live, final])]
        with patch.object(pilot.commission, "output", side_effect=responses) as kubectl, \
                patch.object(pilot, "install"), patch.object(pilot, "harness"), \
                patch.object(pilot.write_image, "build", return_value={"image": IMAGE}), \
                patch.object(pilot.commission, "bounded_output", return_value=(0, b"private\n" + LOG)):
            report = self.run_pilot()
        order = [json.loads(call.kwargs["input"])["kind"] for call in kubectl.call_args_list if "input" in call.kwargs]
        self.assertEqual(order, ["Namespace", "NetworkPolicy", "Pod"])
        return report

    def test_replacement_during_log_collection_is_inconclusive(self):
        replacement = copy.deepcopy(self.live)
        replacement["metadata"]["uid"] = "other"
        with self.assertRaises(RuntimeError):
            self.collect(replacement)

    def test_create_policy_before_pod_then_check_one_matching_result_without_exposing_logs(self):
        report = self.collect(self.live)
        self.assertTrue(report["success"])
        self.assertFalse(report["release_authorized"])
        self.assertEqual(report["approval"], "simulated-webauthn")
        self.assertNotIn("private", json.dumps(report))
