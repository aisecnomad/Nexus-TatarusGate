"""Check the generated artifacts through the CLI without touching a cluster."""

import json
from pathlib import Path
import subprocess
import sys
import unittest

RENDER = Path(__file__).with_name("render.py")
SERVER = "registry.example/reviewed/tool@sha256:" + "a" * 64
SHIM = "registry.example/reviewed/shim@sha256:" + "b" * 64


def render(*args):
    return subprocess.run([sys.executable, "-I", str(RENDER), *args],
                          check=False, capture_output=True, timeout=10)


def workload(server=SERVER, shim=SHIM, egress="10.10.0.10"):
    return render("pod", "--server", server, "--shim", shim, "--egress", egress)


class SandboxPilot(unittest.TestCase):
    def test_isolation_is_a_separate_stage_and_has_no_dns_exception(self):
        result = render("isolation")
        self.assertEqual(result.returncode, 0)
        namespace, network, account = json.loads(result.stdout)["items"]
        self.assertEqual(namespace["metadata"]["labels"]["pod-security.kubernetes.io/enforce"],
                         "restricted")
        self.assertEqual(account["kind"], "ServiceAccount")
        self.assertFalse(account["automountServiceAccountToken"])
        spec = network["spec"]
        self.assertEqual(spec["podSelector"], {})
        self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])
        for direction, key, name in (("egress", "to", "tatarus-egress"),
                                     ("ingress", "from", "tatarus-gateway")):
            self.assertEqual(spec[direction], [{
                key: [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": name}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/name": name}},
                }], "ports": [{"protocol": "TCP", "port": 8443}],
            }])

    def test_only_shim_receives_the_identity_socket(self):
        result = workload()
        self.assertEqual(result.returncode, 0)
        spec = json.loads(result.stdout)["spec"]
        self.assertEqual(spec["runtimeClassName"], "kata")
        self.assertEqual(spec["restartPolicy"], "Never")
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["dnsPolicy"], "None")
        for field in ("hostIPC", "hostPID", "hostNetwork", "shareProcessNamespace"):
            self.assertFalse(spec[field])
        worker, proxy = spec["containers"]
        self.assertNotIn("volumeMounts", worker)
        self.assertEqual(proxy["volumeMounts"][0]["name"], "identity")
        self.assertNotEqual(worker["securityContext"]["runAsUser"], proxy["securityContext"]["runAsUser"])
        for container in (worker, proxy):
            controls = container["securityContext"]
            self.assertTrue(controls["readOnlyRootFilesystem"])
            self.assertFalse(controls["allowPrivilegeEscalation"])
            self.assertEqual(controls["seccompProfile"]["type"], "RuntimeDefault")
            self.assertEqual(controls["capabilities"], {"drop": ["ALL"]})
            self.assertEqual(container["resources"]["limits"], {"cpu": "250m", "memory": "128Mi"})

    def test_invalid_inputs_produce_no_partial_artifact(self):
        for args in ({"server": "registry.example/tool:latest"}, {"shim": SERVER},
                     {"shim": SERVER.replace("/tool@", "/alias@")}, {"server": SERVER + "\n"}, {"egress": "localhost"}, {"egress": "127.0.0.1"}):
            with self.subTest(args=args):
                result = workload(**args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
