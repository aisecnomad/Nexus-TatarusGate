#!/usr/bin/env python3
"""Render the engineering chart and test security boundaries, without a cluster.

These are manifest tests, not evidence that a particular CNI enforces policy.
Run authenticated route and storage recovery checks separately on the deployment.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts" / "tatarusgate"
FIXTURE = ROOT / "tools" / "helm" / "render-values.yaml"
HELM = "helm"


def render(overrides: dict | None = None, *, success: bool = True) -> list[dict]:
    # Helm reads the override document on stdin. The names in it identify
    # existing Secrets; they are not secret material, and they are not written
    # into a file.
    result = subprocess.run(
        [HELM, "template", "r1a", str(CHART), "--namespace", "tatarus-system",
         "--kube-version", "1.35.0", "-f", str(FIXTURE), "-f", "-"],
        input=json.dumps(overrides or {}),
        capture_output=True, text=True, check=False, timeout=30,
    )
    if success:
        if result.returncode:
            raise AssertionError(result.stderr)
        return [item for item in yaml.safe_load_all(result.stdout) if item]
    if not result.returncode:
        raise AssertionError("invalid values unexpectedly rendered")
    return []


def by_kind(documents: list[dict], kind: str) -> list[dict]:
    return [item for item in documents if item["kind"] == kind]


def matches(selector: dict, labels: dict) -> bool:
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        actual = labels.get(expression["key"])
        if expression["operator"] != "In":
            raise AssertionError("extend policy model before adding another selector operator")
        if actual not in expression["values"]:
            return False
    return True


def peer_matches(peer: dict, namespace: str, labels: dict, policy_namespace: str) -> bool:
    if "ipBlock" in peer:
        raise AssertionError("unrestricted address egress is outside this chart's contract")
    if "namespaceSelector" in peer:
        if not matches(peer["namespaceSelector"], {"kubernetes.io/metadata.name": namespace}):
            return False
    elif namespace != policy_namespace:
        return False
    return matches(peer.get("podSelector", {}), labels)


def permits(policies: list[dict], source: tuple[str, dict], target: tuple[str, dict], port: int) -> bool:
    """Evaluate additive TCP policy for this chart's explicit pod/namespace rules."""
    for direction, subject, other, peers_key in (
        ("Egress", source, target, "to"), ("Ingress", target, source, "from")
    ):
        namespace, labels = subject
        relevant = [policy for policy in policies
                    if policy["metadata"].get("namespace", "tatarus-system") == namespace
                    and direction in policy["spec"]["policyTypes"]
                    and matches(policy["spec"]["podSelector"], labels)]
        if not relevant:
            continue
        allowed = False
        for policy in relevant:
            for rule in policy["spec"].get(direction.lower(), []):
                ports = rule.get("ports", [])
                if ports and not any(p.get("protocol", "TCP") == "TCP" and p["port"] == port for p in ports):
                    continue
                peers = rule.get(peers_key, [])
                if not peers or any(peer_matches(peer, other[0], other[1], namespace) for peer in peers):
                    allowed = True
        if not allowed:
            return False
    return True


class ChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = render()
        cls.workloads = by_kind(cls.documents, "StatefulSet")
        cls.policies = by_kind(cls.documents, "NetworkPolicy")

    def pod(self, component: str) -> tuple[str, dict]:
        return ("tatarus-system", {"app.kubernetes.io/name": "tatarusgate",
                                  "app.kubernetes.io/instance": "r1a",
                                  "app.kubernetes.io/component": component})

    def workload(self, component: str) -> dict:
        return next(item for item in self.workloads if item["metadata"]["name"] == f"r1a-{component}")

    def test_digest_only_images_and_nonroot_containers(self) -> None:
        self.assertEqual(len(self.workloads), 7)
        for workload in self.workloads:
            spec = workload["spec"]["template"]["spec"]
            self.assertEqual(workload["spec"]["replicas"], 1)
            self.assertEqual(spec["nodeSelector"], {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"})
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertFalse(spec["enableServiceLinks"])
            self.assertTrue(spec["securityContext"]["runAsNonRoot"])
            self.assertGreater(spec["securityContext"]["runAsUser"], 0)
            self.assertNotIn("hostNetwork", spec)
            self.assertNotIn("hostPID", spec)
            self.assertNotIn("hostIPC", spec)
            for container in spec["containers"] + spec["initContainers"]:
                self.assertRegex(container["image"], r"^[^@]+@sha256:[a-f0-9]{64}$")
                security = container["securityContext"]
                self.assertFalse(security["allowPrivilegeEscalation"])
                self.assertTrue(security["readOnlyRootFilesystem"])
                self.assertTrue(security["runAsNonRoot"])
                self.assertEqual(security["capabilities"]["drop"], ["ALL"])
                self.assertEqual(security["seccompProfile"]["type"], "RuntimeDefault")
                self.assertIn("limits", container["resources"])
                self.assertIn("requests", container["resources"])
                if container["command"][0] == "/bin/sh":
                    self.assertIn("/init@sha256:", container["image"])
                else:
                    self.assertTrue(container["command"][0].startswith("/usr/local/bin/"))
            for volume in spec["volumes"]:
                self.assertNotIn("hostPath", volume)

    def test_wal_access_pins_and_processor_adapter_modes(self) -> None:
        for evaluation in (False, True):
            docs = render({"gateway": {"evaluationAdapters": True}}) if evaluation else self.documents
            workload = next(d for d in by_kind(docs, "StatefulSet") if d["metadata"]["name"] == "r1a-gateway")
            spec = workload["spec"]["template"]["spec"]
            args = next(c["args"] for c in spec["containers"] if c["name"] == "processor")
            source = next(v["secret"] for v in spec["volumes"] if v["name"] == "processor-source")
            self.assertEqual(args[args.index("--wal-access-version") + 1], "7")
            self.assertEqual(args[args.index("--wal-access-sha256") + 1], "3" * 64)
            self.assertEqual("--evaluation-adapters" in args, evaluation)
            self.assertEqual("--security-adapters" in args, not evaluation)
            self.assertEqual("/etc/tatarusgate/gateway/security-adapters.json" in args, not evaluation)
            self.assertEqual(any(item["key"] == "security-adapters.json" for item in source["items"]),
                             not evaluation)

    def test_state_is_retained_and_not_shared_by_independent_wal_replicas(self) -> None:
        claims = by_kind(self.documents, "PersistentVolumeClaim")
        self.assertEqual(len(claims), 7)
        self.assertEqual(len({claim["metadata"]["name"] for claim in claims}), 7)
        for claim in claims:
            self.assertEqual(claim["metadata"]["annotations"]["helm.sh/resource-policy"], "keep")
            self.assertEqual(claim["spec"]["accessModes"], ["ReadWriteOncePod"])
        wal_claims = []
        for name in ("wal-0", "wal-1", "wal-2"):
            volumes = self.workload(name)["spec"]["template"]["spec"]["volumes"]
            wal_claims.append(next(v["persistentVolumeClaim"]["claimName"] for v in volumes if v["name"] == "data"))
        self.assertEqual(len(set(wal_claims)), 3)

    def test_no_secret_values_or_rbac_created(self) -> None:
        for kind in ("Secret", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
            self.assertEqual(by_kind(self.documents, kind), [])
        for workload in self.workloads:
            spec = workload["spec"]["template"]["spec"]
            sources = {v["name"] for v in spec["volumes"] if "secret" in v}
            for runtime in spec["containers"]:
                self.assertFalse(sources.intersection(m["name"] for m in runtime["volumeMounts"]))
            scripts = "\n".join(c.get("args", [""])[0] for c in spec["initContainers"])
            self.assertIn("umask 077", scripts)
            self.assertIn("chmod 0700", scripts)
            self.assertIn("chmod 0400", scripts)
            self.assertNotIn("chmod 0600", scripts)
            self.assertNotIn("chmod 0440", scripts)
            for volume in spec["volumes"]:
                secret = volume.get("secret")
                if secret is not None:
                    self.assertEqual(secret["defaultMode"], 0o400)

    def test_backend_credential_and_volume_are_confined(self) -> None:
        gateway = self.workload("gateway")["spec"]["template"]["spec"]
        self.assertNotIn("connector-backend-credential", json.dumps(gateway))
        self.assertNotIn("records.sock", json.dumps(gateway))
        connector = self.workload("connector")["spec"]["template"]["spec"]
        front = next(c for c in connector["containers"] if c["name"] == "connector")
        back = next(c for c in connector["containers"] if c["name"] == "backend")
        self.assertNotIn("data", [m["name"] for m in front["volumeMounts"]])
        self.assertEqual(back["securityContext"]["runAsUser"], 65533)
        self.assertIn("--backend-uid", front["args"])
        self.assertIn("65533", front["args"])
        self.assertIn("--connector-uid", back["args"])
        self.assertIn("65532", back["args"])
        self.assertNotIn("--seed", back["args"])
        prepare = next(c for c in connector["initContainers"] if c["name"] == "verify-backend-state")
        self.assertEqual(prepare["args"], ["backend-init", "--state-dir", "/var/lib/tatarusgate/backend/state"])
        self.assertNotIn("--seed", prepare["args"])
        sender = next(v["secret"] for v in gateway["volumes"] if v["name"] == "sender-identity-source")
        listener = next(v["secret"] for v in gateway["volumes"] if v["name"] == "processor-source")
        self.assertEqual(sender["secretName"], "enrolled-gateway-sender")
        self.assertEqual(listener["secretName"], "enrolled-gateway")
        self.assertNotEqual(sender["secretName"], listener["secretName"])
        self.assertEqual({i["key"] for i in sender["items"]}, {"certificate-chain.pem", "private-key.pem", "trust-bundle.pem"})
        self.assertIn("node.key", {i["key"] for i in listener["items"]})
        envoy = next(c for c in gateway["containers"] if c["name"] == "envoy")
        processor = next(c for c in gateway["containers"] if c["name"] == "processor")
        envoy_mounts = {m["name"] for m in envoy["volumeMounts"]}
        self.assertTrue(envoy_mounts.isdisjoint({"processor-source", "processor-private", "sender-source"}))
        self.assertIn("/etc/tatarusgate/gateway/private-key.pem", processor["args"])
        self.assertIn("/etc/tatarusgate/gateway-sender/private-key.pem", processor["args"])
        self.assertIn("--sender-private-key", processor["args"])
        self.assertIn("--sender-identity", processor["args"])
        self.assertIn("--security-adapters", processor["args"])
        self.assertIn("--wal-access-version", processor["args"])

    def test_network_policy_closes_direct_backend_and_control_plane_access(self) -> None:
        agent = ("tatarus-agents", {"app.kubernetes.io/name": "tatarus-agent"})
        foreign = ("tatarus-system", {"app.kubernetes.io/name": "untrusted"})
        self.assertTrue(permits(self.policies, agent, self.pod("gateway"), 8443))
        for component, port in (("connector", 8443), ("tokend", 8443), ("revocation", 7100), ("wal-0", 7000)):
            self.assertFalse(permits(self.policies, agent, self.pod(component), port), component)
            self.assertFalse(permits(self.policies, foreign, self.pod(component), port), component)
        self.assertFalse(permits(self.policies, agent, self.pod("gateway"), 9443))
        unlabeled = ("tatarus-agents", {})
        self.assertFalse(permits(self.policies, unlabeled, foreign, 443))
        self.assertFalse(permits(self.policies, unlabeled, self.pod("gateway"), 8443))
        self.assertTrue(permits(self.policies, self.pod("gateway"), self.pod("connector"), 8443))
        self.assertTrue(permits(self.policies, self.pod("gateway"), self.pod("tokend"), 8443))
        self.assertTrue(permits(self.policies, self.pod("tokend"), self.pod("wal-0"), 7000))
        self.assertTrue(permits(self.policies, self.pod("connector"), self.pod("tokend"), 8443))
        self.assertFalse(permits(self.policies, self.pod("connector"), self.pod("wal-0"), 7000))
        self.assertFalse(permits(self.policies, self.pod("wal-0"), foreign, 443))

    def test_independent_audit_reader_is_scoped_to_wal(self) -> None:
        docs = render({"network": {"auditReader": {"enabled": True, "namespace": "audit-domain", "podLabels": {"app": "reconciler"}}}})
        policies = by_kind(docs, "NetworkPolicy")
        reader = ("audit-domain", {"app": "reconciler"})
        self.assertTrue(permits(policies, reader, self.pod("wal-0"), 7000))
        self.assertFalse(permits(policies, reader, self.pod("revocation"), 7100))
        self.assertFalse(permits(policies, reader, self.pod("connector"), 8443))
        self.assertFalse(permits(policies, ("audit-domain", {"app": "other"}), self.pod("wal-0"), 7000))

    def test_trusted_initiator_is_scoped_to_token_service(self) -> None:
        docs = render({"network": {"tokenInitiator": {"enabled": True, "namespace": "trusted-edge", "podLabels": {"app": "edge"}}}})
        policies = by_kind(docs, "NetworkPolicy")
        initiator = ("trusted-edge", {"app": "edge"})
        self.assertTrue(permits(policies, initiator, self.pod("tokend"), 8443))
        self.assertFalse(permits(policies, initiator, self.pod("connector"), 8443))
        self.assertFalse(permits(policies, initiator, self.pod("wal-0"), 7000))
        self.assertFalse(permits(policies, ("trusted-edge", {"app": "other"}), self.pod("tokend"), 8443))

    def test_envoy_fail_closed_and_sender_binding(self) -> None:
        cm = by_kind(self.documents, "ConfigMap")[0]
        envoy = yaml.safe_load(cm["data"]["envoy.yaml"])
        listener = envoy["static_resources"]["listeners"][0]
        tls = listener["filter_chains"][0]["transport_socket"]["typed_config"]
        self.assertTrue(tls["require_client_certificate"])
        hcm = listener["filter_chains"][0]["filters"][0]["typed_config"]
        filters = hcm["http_filters"]
        self.assertEqual([f["name"] for f in filters], ["envoy.filters.http.ext_authz", "envoy.filters.http.ext_proc", "envoy.filters.http.router"])
        auth, proc = (f["typed_config"] for f in filters[:2])
        self.assertTrue(auth["include_peer_certificate"])
        self.assertTrue(auth["encode_raw_headers"])
        for config in (auth, proc):
            self.assertFalse(config["failure_mode_allow"])
        self.assertFalse(proc["allow_mode_override"])
        self.assertEqual(proc["processing_mode"]["request_body_mode"], "BUFFERED")
        self.assertEqual(proc["message_timeout"], "5s")
        for cluster in envoy["static_resources"]["clusters"]:
            self.assertEqual(cluster["connect_timeout"], "0.25s")
        backend = next(c for c in envoy["static_resources"]["clusters"] if c["name"] == "records")
        cert = backend["transport_socket"]["typed_config"]["common_tls_context"]["tls_certificates"][0]
        self.assertEqual(cert["private_key"]["filename"], "/etc/tatarusgate/envoy/sender/private-key.pem")
        self.assertNotIn("/etc/tatarusgate/gateway/private-key.pem", json.dumps(envoy))
        self.assertNotIn("admin", envoy)

    def test_explicit_bootstrap_is_suspended_and_one_time(self) -> None:
        self.assertEqual(by_kind(self.documents, "Job"), [])
        docs = render({"suspend": True, "bootstrap": {"enabled": True}})
        self.assertEqual(len(by_kind(docs, "Job")), 2)
        for workload in by_kind(docs, "StatefulSet"):
            self.assertEqual(workload["spec"]["replicas"], 0)
        for job in by_kind(docs, "Job"):
            self.assertEqual(job["spec"]["template"]["spec"]["nodeSelector"], {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"})
            for volume in job["spec"]["template"]["spec"]["volumes"]:
                secret = volume.get("secret")
                if secret is not None:
                    self.assertEqual(secret["defaultMode"], 0o400)
            self.assertEqual(job["spec"]["backoffLimit"], 0)
            self.assertEqual(job["spec"]["template"]["spec"]["restartPolicy"], "Never")
            self.assertNotIn("helm.sh/hook", job["metadata"].get("annotations", {}))
        render({"suspend": False, "bootstrap": {"enabled": True}}, success=False)

    def test_values_refuse_downgrades_and_misspellings(self) -> None:
        invalid = [
            {"images": {"extproc": {"digest": "latest"}}},
            {"images": {"connector": {"digest": ""}}},
            {"suspnd": True},
            {"persistence": {"accessMode": "ReadWriteMany"}},
            {"gateway": {"agentIdentities": []}},
            {"gateway": {"evaluationAdapters": "false"}},
            {"wal": {"accessSha256": ""}},
            {"wal": {"accessSha256": "not-a-sha"}},
            {"wal": {"accessVersion": "0"}},
            {"wal": {"accessVersion": "1.5"}},
            {"gateway": {"route": "https://tools.test/records"}},
            {"gateway": {"agentIdentities": ["spiffe://other.example/ns/agents/sa/agent"]}},
            {"network": {"agentNamespace": "tatarus-system"}},
            {"network": {"postgres": {"enabled": True}}},
            {"network": {"auditReader": {"enabled": True}}},
            {"network": {"tokenInitiator": {"enabled": True}}},
            {"network": {"tokenInitiator": {"enabled": True, "namespace": "tatarus-agents", "podLabels": {"app": "edge"}}}},
            {"network": {"auditReader": {"enabled": True, "namespace": "tatarus-system", "podLabels": {"app": "audit"}}}},
            {"trust": {"rootsSha256": "bad-pin"}},
            {"gateway": {"senderIdentitySecret": "enrolled-gateway"}},
            {"gateway": {"envoyIdentitySecret": "enrolled-gateway-sender"}},
            {"trust": {"sender": "spiffe://test.tatarus.internal/ns/system/sa/gateway"}},
            {"trust": {"sender": "spiffe://test.tatarus.internal/ns/system/sa/envoy"}},
            {"trust": {"envoy": "spiffe://test.tatarus.internal/ns/system/sa/gateway"}},
        ]
        for values in invalid:
            with self.subTest(values=values):
                render(values, success=False)
        fixture = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
        replicas = fixture["wal"]["replicas"]
        render({"wal": {"replicas": replicas[:1]}}, success=False)
        repeated = copy.deepcopy(replicas)
        repeated[1]["identity"] = repeated[0]["identity"]
        render({"wal": {"replicas": repeated}}, success=False)
        repeated = copy.deepcopy(replicas)
        repeated[1]["existingSecret"] = repeated[0]["existingSecret"]
        render({"wal": {"replicas": repeated}}, success=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", default="helm")
    options, remaining = parser.parse_known_args()
    HELM = options.helm
    unittest.main(argv=[__file__, *remaining])
