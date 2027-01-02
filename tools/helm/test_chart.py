#!/usr/bin/env python3
"""Render the composite deploy/helm/tatarusgate chart and verify security boundaries."""
from __future__ import annotations

import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "ci"))
sys.path.insert(0, str(ROOT / "tools" / "traceability"))
sys.path.insert(0, str(ROOT / "deploy" / "distribution"))
sys.path.insert(0, str(ROOT / "deploy" / "rehearsal" / "commission"))
import cluster_record
import deployment_manifest
import renewal_evidence
import engineering_distribution as distribution
import kind_read
from kind_read import verify_services
import manifest as build_record

CHART = ROOT / "deploy" / "helm" / "tatarusgate"
FIXTURE = CHART / "ci" / "render-values.yaml"
HELM = os.environ.get("HELM") or shutil.which("helm") or "/tmp/helm-4.3.3/linux-amd64/helm"
# Selectors for a Pod that reads the receipt log, in a namespace of its own.
WAL_READER = {
    "namespaceLabels": {"kubernetes.io/metadata.name": "receipt-audit"},
    "podLabels": {"app.kubernetes.io/name": "receipt-reader"},
}


def deep_merge(base: dict, patch: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def template(overrides: dict | None = None, *flags: str, release: str = "r1a") -> subprocess.CompletedProcess:
    base_values = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    combined = deep_merge(base_values, overrides or {})
    return subprocess.run(
        [
            HELM,
            "template",
            release,
            str(CHART),
            "--namespace",
            "tatarus-system",
            "--kube-version",
            "1.35.0",
            *flags,
            "-f",
            "-",
        ],
        input=json.dumps(combined),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def render(overrides: dict | None = None, *, success: bool = True, release: str = "r1a") -> list[dict]:
    result = template(overrides, release=release)
    if success:
        if result.returncode:
            raise AssertionError(result.stderr)
        return [item for item in yaml.safe_load_all(result.stdout) if item]
    if not result.returncode:
        raise AssertionError(f"invalid values unexpectedly rendered: {overrides}")
    return []


def refusal(overrides: dict, *flags: str) -> str:
    """Return the reason Helm gives for values that must render nothing."""
    result = template(overrides, *flags)
    if not result.returncode or result.stdout:
        raise AssertionError(f"invalid values unexpectedly rendered: {overrides}")
    return result.stderr


def admitted(workload: dict) -> dict:
    """The Pod a controller creates from one workload, with what Kubernetes fills in and the chart leaves out."""
    template = copy.deepcopy(workload["spec"]["template"])
    spec, name = template["spec"], workload["metadata"]["name"]
    if workload["kind"] == "StatefulSet":
        # The claim templates become volumes of the Pod that the controller names.
        claims = [{"name": claim["metadata"]["name"], "persistentVolumeClaim": {
            "claimName": f"{claim['metadata']['name']}-{name}-0"}}
            for claim in workload["spec"].get("volumeClaimTemplates") or []]
        spec["volumes"] = claims + spec["volumes"]
        spec.update(hostname=f"{name}-0", subdomain=workload["spec"]["serviceName"])
        name += "-0"
    else:
        name += "-7d9f8b6c54-2hxqz"
    for key in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(key) is False:
            del spec[key]
    spec.update(
        serviceAccount=spec["serviceAccountName"], restartPolicy="Always", dnsPolicy="ClusterFirst",
        schedulerName="default-scheduler", terminationGracePeriodSeconds=30, priority=0,
        preemptionPolicy="PreemptLowerPriority", imagePullSecrets=[{"name": "registry-pull"}], nodeName="node",
        tolerations=(spec.get("tolerations") or []) + [
            {"key": f"node.kubernetes.io/{state}", "operator": "Exists", "effect": "NoExecute",
             "tolerationSeconds": 300} for state in ("not-ready", "unreachable")])
    for volume in spec["volumes"]:
        for kind in ("secret", "configMap"):
            if kind in volume:
                volume[kind].setdefault("defaultMode", 420)
    for container in spec["initContainers"] + spec["containers"]:
        container.update(terminationMessagePath="/dev/termination-log", terminationMessagePolicy="File")
        for port in container.get("ports", []):
            port.setdefault("protocol", "TCP")
        for probe in ("readinessProbe", "startupProbe"):
            if probe in container:
                container[probe] = {"timeoutSeconds": 1, "periodSeconds": 10, "successThreshold": 1,
                                    "failureThreshold": 3, **container[probe]}
    # Every Pod runs on the one node, which reports the image that the chart names.
    status = {kind + "Statuses": [{"name": container["name"], "imageID": container["image"],
                                   "state": state, "ready": True}
                                  for container in spec[kind + "s"]]
              for kind, state in (("initContainer", {"terminated": {"exitCode": 0}}),
                                  ("container", {"running": {}}))}
    return {"kind": "Pod", "spec": spec, "status": {**status, "phase": "Running"},
            "metadata": {**template["metadata"], "name": name, "uid": name, "namespace": "tatarus-system"}}


def by_kind(documents: list[dict], kind: str) -> list[dict]:
    return [item for item in documents if item.get("kind") == kind]


def matches(selector: dict, labels: dict) -> bool:
    if any(labels.get(key) != value for key, value in selector.get("matchLabels", {}).items()):
        return False
    for expression in selector.get("matchExpressions", []):
        if expression["operator"] != "In":
            raise AssertionError("extend policy model before adding another selector operator")
        if labels.get(expression["key"]) not in expression["values"]:
            return False
    return True


def peer_matches(peer: dict, namespace_labels: dict, pod_labels: dict, same_namespace: bool) -> bool:
    if "ipBlock" in peer:
        raise AssertionError("unrestricted IP-block egress is outside this chart's contract")
    if "namespaceSelector" in peer:
        if not matches(peer["namespaceSelector"], namespace_labels):
            return False
    elif not same_namespace:
        return False
    return matches(peer.get("podSelector", {}), pod_labels)


def permits(
    policies: list[dict],
    source: tuple[str, dict, dict],
    target: tuple[str, dict, dict],
    port: int,
) -> bool:
    """Evaluate additive Kubernetes TCP NetworkPolicy between source and target pods."""
    for direction, subject, other, peers_key in (
        ("Egress", source, target, "to"),
        ("Ingress", target, source, "from"),
    ):
        subj_ns, _, subj_labels = subject
        other_ns, other_ns_labels, other_pod_labels = other
        relevant = [
            policy
            for policy in policies
            if policy["metadata"].get("namespace", "tatarus-system") == subj_ns
            and direction in policy["spec"]["policyTypes"]
            and matches(policy["spec"]["podSelector"], subj_labels)
        ]
        if not relevant:
            continue
        allowed = False
        for policy in relevant:
            for rule in policy["spec"].get(direction.lower(), []):
                ports = rule.get("ports", [])
                if ports and not any(
                    p.get("protocol", "TCP") == "TCP" and p["port"] == port for p in ports
                ):
                    continue
                peers = rule.get(peers_key, [])
                if not peers or any(
                    peer_matches(peer, other_ns_labels, other_pod_labels, other_ns == subj_ns)
                    for peer in peers
                ):
                    allowed = True
        if not allowed:
            return False
    return True


# The digests of the access document and of the trust roots that a synthetic listing reports. Any
# 64 hexadecimal digits do.
ACCESS_DIGEST = "ac" * 32
ROOTS_DIGEST = "70" * 32
TRANSACTION = "del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001"


def read_listing() -> dict:
    """A listing as `tatarusctl export-wal` writes it after the rehearsal's one governed read."""
    operation = "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0001"
    tree = TRANSACTION
    subject = "spiffe://drill.example/ns/finance/sa/scheduler"
    request = "01" * 32
    replicas = sorted(kind_read.WAL_IDENTITIES)
    agent = kind_read.AGENT_IDENTITY
    engine = {"workload": kind_read.PROCESSOR_IDENTITY, "key_id": "NHWMLtgEprqu7TgGtNLEMn_S-pqIRCcCdQTU-kdBloQ"}
    minter = {"workload": kind_read.TOKEN_SERVICE_IDENTITY, "key_id": "6A8T3ibp-J4pNdwPVn-V6ARK4CPjOF0VqpA7TSFp01s"}
    mint = {
        "actor": agent,
        "kind": "exchange",
        "node": kind_read.TOKEN_SERVICE_IDENTITY,
        "sub": subject,
        "time": 1798568799114,
        "txn": tree,
    }
    return {
        "at": 1798568799244,
        "custody": "evaluation",
        "deployment": "local-drill",
        "heads": {
            identity: {
                "access_digest": ACCESS_DIGEST,
                "access_version": 1,
                "conflicts_refused": 0,
                "dropped_bytes_at_open": 0,
                "last_position": 4,
                "replica": identity,
            }
            for identity in kind_read.WAL_IDENTITIES
        },
        "profile": "production",
        "schema": "tatarusgate/wal-export/v1",
        "trust_roots_sha256": ROOTS_DIGEST,
        "unverified": [],
        "verified": [
            {
                "digest": "a1" * 32,
                "kind": "dispatch_intent",
                "replicas": list(replicas),
                "statement": {
                    "actor": agent,
                    "backend": "records",
                    "call_deadline": 1798568859114,
                    "high_impact": False,
                    "node": kind_read.PROCESSOR_IDENTITY,
                    "operation_id": operation,
                    "policy_bundle_versions": {"finance": 1, "platform": 1},
                    "registry_version": 1,
                    "request_digest": request,
                    "revocation_seq": 0,
                    "sub": subject,
                    "target": "https://records.internal/mcp",
                    "time": 1798568799114,
                    "tool": "get_record",
                    "tool_pin": "32" * 32,
                    "txn": tree,
                },
                "writer": dict(engine),
            },
            {
                "digest": "b2" * 32,
                "kind": "dispatch_outcome",
                "replicas": list(replicas),
                "statement": {
                    "node": kind_read.PROCESSOR_IDENTITY,
                    "operation_id": operation,
                    "outcome": "committed",
                    "response_withheld": False,
                    "time": 1798568799120,
                },
                "writer": dict(engine),
            },
            {
                "digest": "c3" * 32,
                "kind": "mint_record",
                "replicas": list(replicas),
                "statement": {
                    **mint,
                    "audience": "https://records.internal/mcp",
                    "hops_left": 2,
                    "jti": "5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0002",
                    "operation_id": operation,
                    "request_digest": request,
                    "scope": ["records:read"],
                },
                "writer": dict(minter),
            },
            # The root token. The Token Service mints it before any operation exists.
            {
                "digest": "d4" * 32,
                "kind": "mint_record",
                "replicas": list(replicas),
                "statement": {
                    **mint,
                    "audience": "https://refund-agent.internal/a2a",
                    "hops_left": 2,
                    "jti": "5b1d7a20-61e8-4d1f-8c2b-7e3f1a5b0001",
                    "scope": ["a2a:invoke"],
                },
                "writer": dict(minter),
            },
        ],
    }


def denial_listing() -> dict:
    """The same self-entry root, followed by a refusal before dispatch."""
    listing = read_listing()
    listing["verified"] = [listing["verified"][-1]]
    for head in listing["heads"].values():
        head["last_position"] = 1
    return listing


def canonical(listing: dict) -> bytes:
    """The bytes the export command writes for a listing: sorted names and no white space."""
    return json.dumps(listing, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def auditor_pod(images: dict, stage: str) -> dict:
    """The auditor Pod as the API server reports it while it waits, or after a clean export."""
    pod = kind_read.auditor(images["services"], images["client"])
    pod["metadata"]["uid"] = "auditor-uid"
    pod["spec"]["nodeName"] = "worker"

    def status(name: str, state: dict) -> dict:
        ran = "waiting" not in state
        image = images[dict(kind_read.AUDITOR_CONTAINERS)[name]]
        return {"name": name, "state": state, "restartCount": 0, "imageID": image if ran else ""}

    done = {"terminated": {"exitCode": 0, "reason": "Completed"}}
    idle = {"waiting": {"reason": "PodInitializing"}}
    if stage == "waiting":
        states = {"wait": {"running": {}}, "stage": idle, "export": idle, "reader": idle}
    else:
        states = {"wait": done, "stage": done, "export": done, "reader": {"running": {}}}
    pod["status"] = {
        "phase": "Pending" if stage == "waiting" else "Running",
        "initContainerStatuses": [status(name, states[name]) for name in ("wait", "stage")],
        "containerStatuses": [status(name, states[name]) for name in ("export", "reader")],
    }
    return pod


class CompositeChartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.documents = render()
        cls.deployments = by_kind(cls.documents, "Deployment")
        cls.statefulsets = by_kind(cls.documents, "StatefulSet")
        cls.workloads = cls.deployments + cls.statefulsets
        cls.policies = by_kind(cls.documents, "NetworkPolicy")

    def pod(self, component: str) -> tuple[str, dict, dict]:
        return (
            "tatarus-system",
            {"kubernetes.io/metadata.name": "tatarus-system"},
            {
                "app.kubernetes.io/name": "tatarusgate",
                "app.kubernetes.io/instance": "r1a",
                "app.kubernetes.io/component": component,
            },
        )

    def test_delegation_checks_are_opt_in_and_confined_to_the_evaluation_connector(self) -> None:
        def enabled(documents):
            return [c["name"] for d in documents if d["kind"] in ("StatefulSet", "Deployment")
                    for c in d["spec"]["template"]["spec"]["containers"]
                    for arg in c.get("args", []) if arg == "--test-environment-delegation-check"]

        flag = {"testEnvironmentDelegationCheck": True}
        self.assertEqual(enabled(self.documents), [])
        self.assertEqual(enabled(render(flag)), ["connector"])
        self.assertIn("requires an isolated evaluation deployment",
                      refusal({**flag, "evaluationAdapters": False, "securityAdaptersConfig": "security.json"}))

    def test_publication_checks_are_opt_in_and_confined_to_the_evaluation_processor(self) -> None:
        def enabled(documents):
            return [c["name"] for d in documents if d["kind"] in ("StatefulSet", "Deployment")
                    for c in d["spec"]["template"]["spec"]["containers"]
                    for arg in c.get("args", []) if arg == "--test-environment-publication-check"]

        flag = {"testEnvironmentPublicationCheck": True}
        self.assertEqual(enabled(self.documents), [])
        self.assertEqual(enabled(render(flag)), ["processor"])
        self.assertIn("requires an isolated evaluation deployment",
                      refusal({**flag, "evaluationAdapters": False, "securityAdaptersConfig": "security.json"}))

    def test_single_chart_isolated_envoy_deployment_and_distroless_workloads(self) -> None:
        self.assertFalse((ROOT / "charts" / "tatarusgate").exists())
        self.assertFalse((ROOT / "deploy" / "helm" / "commissioned-tatarusgate").exists())
        self.assertEqual(len(self.deployments), 1)
        self.assertEqual(self.deployments[0]["metadata"]["name"], "r1a-gateway")
        self.assertEqual(len(self.statefulsets), 7)

        accounts = by_kind(self.documents, "ServiceAccount")
        self.assertEqual(len(accounts), 8)
        for account in accounts:
            self.assertFalse(account["automountServiceAccountToken"])

        for workload in self.workloads:
            spec = workload["spec"]["template"]["spec"]
            self.assertEqual(workload["spec"]["replicas"], 1)
            self.assertEqual(
                spec["nodeSelector"],
                {"kubernetes.io/os": "linux", "kubernetes.io/arch": "amd64"},
            )
            self.assertFalse(spec["automountServiceAccountToken"])
            self.assertFalse(spec["enableServiceLinks"])
            self.assertTrue(spec["securityContext"]["runAsNonRoot"])
            self.assertGreater(spec["securityContext"]["runAsUser"], 0)
            for container in (spec.get("initContainers") or []) + spec["containers"]:
                self.assertIn("@sha256:", container["image"])
                cmd = container.get("command") or []
                for shell in ("/bin/sh", "sh", "/bin/bash", "bash"):
                    self.assertNotIn(shell, cmd)
                if "readinessProbe" in container and "exec" in container["readinessProbe"]:
                    probe_cmd = container["readinessProbe"]["exec"]["command"]
                    for shell in ("/bin/sh", "sh", "/bin/bash", "bash"):
                        self.assertNotIn(shell, probe_cmd)

    def test_envoy_pod_key_path_and_init_container_isolation_n3_n7(self) -> None:
        gateway_pod = self.deployments[0]["spec"]["template"]["spec"]
        processor_doc = next(
            doc for doc in self.statefulsets if doc["metadata"]["name"] == "r1a-processor"
        )
        processor_pod = processor_doc["spec"]["template"]["spec"]

        # Envoy and processor run in distinct pods under distinct ServiceAccounts and UIDs.
        self.assertEqual(gateway_pod["serviceAccountName"], "r1a-gateway")
        self.assertEqual(processor_pod["serviceAccountName"], "r1a-processor")
        self.assertEqual(gateway_pod["securityContext"]["runAsUser"], 10010)
        self.assertEqual(processor_pod["securityContext"]["runAsUser"], 10011)

        # Verify exact Pod volumes and backing Secret names on gateway (N3 & N7).
        gateway_volumes = {v["name"]: v for v in gateway_pod["volumes"]}
        self.assertEqual(
            set(gateway_volumes),
            {"envoy-config", "envoy-client-source", "gateway-source", "gateway-private"},
        )
        self.assertEqual(
            gateway_volumes["gateway-source"]["secret"]["secretName"],
            "r1a-gateway-identity",
        )
        self.assertEqual(gateway_volumes["gateway-source"]["secret"]["defaultMode"], 0o400)
        self.assertEqual(
            gateway_volumes["envoy-client-source"]["secret"]["secretName"],
            "r1a-envoy-client-identity",
        )
        self.assertEqual(gateway_volumes["envoy-client-source"]["secret"]["defaultMode"], 0o400)
        self.assertEqual(
            {i["key"] for i in gateway_volumes["envoy-client-source"]["secret"]["items"]},
            {"tls.crt", "tls.key"},
        )

        # Verify init-container mount path cannot route processor/tokend/connector Secrets into gateway (N3).
        self.assertEqual([c["name"] for c in gateway_pod["initContainers"]], ["stage-gateway"])
        stage_gateway = gateway_pod["initContainers"][0]
        self.assertEqual(
            {m["name"] for m in stage_gateway["volumeMounts"]},
            {"gateway-private", "gateway-source", "envoy-client-source"},
        )
        self.assertEqual([c["name"] for c in gateway_pod["containers"]], ["gateway"])
        gateway_container = gateway_pod["containers"][0]
        self.assertEqual(
            {m["name"] for m in gateway_container["volumeMounts"]},
            {"gateway-private", "envoy-config"},
        )
        for forbidden in (
            "r1a-processor-identity",
            "r1a-tokend-identity",
            "r1a-tokend-keystore",
            "r1a-connector-identity",
            "r1a-backend-credential",
            "r1a-revocation-identity",
            "node.key",
        ):
            self.assertNotIn(forbidden, json.dumps(self.deployments[0]))

    def test_processor_keyless_egress_binding_eliminates_cross_pod_private_key_mount(self) -> None:
        docs = render({"processor": {"keylessEgressBinding": True}})
        gateway_doc = next(
            doc for doc in by_kind(docs, "Deployment") if doc["metadata"]["name"] == "r1a-gateway"
        )
        processor_doc = next(
            doc for doc in by_kind(docs, "StatefulSet") if doc["metadata"]["name"] == "r1a-processor"
        )

        # Gateway still retains Envoy's client keypair for upstream connector mTLS.
        gateway_volumes = {v["name"]: v for v in gateway_doc["spec"]["template"]["spec"]["volumes"]}
        self.assertEqual(
            {i["key"] for i in gateway_volumes["envoy-client-source"]["secret"]["items"]},
            {"tls.crt", "tls.key"},
        )

        # Processor mounts ONLY Envoy's public tls.crt — never tls.key — and omits --envoy-client-private-key.
        processor_volumes = {
            v["name"]: v for v in processor_doc["spec"]["template"]["spec"]["volumes"]
        }
        self.assertEqual(
            [i["key"] for i in processor_volumes["envoy-client-source"]["secret"]["items"]],
            ["tls.crt"],
        )
        processor_container = processor_doc["spec"]["template"]["spec"]["containers"][0]
        args = processor_container["args"]
        self.assertIn("--envoy-client-certificate-chain", args)
        self.assertIn("--keyless-egress-binding", args)
        self.assertNotIn("--envoy-client-private-key", args)
        self.assertNotIn("/run/tatarus/envoy-client/tls.key", args)

    def test_network_policy_splits_envoy_and_processor_blast_radius(self) -> None:
        docs = render(
            {
                "client": {
                    "namespaceLabels": {"role": "agents"},
                    "podLabels": {"app": "refund-agent"},
                }
            }
        )
        policies = by_kind(docs, "NetworkPolicy")
        agent = ("agents-ns", {"role": "agents"}, {"app": "refund-agent"})
        unlabeled = ("agents-ns", {"role": "agents"}, {})

        # External caller may ONLY reach gateway:8443.
        self.assertTrue(permits(policies, agent, self.pod("gateway"), 8443))
        self.assertFalse(permits(policies, unlabeled, self.pod("gateway"), 8443))
        self.assertFalse(permits(policies, agent, self.pod("processor"), 9443))
        self.assertFalse(permits(policies, agent, self.pod("connector"), 8443))
        self.assertFalse(permits(policies, agent, self.pod("tokend"), 8443))
        self.assertFalse(permits(policies, agent, self.pod("revocation"), 8443))
        self.assertFalse(permits(policies, agent, self.pod("wal"), 8443))

        # Envoy (gateway) may ONLY reach processor:9443 and connector:8443 (never tokend/revocation/wal).
        self.assertTrue(permits(policies, self.pod("gateway"), self.pod("processor"), 9443))
        self.assertTrue(permits(policies, self.pod("gateway"), self.pod("connector"), 8443))
        self.assertFalse(permits(policies, self.pod("gateway"), self.pod("tokend"), 8443))
        self.assertFalse(permits(policies, self.pod("gateway"), self.pod("revocation"), 8443))
        self.assertFalse(permits(policies, self.pod("gateway"), self.pod("wal"), 8443))

        # Processor reaches connector:8443 (Gate 4 MtlsInventory), tokend:8443,
        # revocation:8443, and wal:8443, but never gateway:8443.
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("connector"), 8443))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("tokend"), 8443))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("revocation"), 8443))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("wal"), 8443))
        self.assertFalse(permits(policies, self.pod("processor"), self.pod("gateway"), 8443))

        # The Token Service reaches revocation and every WAL replica, and nothing else new.
        self.assertTrue(permits(policies, self.pod("tokend"), self.pod("revocation"), 8443))
        self.assertTrue(permits(policies, self.pod("tokend"), self.pod("wal"), 8443))
        self.assertFalse(permits(policies, self.pod("tokend"), self.pod("processor"), 9443))
        self.assertFalse(permits(policies, self.pod("tokend"), self.pod("gateway"), 8443))
        self.assertFalse(permits(policies, self.pod("tokend"), self.pod("connector"), 8443))

        # Connector, revocation, and WAL have zero lateral egress by default.
        for isolated in ("connector", "revocation", "wal"):
            for target, port in (
                ("gateway", 8443),
                ("processor", 9443),
                ("connector", 8443),
                ("tokend", 8443),
                ("revocation", 8443),
                ("wal", 8443),
            ):
                self.assertFalse(
                    permits(policies, self.pod(isolated), self.pod(target), port),
                    f"{isolated} must not reach {target}:{port}",
                )

        # Every NetworkPolicy must govern both Ingress and Egress with zero wildcard podSelector ingress (Low #7).
        for policy in policies:
            spec = policy["spec"]
            self.assertEqual(set(spec["policyTypes"]), {"Ingress", "Egress"})
            for rule in spec.get("ingress", []):
                self.assertTrue(rule.get("from"), "ingress rule must restrict peers")
                for peer in rule["from"]:
                    self.assertTrue(
                        peer.get("podSelector", {}).get("matchLabels"),
                        "ingress peer must not use an empty podSelector",
                    )

    def test_pod_security_lockdown_invariants(self) -> None:
        for workload in self.workloads:
            spec = workload["spec"]["template"]["spec"]
            self.assertIs(spec.get("hostNetwork"), False)
            self.assertIs(spec.get("hostPID"), False)
            self.assertIs(spec.get("hostIPC"), False)
            self.assertEqual(
                spec["securityContext"].get("seccompProfile"),
                {"type": "RuntimeDefault"},
            )
            for container in (spec.get("initContainers") or []) + spec["containers"]:
                sc = container["securityContext"]
                self.assertFalse(sc["allowPrivilegeEscalation"])
                self.assertTrue(sc["readOnlyRootFilesystem"])
                self.assertFalse(sc.get("privileged", False))
                self.assertEqual(sc["capabilities"], {"drop": ["ALL"]})

    def test_envoy_fail_closed_and_cross_pod_strict_dns_clusters(self) -> None:
        cm = next(
            c
            for c in by_kind(self.documents, "ConfigMap")
            if c["metadata"]["name"] == "r1a-gateway-bootstrap"
        )
        envoy = yaml.safe_load(cm["data"]["envoy.yaml"])
        self.assertNotIn("admin", envoy)
        self.assertIn("overload_manager", envoy)
        listener = envoy["static_resources"]["listeners"][0]
        self.assertEqual(listener["per_connection_buffer_limit_bytes"], 1048576)
        gateway_container = self.deployments[0]["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--concurrency", gateway_container["args"])
        for workload in self.workloads:
            for init_container in workload["spec"]["template"]["spec"].get("initContainers") or []:
                self.assertTrue(
                    init_container.get("resources"),
                    f"initContainer {init_container['name']} missing resources",
                )
        tls = listener["filter_chains"][0]["transport_socket"]["typed_config"]
        self.assertTrue(tls["require_client_certificate"])
        self.assertEqual(
            tls["common_tls_context"]["tls_params"],
            {
                "tls_minimum_protocol_version": "TLSv1_3",
                "tls_maximum_protocol_version": "TLSv1_3",
            },
        )
        self.assertEqual(
            tls["common_tls_context"]["validation_context"]["match_typed_subject_alt_names"],
            [{"san_type": "URI", "matcher": {"exact": "spiffe://tatarus.example/ns/agents/sa/agent"}}],
        )

        hcm = listener["filter_chains"][0]["filters"][0]["typed_config"]
        self.assertEqual(hcm["internal_address_config"], {"cidr_ranges": []})
        self.assertEqual(hcm["forward_client_cert_details"], "SANITIZE")
        self.assertEqual(hcm["set_current_client_cert_details"], {"cert": False, "chain": False})
        self.assertTrue(hcm["normalize_path"])
        self.assertTrue(hcm["merge_slashes"])
        self.assertEqual(hcm["path_with_escaped_slashes_action"], "REJECT_REQUEST")
        self.assertEqual(
            hcm["common_http_protocol_options"]["headers_with_underscores_action"],
            "REJECT_REQUEST",
        )
        route = hcm["route_config"]["virtual_hosts"][0]["routes"][0]
        self.assertEqual(
            route["typed_per_filter_config"]["envoy.filters.http.ext_authz"]["check_settings"]["context_extensions"],
            {"tatarus.route": "records-v1"},
        )

        filters = hcm["http_filters"]
        self.assertEqual(
            [f["name"] for f in filters],
            [
                "envoy.filters.http.ext_authz",
                "envoy.filters.http.ext_proc",
                "envoy.filters.http.router",
            ],
        )
        auth, proc = (f["typed_config"] for f in filters[:2])
        self.assertFalse(auth["failure_mode_allow"])
        self.assertFalse(proc["failure_mode_allow"])
        self.assertFalse(proc["allow_mode_override"])

        clusters = {c["name"]: c for c in envoy["static_resources"]["clusters"]}
        self.assertEqual(clusters["gate"]["type"], "STRICT_DNS")
        gate_ep = clusters["gate"]["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
        self.assertEqual(
            gate_ep["address"]["socket_address"],
            {"address": "r1a-processor", "port_value": 9443},
        )
        for cluster_name, expected_san in (
            ("gate", "spiffe://tatarus.example/ns/gateway/sa/processor"),
            ("records", "spiffe://tatarus.example/ns/records/sa/connector"),
        ):
            ctx = clusters[cluster_name]["transport_socket"]["typed_config"]["common_tls_context"]
            self.assertEqual(
                ctx["tls_params"],
                {
                    "tls_minimum_protocol_version": "TLSv1_3",
                    "tls_maximum_protocol_version": "TLSv1_3",
                },
            )
            self.assertEqual(
                ctx["validation_context"]["match_typed_subject_alt_names"],
                [{"san_type": "URI", "matcher": {"exact": expected_san}}],
            )
        records_tls = clusters["records"]["transport_socket"]["typed_config"]["common_tls_context"]
        self.assertEqual(
            records_tls["tls_certificates"][0]["private_key"]["filename"],
            "/run/tatarus/envoy-client/tls.key",
        )

    def test_only_processor_ordinal_zero_can_stage_and_receive_service_traffic(self):
        for overrides in ({}, {"evaluationAdapters": False, "securityAdaptersConfig": "adapters.json"}):
            with self.subTest(overrides=overrides):
                docs = render(overrides)
                workload, = (d for d in by_kind(docs, "StatefulSet") if d["metadata"]["name"] == "r1a-processor")
                service, = (d for d in by_kind(docs, "Service") if d["metadata"]["name"] == "r1a-processor")
                template = workload["spec"]["template"]
                stage = template["spec"]["initContainers"][0]
                self.assertEqual(stage["name"], "stage-inputs")
                self.assertEqual(stage["env"], cluster_record.STAGE_POD_ENV)
                self.assertNotIn("envFrom", stage)
                self.assertEqual(stage["args"][:3], ["stage-runtime", "--require-pod-name", "r1a-processor-0"])
                labels = template["metadata"]["labels"]
                selector = service["spec"]["selector"]
                self.assertFalse(selector.items() <= labels.items())
                for ordinal in range(3):
                    pod = {**labels, "statefulset.kubernetes.io/pod-name": f"r1a-processor-{ordinal}"}
                    self.assertEqual(selector.items() <= pod.items(), ordinal == 0)

    def test_services_resolve_to_single_named_listeners_and_envoy_upstreams(self):
        services = by_kind(self.documents, "Service")
        pods = {}
        gateway = "r1a-gateway-generated-name"
        for workload in self.workloads:
            name = workload["metadata"]["name"]
            pod = copy.deepcopy(workload["spec"]["template"])
            pods[gateway if workload["kind"] == "Deployment" else name + "-0"] = pod

        # StatefulSet adds this label when it creates the Pod.
        pods["r1a-processor-0"]["metadata"]["labels"]["statefulset.kubernetes.io/pod-name"] = "r1a-processor-0"
        ports = verify_services(services, pods, gateway, "r1a")
        bootstrap, = by_kind(self.documents, "ConfigMap")
        resources = yaml.safe_load(bootstrap["data"]["envoy.yaml"])["static_resources"]
        listener, = resources["listeners"]
        self.assertEqual(listener["address"]["socket_address"]["port_value"], ports["gateway"])
        destinations = {"gate": "processor", "records": "connector"}
        self.assertCountEqual([c["name"] for c in resources["clusters"]], destinations)
        for cluster in resources["clusters"]:
            role = destinations[cluster["name"]]
            endpoints, = cluster["load_assignment"]["endpoints"]
            target, = endpoints["lb_endpoints"]
            self.assertEqual(target["endpoint"]["address"]["socket_address"],
                             {"address": f"r1a-{role}", "port_value": ports[role]})

        def altered(name, change):
            changed = copy.deepcopy(services)
            spec = next(s["spec"] for s in changed if s["metadata"]["name"] == name)
            change(spec)
            return changed

        for broken in (
            services[:-1],
            altered("r1a-wal-0", lambda s: s["selector"].pop("tatarusgate.io/replica")),
            altered("r1a-processor", lambda s: s["selector"].pop("statefulset.kubernetes.io/pod-name")),
            altered("r1a-processor", lambda s: s["ports"][0].update(port=8443)),
            altered("r1a-connector", lambda s: s["ports"][0].update(targetPort="backend")),
            altered("r1a-gateway", lambda s: s.update(type="LoadBalancer")),
        ):
            with self.assertRaises(RuntimeError):
                verify_services(broken, pods, gateway, "r1a")
        with self.assertRaisesRegex(RuntimeError, "must select only"):
            verify_services(services, dict(pods, duplicate=pods[gateway]), gateway, "r1a")
        changed = copy.deepcopy(pods)
        changed[gateway]["spec"]["containers"][0]["ports"][0]["containerPort"] = 9443
        with self.assertRaisesRegex(RuntimeError, "wrong target container"):
            verify_services(services, changed, gateway, "r1a")

    def test_certificate_refresh_is_opt_in_and_opens_only_dns_and_tokend(self) -> None:
        self.assertEqual(self.documents, render({"refreshWorkingCertificates": False}))
        on, off = (
            {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
            for docs in (render({"refreshWorkingCertificates": True}), self.documents)
        )
        self.assertEqual(on.keys(), off.keys())
        self.assertEqual(
            {key for key in on if on[key] != off[key]},
            {
                ("StatefulSet", "r1a-processor"),
                ("StatefulSet", "r1a-connector"),
                ("NetworkPolicy", "r1a-connector-traffic"),
                ("NetworkPolicy", "r1a-tokend-traffic"),
            },
        )
        for role, added in (
            ("processor", ["--refresh-working-certificates"]),
            ("connector", ["--token-service-address", "r1a-tokend:8443"]),
        ):
            with_refresh, without = (
                next(
                    container["args"]
                    for container in docs[("StatefulSet", f"r1a-{role}")]["spec"]["template"]["spec"]["containers"]
                    if container["name"] == role
                )
                for docs in (on, off)
            )
            self.assertNotIn(added[0], without)
            at = with_refresh.index(added[0])
            self.assertEqual(with_refresh[at : at + len(added)], added)
            self.assertEqual(with_refresh[:at] + with_refresh[at + len(added) :], without)

        # The connector shares its Pod's egress rules with the backend and init containers.
        policy = ("NetworkPolicy", "r1a-connector-traffic")
        self.assertEqual(off[policy]["spec"]["egress"], [])
        self.assertEqual(
            on[policy]["spec"]["egress"],
            [
                {
                    "to": [
                        {
                            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                            "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                        }
                    ],
                    "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                },
                {
                    "to": [{"podSelector": {"matchLabels": self.pod("tokend")[2]}}],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                },
            ],
        )
        tokend = ("NetworkPolicy", "r1a-tokend-traffic")
        from_connector = {
            "from": [{"podSelector": {"matchLabels": self.pod("connector")[2]}}],
            "ports": [{"protocol": "TCP", "port": 8443}],
        }
        self.assertNotIn(from_connector, off[tokend]["spec"]["ingress"])
        self.assertCountEqual(
            on[tokend]["spec"]["ingress"],
            [*off[tokend]["spec"]["ingress"], from_connector],
        )

    def test_the_rehearsal_expects_what_the_rendered_policies_allow(self) -> None:
        """Run the live isolation check's expectations against the policies of its own values.

        Only the nightly rehearsal runs them against Calico. A change to one side alone fails here.
        """
        image = "registry.invalid/services@sha256:" + "1" * 64
        values = kind_read.values(image, kind_read.ENVOY, "2" * 64, "3" * 64)
        self.assertIs(values["refreshWorkingCertificates"], True)
        policies = by_kind(render(values), "NetworkPolicy")
        caller = kind_read.checker(image)["metadata"]
        reader = kind_read.auditor(image, image)["metadata"]
        outside = (kind_read.OBSERVERS_NAMESPACE, {"kubernetes.io/metadata.name": kind_read.OBSERVERS_NAMESPACE})
        sources = {
            caller["name"]: (*outside, caller["labels"]),
            reader["name"]: (*outside, reader["labels"]),
            kind_read.GATEWAY_PROBE: self.pod("gateway"),
            kind_read.PROCESSOR_PROBE: self.pod("processor"),
            kind_read.CONNECTOR_PROBE: self.pod("connector"),
        }
        # Each Pod's address is the name of its role, so the fake probe can tell them apart.
        pods = {kind_read.stateful_pod_name(role): {"status": {"podIP": role}} for role in kind_read.STATEFUL_ROLES}
        pods["envoy"] = {"status": {"podIP": "gateway"}}
        ports = {role: 9443 if role == "processor" else 8443 for role in kind_read.ROLES}
        containers = {}

        def probe(_kube, source, role, port, container=None):
            containers.setdefault(source, set()).add(container)
            target = self.pod("wal" if role in kind_read.WALS else role)
            return "open" if permits(policies, sources[source], target, port) else "timeout"

        with mock.patch.multiple(
            kind_read, checked=mock.DEFAULT, service_ports=lambda *_, **_kw: ports, tcp_probe=probe
        ):
            isolation = kind_read.verify_network_isolation([], pods, "envoy", image)
        seen = isolation["probes"]
        reached = {name for name, state in seen.items() if state == "open"}
        self.assertTrue(all(name.endswith("_denied") != (name in reached) for name in seen), seen)
        self.assertEqual(
            {name for name in reached if name.startswith("connector_to_")}, {"connector_to_tokend"}
        )
        # The audit reader reaches the three WAL replicas, before and after the refusals, and no other service.
        self.assertEqual(
            {name for name in reached if "auditor_to_" in name},
            {prefix + f"auditor_to_{wal}" for prefix in ("", "post_") for wal in kind_read.WALS},
        )
        self.assertEqual(
            {name for name in seen if name.startswith("auditor_to_") and name.endswith("_denied")},
            {f"auditor_to_{role}_denied" for role in ("gateway", "processor", "connector", "tokend", "revocation")},
        )
        # The smoke client still reaches no WAL replica.
        for wal in kind_read.WALS:
            self.assertEqual(seen[f"caller_to_{wal}_denied"], "timeout")
        self.assertIs(isolation["auditor_to_all_wal_8443_allowed"], True)
        self.assertIs(isolation["auditor_to_every_other_service_denied"], True)
        # The auditor Pod is probed in its waiting init container. No other container of it runs yet.
        self.assertEqual(containers.pop(reader["name"]), {"wait"})
        self.assertEqual(set().union(*containers.values()), {None})

    def test_disposable_authority_exposes_only_the_selected_ports_and_roles(self) -> None:
        image = "registry.invalid/services@sha256:" + "1" * 64
        settings = kind_read.values(image, kind_read.ENVOY, "2" * 64, "3" * 64, authority=True)
        documents = render(settings)
        services = by_kind(documents, "Service")
        gateway = "r1a-gateway-generated-name"
        pods = {gateway if w["kind"] == "Deployment" else w["metadata"]["name"] + "-0": w["spec"]["template"]
                for w in by_kind(documents, "Deployment") + by_kind(documents, "StatefulSet")}
        pods["r1a-processor-0"]["metadata"]["labels"]["statefulset.kubernetes.io/pod-name"] = "r1a-processor-0"
        ports = verify_services(services, pods, gateway, "r1a", authority=True)
        self.assertEqual((ports["processor"], ports["tokend"]), (9443, 8443))
        with self.assertRaises(RuntimeError):
            verify_services(services, pods, gateway, "r1a")
        for name, label in (("processor", "write-authority"), ("tokend", "desk")):
            service = next(s for s in services if s["metadata"]["name"] == "r1a-" + name)
            binding = next(b for b in service["spec"]["ports"] if b["name"] == label)
            for changes in ({"port": 9999}, {"targetPort": "tls"}, {"nodePort": 30000}):
                with mock.patch.dict(binding, changes), self.assertRaises(RuntimeError):
                    verify_services(services, pods, gateway, "r1a", authority=True)
            listener = next(b for c in pods["r1a-" + name + "-0"]["spec"]["containers"]
                            for b in c.get("ports", []) if b["name"] == label)
            with mock.patch.dict(listener, hostPort=30000), self.assertRaises(RuntimeError):
                verify_services(services, pods, gateway, "r1a", authority=True)
        policies = by_kind(documents, "NetworkPolicy")
        observers = kind_read.OBSERVERS_NAMESPACE
        ns = (observers, {"kubernetes.io/metadata.name": observers})
        caller = (*ns, kind_read.checker(image)["metadata"]["labels"])
        auditor = (*ns, kind_read.auditor(image, image)["metadata"]["labels"])
        for role in (caller, auditor, self.pod("gateway"), self.pod("connector")):
            self.assertEqual(permits(policies, role, self.pod("processor"), 9444), role == caller)
            self.assertFalse(permits(policies, role, self.pod("tokend"), 8444))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("tokend"), 8444))
        self.assertFalse(permits(policies, caller, self.pod("processor"), 9443))

    def test_the_rehearsal_values_admit_the_auditor_pod_and_no_caller_to_the_wal(self) -> None:
        image = "registry.invalid/services@sha256:" + "1" * 64
        values = kind_read.values(image, kind_read.ENVOY, "2" * 64, "3" * 64)
        reader = kind_read.auditor(image, image)["metadata"]["labels"]
        caller = kind_read.checker(image)["metadata"]["labels"]
        self.assertEqual(
            values["walReader"],
            {
                "namespaceLabels": {"kubernetes.io/metadata.name": kind_read.OBSERVERS_NAMESPACE},
                "podLabels": {"tatarusgate.io/commission-auditor": "true"},
            },
        )
        self.assertEqual(reader, values["walReader"]["podLabels"])
        # Neither Pod carries the other's label, so neither selector admits both.
        for selector in (values["client"], values["tokenEntry"]):
            self.assertTrue(matches({"matchLabels": selector["podLabels"]}, caller))
            self.assertFalse(matches({"matchLabels": selector["podLabels"]}, reader))
        self.assertFalse(matches({"matchLabels": values["walReader"]["podLabels"]}, caller))
        # The identities the listing is checked against are the ones the chart is given.
        self.assertEqual(values["identities"]["agent"], kind_read.AGENT_IDENTITY)
        self.assertEqual(values["identities"]["processor"], kind_read.PROCESSOR_IDENTITY)
        self.assertEqual(values["identities"]["tokenService"], kind_read.TOKEN_SERVICE_IDENTITY)
        self.assertEqual(values["identities"]["wal"], list(kind_read.WAL_IDENTITIES))
        self.assertEqual(values["revocationCluster"], kind_read.WAL_DEPLOYMENT)

    def test_smoke_client_defaults_to_restricted_egress_before_credentials(self) -> None:
        checker = kind_read.checker("client")
        client_ns = kind_read.OBSERVERS_NAMESPACE
        client = (client_ns, {"kubernetes.io/metadata.name": client_ns}, checker["metadata"]["labels"])
        namespace = (kind_read.NAMESPACE, {"kubernetes.io/metadata.name": kind_read.NAMESPACE})
        dns = ("kube-system", {"kubernetes.io/metadata.name": "kube-system"}, {"k8s-app": "kube-dns"})
        for authority in (False, True):
            policy = kind_read.checker_policy(authority=authority)
            policy["metadata"]["namespace"] = client_ns
            self.assertEqual(policy["spec"]["ingress"], [])
            self.assertTrue(permits([policy], client, dns, 53))
            self.assertFalse(permits([policy], client, dns, 443))
            self.assertFalse(permits([policy], client, (*namespace, {}), 8443))
            for role in ("processor", "tokend", "connector", "gateway", "wal", "revocation"):
                target = (*namespace, self.pod(role)[2])
                for port in (8443, 8444, 9443, 9444):
                    allowed = ((role in ("gateway", "tokend") and port == 8443)
                               or (authority and role == "processor" and port == 9444))
                    self.assertEqual(permits([policy], client, target, port), allowed, (role, port))
            other = (*namespace, {**self.pod("gateway")[2], "app.kubernetes.io/instance": "other"})
            self.assertFalse(permits([policy], client, other, 8443))

    def test_the_audit_pod_has_only_wal_and_cluster_dns_egress(self) -> None:
        policy = kind_read.auditor_policy()
        policy["metadata"]["namespace"] = kind_read.OBSERVERS_NAMESPACE
        namespace = (kind_read.NAMESPACE, {"kubernetes.io/metadata.name": kind_read.NAMESPACE})
        clients = (kind_read.OBSERVERS_NAMESPACE, {"kubernetes.io/metadata.name": kind_read.OBSERVERS_NAMESPACE})
        auditor = (*clients, kind_read.auditor("service", "client")["metadata"]["labels"])
        dns = ("kube-system", {"kubernetes.io/metadata.name": "kube-system"}, {"k8s-app": "kube-dns"})
        self.assertTrue(permits([policy], auditor, dns, 53))
        self.assertFalse(permits([policy], auditor, dns, 443))
        self.assertEqual(policy["spec"]["ingress"], [])
        wal = self.pod("wal")[2]
        self.assertTrue(permits([policy], auditor, (*namespace, wal), 8443))
        self.assertFalse(permits([policy], auditor, (*namespace, wal), 8444))
        for target in ((*clients, wal), (*namespace, {}), (*namespace, self.pod("processor")[2]),
                       (*namespace, {**wal, "app.kubernetes.io/instance": "other"}),
                       ("other", {}, wal), ("other", {}, {"k8s-app": "kube-dns"})):
            with self.subTest(target=target):
                self.assertFalse(permits([policy], auditor, target, 8443))
                self.assertFalse(permits([policy], auditor, target, 53))
                self.assertFalse(permits([policy], target, auditor, 8443))

    def test_the_rehearsal_auditor_pod_is_hardened_as_the_smoke_client_is(self) -> None:
        services = "registry.invalid/services@sha256:" + "1" * 64
        client = "registry.invalid/python@sha256:" + "2" * 64
        pod = kind_read.auditor(services, client)
        smoke = kind_read.checker(client)["spec"]
        spec = pod["spec"]
        self.assertEqual(pod["metadata"], {"name": "r1a-auditor", "labels": {"tatarusgate.io/commission-auditor": "true"}})
        for key in ("automountServiceAccountToken", "restartPolicy", "enableServiceLinks", "nodeSelector", "securityContext"):
            self.assertEqual(spec[key], smoke[key], key)
        self.assertIs(spec["automountServiceAccountToken"], False)
        self.assertEqual(spec["restartPolicy"], "Never")
        self.assertEqual(
            spec["securityContext"],
            {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "runAsGroup": 65532,
                "fsGroup": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
        )
        self.assertEqual(
            set(spec),
            {
                "automountServiceAccountToken", "restartPolicy", "enableServiceLinks", "nodeSelector",
                "securityContext", "initContainers", "containers", "volumes",
            },
        )
        containers = spec["initContainers"] + spec["containers"]
        self.assertEqual(
            [(c["name"], c["image"]) for c in containers],
            [("wait", client), ("stage", services), ("export", services), ("reader", client)],
        )
        self.assertEqual([c["name"] for c in spec["initContainers"]], ["wait", "stage"])
        for container in containers:
            name = container["name"]
            # One account for every container: none names a user or a group of its own.
            self.assertEqual(container["securityContext"], smoke["containers"][0]["securityContext"], name)
            self.assertEqual(set(container["resources"]["limits"]), {"cpu", "memory"}, name)
            self.assertEqual(container["imagePullPolicy"], "Never", name)
            self.assertIn("@sha256:", container["image"])
            self.assertNotIn("args", container)
            self.assertNotIn("env", container)
            for shell in ("/bin/sh", "sh", "/bin/bash", "bash"):
                self.assertNotIn(shell, container["command"])
        # Every volume is a memory-backed directory of bounded size, or one of the Pod's two inputs.
        volumes = {volume["name"]: volume for volume in spec["volumes"]}
        self.assertEqual(
            {name: sorted(set(volume) - {"name"}) for name, volume in volumes.items()},
            {
                "gate": ["emptyDir"], "inputs": ["emptyDir"], "state": ["emptyDir"], "result": ["emptyDir"],
                "identity-source": ["secret"], "config-source": ["configMap"],
            },
        )
        for name in ("gate", "inputs", "state", "result"):
            self.assertEqual(volumes[name]["emptyDir"]["medium"], "Memory")
            self.assertRegex(volumes[name]["emptyDir"]["sizeLimit"], r"\A[1-4]Mi\Z")
        self.assertEqual(volumes["identity-source"]["secret"], {"secretName": "r1a-auditor-identity", "defaultMode": 0o400})
        self.assertEqual(volumes["config-source"]["configMap"], {"name": "r1a-auditor-config", "defaultMode": 0o400})
        mounts = {
            c["name"]: {m["name"]: (m["mountPath"], m.get("readOnly", False)) for m in c["volumeMounts"]}
            for c in containers
        }
        # The key reaches the staging step and, as a staged copy, the export. It reaches
        # neither the container the harness probes from nor the one it reads the listing through.
        self.assertEqual(
            mounts,
            {
                "wait": {"gate": ("/gate", False)},
                "stage": {
                    "identity-source": ("/source/identity", True),
                    "config-source": ("/source/config", True),
                    "inputs": ("/work", False),
                    "state": ("/var/lib/tatarus", False),
                    "result": ("/export", False),
                },
                "export": {
                    "inputs": ("/run/tatarus", True),
                    "state": ("/var/lib/tatarus", False),
                    "result": ("/export", False),
                },
                "reader": {"result": ("/export", True)},
            },
        )
        stage, export = containers[1]["command"], containers[2]["command"]
        self.assertEqual(
            stage,
            [
                "/usr/local/bin/tatarusctl", "stage-runtime",
                "--copy-dir", "/source/identity:/work/identity",
                "--copy-dir", "/source/config:/work/config",
                "--mkdir", "0700:/var/lib/tatarus/private",
                "--mkdir", "0700:/export/private",
            ],
        )
        self.assertEqual(
            export,
            [
                "/usr/local/bin/tatarusctl", "export-wal",
                "--config", "/run/tatarus/config/export.json",
                "--output", "/export/private/wal",
            ],
        )
        # The export command takes a new directory whose parent exists and lies outside its state directory.
        output = Path(export[-1])
        self.assertIn("0700:" + str(output.parent), stage)
        self.assertNotIn("0700:" + str(output), stage)
        self.assertFalse(output.is_relative_to("/var/lib/tatarus/private"))

    def test_the_rehearsal_auditor_waits_for_the_marker_and_gives_up_at_a_deadline(self) -> None:
        image = "registry.invalid/services@sha256:" + "1" * 64
        command = kind_read.auditor(image, image)["spec"]["initContainers"][0]["command"]
        self.assertEqual(command[:4], ["python3", "-I", "-B", "-c"])
        program, = command[4:]

        def run(marker_after: float) -> tuple[int, float]:
            """Run the waiting program on a clock that only its own sleeps move."""
            clock = [0.0]

            def sleep(seconds: float) -> None:
                clock[0] += seconds

            with (
                mock.patch("time.monotonic", lambda: clock[0]),
                mock.patch("time.sleep", sleep),
                mock.patch("os.path.lexists", lambda path: path == "/gate/release" and clock[0] >= marker_after),
                self.assertRaises(SystemExit) as stopped,
            ):
                exec(compile(program, "wait", "exec"), {})
            return stopped.exception.code, clock[0]

        # It ends cleanly soon after the marker appears, and not before.
        code, elapsed = run(marker_after=90)
        self.assertEqual(code, 0)
        self.assertTrue(90 <= elapsed <= 95, elapsed)
        # With no marker it fails, so the export never runs, and its total wait is bounded.
        code, elapsed = run(marker_after=float("inf"))
        self.assertEqual(code, 1)
        self.assertTrue(1500 <= elapsed <= 1505, elapsed)

    def test_the_rehearsal_accepts_the_listing_of_one_governed_read(self) -> None:
        raw = canonical(read_listing())
        self.assertEqual(
            kind_read.audit_export(raw, 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION),
            {
                "exit_code": 0,
                "replicas": 3,
                "records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2},
                "unverified": 0,
                "read_operation_found": True,
                "records_sha256": hashlib.sha256(raw).hexdigest(),
            },
        )
        # A node certificate that names a pod lists the pod in place of the key.
        bound = read_listing()
        for record in bound["verified"][:2]:
            record["writer"] = {"workload": kind_read.PROCESSOR_IDENTITY, "pod_uid": "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01"}
        self.assertEqual(kind_read.audit_export(canonical(bound), 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)["records"]["mint_record"], 2)

    def test_floor_denial_requires_the_commissioned_root_and_no_other_wal_record(self) -> None:
        def audit(listing, transaction=TRANSACTION, code=0):
            return kind_read.audit_export(
                canonical(listing), code, ACCESS_DIGEST, ROOTS_DIGEST, transaction, denial_only=True
            )

        single = denial_listing()
        self.assertTrue(audit(single)["root_mint_only"])
        with self.assertRaises(kind_read.ExportRefused):
            kind_read.audit_export(canonical(single), 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)
        for transaction in (None, "private", TRANSACTION[:-1] + "2"):
            with self.subTest(transaction=transaction), self.assertRaises(kind_read.ExportRefused):
                audit(single, transaction)
        for code in (False, None, 1):
            with self.subTest(code=code), self.assertRaises(kind_read.ExportRefused):
                audit(single, code=code)
        # Keep the replica positions consistent even when an extra record was
        # found on just one replica. No dispatch may be overlooked.
        for record in read_listing()["verified"]:
            listing = denial_listing()
            peer = kind_read.WAL_IDENTITIES[0]
            record.update(replicas=[peer], digest="ab" * 32)
            listing["verified"].append(record)
            listing["heads"][peer]["last_position"] += 1
            with self.subTest(record=record["kind"]), self.assertRaises(kind_read.ExportRefused):
                audit(listing)

        mint = ("verified", 0)
        head = ("heads", kind_read.WAL_IDENTITIES[0])
        for path, value in (
            (("deployment",), "another-deployment"), (("profile",), "test-environment"),
            (("trust_roots_sha256",), "ab" * 32), (("custody",), "hardware"),
            (("verified",), []), (("unverified",), [{"kind": "dispatch_intent"}]),
            ((*head, "access_digest"), "ab" * 32), ((*head, "conflicts_refused"), 1),
            ((*head, "last_position"), 2), ((*head, "last_position"), True),
            ((*mint, "replicas"), sorted(kind_read.WAL_IDENTITIES)[:-1]),
            ((*mint, "writer", "workload"), kind_read.PROCESSOR_IDENTITY),
            ((*mint, "writer", "key_id"), ""),
            ((*mint, "statement", "node"), kind_read.PROCESSOR_IDENTITY),
            ((*mint, "statement", "actor"), kind_read.PROCESSOR_IDENTITY),
            ((*mint, "statement", "sub"), kind_read.AGENT_IDENTITY),
            ((*mint, "statement", "audience"), "https://records.internal/mcp"),
            ((*mint, "statement", "scope"), ["a2a:invoke", "records:read"]),
            ((*mint, "statement", "kind"), "renewal"), ((*mint, "statement", "hops_left"), 1),
            ((*mint, "statement", "jti"), "invalid"), ((*mint, "statement", "time"), True),
            ((*mint, "statement", "operation_id"), None), ((*mint, "statement", "approval_h"), "ab" * 32),
            ((*mint, "statement", "request_digest"), "ab" * 32),
        ):
            listing = denial_listing()
            target = listing
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path, value=value), self.assertRaises(kind_read.ExportRefused):
                audit(listing)

    def test_the_floor_verifier_accepts_the_rendered_commissioned_processor_private_bind(self) -> None:
        import claim_floor
        import test_claim_floor as floor_fixture

        settings = kind_read.values(floor_fixture.IMAGE, kind_read.ENVOY, floor_fixture.ROOTS, ACCESS_DIGEST)
        documents = render(settings)
        workload, = (item for item in by_kind(documents, "StatefulSet")
                     if item["metadata"]["name"] == "r1a-processor")
        template = workload["spec"]["template"]
        pod = floor_fixture.pod(floor_fixture.NAME)
        pod["metadata"]["labels"] = copy.deepcopy(template["metadata"]["labels"])
        pod["spec"] = copy.deepcopy(template["spec"])

        def verify():
            return claim_floor.verify_installed_floor(
                floor_fixture.KUBE, {floor_fixture.NAME: pod},
                {floor_fixture.NAME: pod["metadata"]["uid"]}, {"services": floor_fixture.IMAGE},
                floor_fixture.COMMIT, floor_fixture.ROOTS,
            )

        with (
            mock.patch.object(claim_floor.review, "floor_sha256_for_commit", return_value=floor_fixture.FLOOR),
            mock.patch.object(kind_read, "bounded_output",
                              return_value=(0, json.dumps(floor_fixture.SUMMARY).encode())) as policy,
        ):
            self.assertEqual(verify(), {"floor_sha256": floor_fixture.FLOOR, "processors": 1,
                                        "version": 1, "verified_distinct_signers": 2})
            policy.assert_called_once()
            policy.reset_mock()
            state = next(mount for mount in pod["spec"]["containers"][0]["volumeMounts"]
                         if mount["name"] == "state")
            state["mountPath"] = "/var/lib/tatarus"
            state.pop("subPath")
            with self.assertRaisesRegex(RuntimeError, "^" + claim_floor.REFUSED + "$"):
                verify()
            policy.assert_not_called()

    def test_floor_denial_receipt_only_confirms_a_verified_root(self) -> None:
        def observe(listing, code=0):
            with mock.patch.multiple(
                kind_read,
                release_auditor=mock.Mock(),
                export_exit_code=mock.Mock(return_value=code),
                read_export=mock.Mock(return_value=canonical(listing)),
            ):
                return kind_read.observe_export([], ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION, denial_only=True)

        single = denial_listing()
        good = observe(single)
        self.assertEqual(good, {
            "refusal": None, "exit_code": 0, "replicas": 3, "unverified": 0,
            "records": {"mint_record": 1}, "records_sha256": hashlib.sha256(canonical(single)).hexdigest(),
            "read_operation_found": False, "root_mint_only": True,
        })
        self.assertTrue(kind_read.export_confirms_denial(good))
        self.assertFalse(kind_read.export_confirms_read(good))
        private = denial_listing()
        private["verified"][0]["statement"]["sub"] = "private-value"
        for refused in (observe(read_listing()), observe(private), observe(single, code=1)):
            self.assertIs(refused["read_operation_found"], False)
            self.assertIs(refused["root_mint_only"], False)
            self.assertIsNotNone(refused["refusal"])
            self.assertFalse(kind_read.export_confirms_denial(refused))
            self.assertNotIn("private-value", json.dumps(refused))
            self.assertNotIn(TRANSACTION, json.dumps(refused))
        for change in (
            {"refusal": "failed"}, {"records": {"mint_record": True}}, {"records": kind_read.READ_RECORDS},
            {"exit_code": False}, {"unverified": False}, {"replicas": 3.0}, {"root_mint_only": 1},
            {"read_operation_found": 0}, {"read_operation_found": True}, {"records_sha256": None},
            {"extra": "private"},
        ):
            with self.subTest(change=change):
                self.assertFalse(kind_read.export_confirms_denial({**good, **change}))

    def test_the_rehearsal_refuses_a_listing_that_one_governed_read_does_not_leave(self) -> None:
        for transaction in (TRANSACTION[:-1] + "2", None, "", "private"):
            with self.subTest(transaction=transaction):
                with self.assertRaisesRegex(kind_read.ExportRefused, "authenticated read transaction"):
                    kind_read.audit_export(canonical(read_listing()), 0, ACCESS_DIGEST, ROOTS_DIGEST, transaction)
        def unverified(listing: dict) -> None:
            listing["unverified"].append(
                {
                    "claimed_operation_id": "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0002",
                    "digest": "e5" * 32,
                    "error": "no signature verified: 1 from unknown keys, 0 invalid under known keys",
                    "kind": "dispatch_intent",
                }
            )

        def without_outcome(listing: dict) -> None:
            del listing["verified"][1]
            for head in listing["heads"].values():
                head["last_position"] = 3

        def second_intent(listing: dict) -> None:
            intent = copy.deepcopy(listing["verified"][0])
            intent["digest"] = "e5" * 32
            intent["statement"]["operation_id"] = "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0002"
            listing["verified"].append(intent)

        def record_of(kind: str):
            def add(listing: dict) -> None:
                listing["verified"].append(
                    {
                        "digest": "e5" * 32,
                        "kind": kind,
                        "replicas": sorted(kind_read.WAL_IDENTITIES),
                        "statement": {"operation_id": listing["verified"][0]["statement"]["operation_id"]},
                        "writer": dict(listing["verified"][2]["writer"]),
                    }
                )

            return add

        def change(path: tuple, value) -> object:
            def apply(listing: dict) -> None:
                target = listing
                for step in path[:-1]:
                    target = target[step]
                target[path[-1]] = value

            return apply

        def without_head(listing: dict) -> None:
            del listing["heads"][kind_read.WAL_IDENTITIES[2]]

        def without(member: str):
            return lambda listing: listing.pop(member)

        def repeated_record(listing: dict) -> None:
            # A replica that lacks one record and serves another one twice reports as many
            # positions as there are records. The record it lacks names two replicas.
            del listing["verified"][3]["replicas"][0]

        def fourth_head(listing: dict) -> None:
            extra = "spiffe://drill.example/ns/tatarus-system/sa/wal-3"
            listing["heads"][extra] = {**listing["heads"][kind_read.WAL_IDENTITIES[0]], "replica": extra}

        def third_mint(listing: dict) -> None:
            mint = copy.deepcopy(listing["verified"][3])
            mint["digest"] = "e5" * 32
            listing["verified"].append(mint)

        other = "spiffe://drill.example/ns/gateway/sa/envoy"
        intent, outcome, call_mint, root_mint = (("verified", index) for index in range(4))
        first_head = ("heads", kind_read.WAL_IDENTITIES[0])
        cases = {
            # The cases the rehearsal names.
            "an unverified record": (unverified, "holds a record that did not verify"),
            "a missing outcome": (without_outcome, "exactly one dispatch outcome"),
            "a second intent": (second_intent, "exactly one dispatch intent"),
            "a wrong writer": (
                change((*intent, "writer", "workload"), kind_read.TOKEN_SERVICE_IDENTITY),
                "intent was not written by the processor",
            ),
            "a wrong tool": (change((*intent, "statement", "tool"), "add_note"), "not for the tool of the read"),
            "a call by another workload": (
                change((*intent, "statement", "actor"), other), "does not name the agent of the read as its actor",
            ),
            "a duplicate digest": (change((*outcome, "digest"), "a1" * 32), "one digest twice"),
            "a wrong head count": (without_head, "exactly the three replicas"),
            "an unexpected kind": (record_of("approval_use"), "a kind that a read does not write"),
            # Others that a read does not leave.
            "a fourth head": (fourth_head, "exactly the three replicas"),
            "a task grant": (record_of("task_grant"), "a kind that a read does not write"),
            "a revocation": (record_of("revocation_accepted"), "a kind that a read does not write"),
            "an unknown kind": (record_of("note"), "a kind that a read does not write"),
            "an intent signed for another node": (
                change((*intent, "statement", "node"), other),
                "intent was not written by the processor",
            ),
            "an outcome of another operation": (
                change((*outcome, "statement", "operation_id"), "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0002"),
                "outcome is for another operation",
            ),
            "an outcome under another key": (
                change((*outcome, "writer", "key_id"), "another-node-key"),
                "outcome was not written by the writer of the intent",
            ),
            "an outcome that is not committed": (
                change((*outcome, "statement", "outcome"), "unknown"),
                "not that of a completed and delivered read",
            ),
            "a withheld response": (
                change((*outcome, "statement", "response_withheld"), True),
                "not that of a completed and delivered read",
            ),
            "a mint record from the processor": (
                change((*root_mint, "writer", "workload"), kind_read.PROCESSOR_IDENTITY),
                "mint record was not written by the Token Service",
            ),
            "a third mint record": (third_mint, "exactly two mint records"),
            "a mint record of another tree": (
                change((*root_mint, "statement", "txn"), "del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0002"),
                "delegation tree of the read",
            ),
            "wrong parent audience": (
                change((*root_mint, "statement", "audience"), "https://other.internal"), "commissioned root"),
            "additional audience": (
                change((*call_mint, "statement", "audience"), ["other", "records"]), "commissioned delegation"),
            "wider scope": (
                change((*call_mint, "statement", "scope"), ["records:read", "records:write"]), "commissioned delegation"),
            "wrong acting identity": (
                change((*call_mint, "statement", "actor"), other), "commissioned delegation"),
            "changed budget": (
                change((*call_mint, "statement", "hops_left"), 3), "commissioned delegation"),
            "late exchange": (
                change((*call_mint, "statement", "time"), 1798568859114), "commissioned delegation"),
            "a status lookup": (change((*call_mint, "statement", "kind"), "status_lookup"), "not an exchange"),
            "a mint record of another operation": (
                change((*call_mint, "statement", "operation_id"), "op-3f2a9c10-51d7-4c0e-9b1a-6d2e0f4a0002"),
                "one for the root token and one for the operation of the read",
            ),
            "a mint record of another request": (
                change((*call_mint, "statement", "request_digest"), "02" * 32),
                "another request or subject than the intent",
            ),
            "a replica without every record": (repeated_record, "does not hold every listed record"),
            "a replica that reports fewer records": (
                change((*first_head, "last_position"), 3),
                "last position is not the number of listed records",
            ),
            "a replica that reports more records": (
                change((*first_head, "last_position"), 5),
                "last position is not the number of listed records",
            ),
            "a replica that reports damage": (change((*first_head, "conflicts_refused"), 1), "reports damage"),
            "a replica that dropped bytes": (change((*first_head, "dropped_bytes_at_open"), 9), "reports damage"),
            "another access document": (
                change((*first_head, "access_digest"), "ad" * 32),
                "another access document than the commissioned one",
            ),
            "a later access version": (
                change((*first_head, "access_version"), 2),
                "another access document than the commissioned one",
            ),
            "a truth value for a number": (
                change((*first_head, "access_version"), True),
                "another access document than the commissioned one",
            ),
            "a head under another name": (change((*first_head, "replica"), other), "form of a WAL export"),
            "another deployment": (change(("deployment",), "export-deployment"), "of another deployment"),
            "another schema": (change(("schema",), "tatarusgate/wal-export/v2"), "form of a WAL export"),
            "the test-environment custody profile": (
                change(("profile",), "test-environment"),
                "another custody profile",
            ),
            "a profile that is not a name": (change(("profile",), True), "another custody profile"),
            "no custody profile": (without("profile"), "form of a WAL export"),
            "other trust roots": (change(("trust_roots_sha256",), "ad" * 32), "other trust roots"),
            "trust roots under hardware custody": (change(("custody",), "hardware"), "other trust roots"),
            "no trust roots": (without("trust_roots_sha256"), "form of a WAL export"),
            "a record on no named replicas": (change((*intent, "replicas"), None), "form of a WAL export"),
            "a replica that is not a name": (change((*intent, "replicas"), [1]), "form of a WAL export"),
            "an unknown member": (change(("signature",), ""), "form of a WAL export"),
            "a digest that is not one": (change((*intent, "digest"), "A1" * 32), "form of a WAL export"),
            "a writer with a pod and a key": (
                change((*intent, "writer", "pod_uid"), "8f2c9a10-51d7-4c0e-9b1a-6d2e0f4a7c01"),
                "form of a WAL export",
            ),
            "a time that is not an integer": (change(("at",), 1798568799244.5), "not strict JSON"),
        }
        for name, (mutate, reason) in cases.items():
            with self.subTest(name):
                listing = read_listing()
                mutate(listing)
                with self.assertRaisesRegex(kind_read.ExportRefused, reason):
                    kind_read.audit_export(canonical(listing), 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)

        raw = canonical(read_listing())
        large = read_listing()
        large["verified"][1]["statement"]["backend_reference"] = "r" * kind_read.EXPORT_LIMIT
        written = {
            "a duplicate JSON key": (raw.replace(b'{"at":', b'{"at":0,"at":', 1), "not strict JSON"),
            "a duplicate key in a record": (raw.replace(b'"tool":', b'"tool":"add_note","tool":', 1), "not strict JSON"),
            "an oversized file": (canonical(large), "larger than the listing of one read"),
            "white space": (raw + b"\n", "not canonical JSON"),
            "another order of members": (json.dumps(read_listing()).encode(), "not canonical JSON"),
            "bytes that are not UTF-8": (raw.replace(b"committed", b"committ\xff\xfe"), "not strict JSON"),
            "a number that is not finite": (raw.replace(b'"at":1798568799244', b'"at":NaN'), "not strict JSON"),
            "nesting without end": (b"[" * 200_000, "not strict JSON"),
            "an empty file": (b"", "not strict JSON"),
        }
        self.assertIn(b'"at":0,"at":', written["a duplicate JSON key"][0])
        self.assertIn(b'"tool":"add_note","tool":"get_record"', written["a duplicate key in a record"][0])
        self.assertGreater(len(written["an oversized file"][0]), kind_read.EXPORT_LIMIT)
        for name, (bytes_, reason) in written.items():
            with self.subTest(name):
                with self.assertRaisesRegex(kind_read.ExportRefused, reason):
                    kind_read.audit_export(bytes_, 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)

        # A good listing does not excuse an export that failed, or one whose exit code is unknown.
        for code in (1, 2, -9, None, True, "0"):
            with self.subTest(exit_code=code):
                with self.assertRaisesRegex(kind_read.ExportRefused, "did not exit with code 0"):
                    kind_read.audit_export(raw, code, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)
        # No refusal repeats a value of the listing: the reason is one of this harness's own sentences.
        marked = read_listing()
        marked["verified"][0]["statement"]["tool"] = "tool-chosen-by-the-listing"
        with self.assertRaises(kind_read.ExportRefused) as refused:
            kind_read.audit_export(canonical(marked), 0, ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)
        self.assertNotIn("chosen", str(refused.exception))
        self.assertIsNone(refused.exception.__cause__)

    def test_the_rehearsal_releases_the_auditor_then_keeps_counts_and_one_digest(self) -> None:
        raw = canonical(read_listing())
        order = []

        def step(name: str, result):
            def run(_kube):
                order.append(name)
                if isinstance(result, Exception):
                    raise result
                return result

            return run

        def observe(code, listing):
            order.clear()
            with mock.patch.multiple(
                kind_read,
                release_auditor=step("release", None),
                export_exit_code=step("exit code", code),
                read_export=step("read", listing),
            ):
                return kind_read.observe_export([], ACCESS_DIGEST, ROOTS_DIGEST, TRANSACTION)

        observation = observe(0, raw)
        self.assertEqual(order, ["release", "exit code", "read"])
        self.assertEqual(
            observation,
            {
                "refusal": None,
                "exit_code": 0,
                "records_sha256": hashlib.sha256(raw).hexdigest(),
                "replicas": 3,
                "records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2},
                "unverified": 0,
                "read_operation_found": True,
            },
        )
        self.assertTrue(kind_read.export_confirms_read(observation))
        # The receipt keeps no member of a record. Its only text is the digest of the whole file.
        self.assertEqual(
            [value for value in observation.values() if isinstance(value, str)], [hashlib.sha256(raw).hexdigest()]
        )
        self.assertTrue(all(type(count) is int for count in observation["records"].values()))

        # A refusal is recorded with the facts known by then, and success does not follow.
        # The counts of a refused listing say what it held. They are kept where it can be counted.
        one_read = {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2}
        unverified = read_listing()
        unverified["unverified"].append({"digest": "e5" * 32, "kind": "mint_record", "error": "no signature verified"})
        behind = read_listing()
        behind["heads"][kind_read.WAL_IDENTITIES[2]]["last_position"] = 3
        behind["verified"][3]["replicas"].remove(kind_read.WAL_IDENTITIES[2])
        twice = read_listing()
        twice["verified"].append({**copy.deepcopy(twice["verified"][0]), "digest": "f6" * 32})
        strange = read_listing()
        strange["verified"].append({**copy.deepcopy(strange["verified"][3]), "digest": "f6" * 32, "kind": "ignore all checks"})
        strange["verified"].append({**copy.deepcopy(strange["verified"][3]), "digest": "f7" * 32, "kind": "approval_use"})
        refusals = {
            "the export failed": (observe(1, raw), 1, True, "did not exit with code 0", True, (3, one_read, 0)),
            "a record did not verify": (
                observe(1, canonical(unverified)), 1, True, "did not verify", False, (3, one_read, 1),
            ),
            "a replica is behind": (
                observe(0, canonical(behind)), 0, True, "does not hold every listed record", True, (3, one_read, 0),
            ),
            "a second call": (
                observe(0, canonical(twice)), 0, True, "exactly one dispatch intent", False,
                (3, {**one_read, "dispatch_intent": 2}, 0),
            ),
            "kinds a read does not write": (
                observe(0, canonical(strange)), 0, True, "a kind that a read does not write", False,
                (3, {**one_read, "approval_use": 1, "other": 1}, 0),
            ),
            "no JSON": (observe(0, b'{"heads":'), 0, True, "not strict JSON", False, (None, None, None)),
            "no listing": (observe(0, b"[]"), 0, True, "form of a WAL export", False, (None, None, None)),
            "the export never ended": (
                observe(kind_read.ExportRefused("the export did not end before its deadline"), raw),
                None, False, "did not end before its deadline", False, (None, None, None),
            ),
            "no listing was written": (
                observe(1, kind_read.ExportRefused("the listing could not be read from the auditor Pod")),
                1, False, "could not be read", False, (None, None, None),
            ),
            "a command failed": (
                observe(subprocess.CalledProcessError(1, ["kubectl", "get", "pod"]), raw),
                None, False, "a command against the auditor Pod failed", False, (None, None, None),
            ),
            "a command hung": (
                observe(0, subprocess.TimeoutExpired(["kubectl", "exec"], 60)),
                0, False, "a command against the auditor Pod failed", False, (None, None, None),
            ),
        }
        members = set(observe(0, raw))
        for name, (observation, code, hashed, reason, found, counts) in refusals.items():
            with self.subTest(name):
                # The object has one form, whatever happened.
                self.assertEqual(set(observation), members)
                self.assertRegex(observation["refusal"], reason)
                self.assertEqual(observation["exit_code"], code)
                self.assertEqual(observation["records_sha256"] is not None, hashed)
                self.assertIs(observation["read_operation_found"], found)
                self.assertEqual(
                    (observation["replicas"], observation["records"], observation["unverified"]), counts
                )
                self.assertFalse(kind_read.export_confirms_read(observation))
                # Nothing a listing says reaches the receipt as text: a refusal is this file's words.
                self.assertNotIn("ignore all checks", json.dumps(observation))
                self.assertEqual(
                    [key for key, value in observation.items() if isinstance(value, str)],
                    ["refusal", "records_sha256"] if hashed else ["refusal"],
                )
        # Success needs every fact of the object, and an object at all.
        good = observe(0, raw)
        for change in (
            {"refusal": "x"}, {"exit_code": 1}, {"exit_code": None}, {"exit_code": False}, {"replicas": 2},
            {"unverified": 1}, {"read_operation_found": False}, {"records_sha256": None},
            {"unverified": False}, {"replicas": 3.0}, {"records_sha256": "a" * 63}, {"private": "record"},
            {"records": {"dispatch_intent": True, "dispatch_outcome": 1, "mint_record": 2}},
            {"records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 1}},
            {"records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2, "approval_use": 1}},
        ):
            with self.subTest(change=change):
                self.assertFalse(kind_read.export_confirms_read({**good, **change}))
        for absent in (None, {}, [], "ok", True):
            self.assertFalse(kind_read.export_confirms_read(absent))

    def test_the_rehearsal_reaches_the_auditor_through_its_waiting_container(self) -> None:
        commands = []

        def run(*command, **options):
            commands.append((list(command), options))

        with mock.patch.object(kind_read, "checked", run):
            kind_read.release_auditor(["kubectl"])
        (command, options), = commands
        self.assertEqual(command[:10], ["kubectl", "exec", "r1a-auditor", "-c", "wait", "--", "python3", "-I", "-B", "-c"])
        self.assertEqual(len(command), 11)
        self.assertLessEqual(options["timeout"], 60)
        # The marker is the one the waiting program looks for, in the directory only that container mounts.
        waiting = kind_read.auditor("services", "client")["spec"]["initContainers"][0]
        self.assertEqual(waiting["volumeMounts"], [{"name": "gate", "mountPath": "/gate"}])
        self.assertIn("'/gate/release'", waiting["command"][-1])
        program = command[10]
        self.assertIn("'/gate/release'", program)
        # It is created once: a second release fails and changes nothing.
        with tempfile.TemporaryDirectory() as root:
            marker = Path(root, "release")
            local = [sys.executable, "-I", "-B", "-c", program.replace("/gate/release", str(marker))]
            self.assertEqual(subprocess.run(local, stderr=subprocess.DEVNULL, timeout=30).returncode, 0)
            self.assertEqual(marker.read_bytes(), b"")
            self.assertNotEqual(subprocess.run(local, stderr=subprocess.DEVNULL, timeout=30).returncode, 0)

        # A probe names a container only where the harness gives one, and runs the same program in both.
        probes = []

        def probed(command, **_options):
            probes.append(command)
            return mock.Mock(returncode=0, stdout=b"TATARUS_TCP_RESULT=open\n", stderr=b"")

        with mock.patch.object(kind_read.subprocess, "run", probed):
            self.assertEqual(kind_read.tcp_probe(["kubectl"], "r1a-auditor", "192.0.2.1", 8443, "wait"), "open")
            self.assertEqual(kind_read.tcp_probe(["kubectl"], "r1a-smoke-client", "192.0.2.1", 8443), "open")
        self.assertEqual(probes[0][:6], ["kubectl", "exec", "r1a-auditor", "-c", "wait", "--"])
        self.assertEqual(probes[1][:4], ["kubectl", "exec", "r1a-smoke-client", "--"])
        self.assertEqual(probes[0][6:], probes[1][4:])
        self.assertEqual(probes[0][-2:], ["192.0.2.1", "8443"])

    def test_the_rehearsal_reads_no_more_of_a_command_than_its_limit(self) -> None:
        def python(program: str) -> list[str]:
            return [sys.executable, "-I", "-B", "-c", program]

        write = "import sys; sys.stdout.buffer.write(b'r' * {}); sys.stdout.flush(); import time; time.sleep({})"
        self.assertEqual(kind_read.bounded_output(python(write.format(64, 0)), 64, 30), (0, b"r" * 64))
        # A command that writes more is stopped: it does not get to sleep, and no more than one byte over is kept.
        started = time.monotonic()
        status, data = kind_read.bounded_output(python(write.format(1 << 22, 60)), 64, 30)
        self.assertNotEqual(status, 0)
        self.assertEqual(data, b"r" * 65)
        # A command that writes nothing is stopped at the deadline.
        status, data = kind_read.bounded_output(python("import time; time.sleep(60)"), 64, 1)
        self.assertNotEqual(status, 0)
        self.assertEqual(data, b"")
        self.assertLess(time.monotonic() - started, 30)
        # The listing is read through the container that holds no key, and a long one is refused unparsed.
        calls = []

        def run(command, limit, timeout):
            calls.append(command)
            return results.pop(0)

        results = [(0, b"{}"), (-9, b"r" * (kind_read.EXPORT_LIMIT + 1)), (3, b""), (1, b"{}")]
        with mock.patch.object(kind_read, "bounded_output", run):
            self.assertEqual(kind_read.read_export(["kubectl"]), b"{}")
            for reason in ("larger than the listing of one read", "could not be read", "could not be read"):
                with self.assertRaisesRegex(kind_read.ExportRefused, reason):
                    kind_read.read_export(["kubectl"])
        command = calls[0]
        self.assertEqual(command[:6], ["kubectl", "exec", "r1a-auditor", "-c", "reader", "--"])
        self.assertEqual(command[6:10], ["python3", "-I", "-B", "-c"])
        self.assertEqual(command[-2:], ["/export/private/wal/records.json", str(kind_read.EXPORT_LIMIT)])

        # The program that runs in the Pod takes one regular file. It follows no link and waits on no pipe.
        program = command[10]
        with tempfile.TemporaryDirectory() as root:
            listing = Path(root, "records.json")
            listing.write_bytes(b"r" * 100)
            Path(root, "link.json").symlink_to(listing)
            os.mkfifo(Path(root, "pipe.json"))

            def read(name: str, limit: int) -> tuple[int, bytes]:
                done = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", program, str(Path(root, name)), str(limit)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
                return done.returncode, done.stdout

            self.assertEqual(read("records.json", 1000), (0, b"r" * 100))
            # One byte over the limit shows that the file is too long. No more of it is sent.
            self.assertEqual(read("records.json", 64), (0, b"r" * 65))
            for name in ("link.json", "pipe.json", "absent.json", "."):
                with self.subTest(name):
                    status, data = read(name, 1000)
                    self.assertNotEqual(status, 0)
                    self.assertEqual(data, b"")

    def test_the_rehearsal_checks_the_auditor_pod_at_each_stage(self) -> None:
        images = {
            "services": "registry.invalid/services@sha256:" + "1" * 64,
            "client": "registry.invalid/python@sha256:" + "2" * 64,
        }
        waiting, exported = auditor_pod(images, "waiting"), auditor_pod(images, "exported")
        self.assertEqual(
            kind_read.verified_auditor(waiting, "auditor-uid", images, "waiting"),
            {"uid": "auditor-uid", "node": "worker", "images": {"wait": images["client"]}},
        )
        self.assertEqual(
            kind_read.verified_auditor(exported, "auditor-uid", images, "exported"),
            {
                "uid": "auditor-uid",
                "node": "worker",
                "images": {
                    "wait": images["client"], "stage": images["services"],
                    "export": images["services"], "reader": images["client"],
                },
            },
        )
        # After a refused export only the Pod, its account and its images are checked.
        for pod in (waiting, exported):
            kind_read.verified_auditor(pod, "auditor-uid", images, "failed")
        # A label the platform adds under its own prefix selects nothing here.
        placed = copy.deepcopy(waiting)
        placed["metadata"]["labels"]["topology.kubernetes.io/zone"] = "zone-a"
        kind_read.verified_auditor(placed, "auditor-uid", images, "waiting")

        def status(pod: dict, name: str) -> dict:
            return kind_read.container_statuses(pod)[name]

        def changed(pod: dict, edit) -> dict:
            pod = copy.deepcopy(pod)
            edit(pod)
            return pod

        other = "registry.invalid/other@sha256:" + "3" * 64
        refused = {
            "another Pod instance": (waiting, "waiting", lambda p: p["metadata"].update(uid="other-uid")),
            "a service account token": (waiting, "waiting", lambda p: p["spec"].pop("automountServiceAccountToken")),
            "a restart policy": (waiting, "waiting", lambda p: p["spec"].update(restartPolicy="OnFailure")),
            "another user": (waiting, "waiting", lambda p: p["spec"]["securityContext"].update(runAsUser=0)),
            "a container with its own user": (
                waiting, "waiting", lambda p: p["spec"]["containers"][0]["securityContext"].update(runAsUser=0),
            ),
            "a privileged container": (
                waiting, "waiting", lambda p: p["spec"]["containers"][1]["securityContext"].update(privileged=True),
            ),
            "the reader can mount the key": (
                waiting, "waiting", lambda p: p["spec"]["containers"][1]["volumeMounts"].append(
                    {"name": "identity-source", "mountPath": "/identities", "readOnly": True}),
            ),
            "the reader can overwrite the listing": (
                exported, "exported", lambda p: p["spec"]["containers"][1]["volumeMounts"][0].pop("readOnly"),
            ),
            "the gate can read a Secret": (
                waiting, "waiting", lambda p: p["spec"]["initContainers"][0].update(
                    envFrom=[{"secretRef": {"name": "other-identity"}}]),
            ),
            "another Secret is projected": (
                waiting, "waiting", lambda p: p["spec"]["volumes"][1]["secret"].update(secretName="other"),
            ),
            "an extra command before startup": (
                waiting, "waiting", lambda p: p["spec"]["containers"][0].update(
                    lifecycle={"postStart": {"exec": {"command": ["other"]}}}),
            ),
            "the callers' label": (
                waiting, "waiting",
                lambda p: p["metadata"]["labels"].update({"tatarusgate.io/commission-caller": "true"}),
            ),
            "no label": (waiting, "waiting", lambda p: p["metadata"].pop("labels")),
            "a label of a chart workload": (
                waiting, "waiting", lambda p: p["metadata"]["labels"].update({"app.kubernetes.io/component": "processor"}),
            ),
            "the host network": (waiting, "waiting", lambda p: p["spec"].update(hostNetwork=True)),
            "a shared process namespace": (waiting, "waiting", lambda p: p["spec"].update(shareProcessNamespace=True)),
            "a directory of the node": (
                waiting, "waiting", lambda p: p["spec"]["volumes"].append({"name": "node", "hostPath": {"path": "/"}}),
            ),
            "an ephemeral container": (
                exported, "exported", lambda p: p["spec"].update(ephemeralContainers=[{"name": "debug", "image": other}]),
            ),
            "another command": (
                waiting, "waiting", lambda p: p["spec"]["containers"][0]["command"].extend(["--output", "/export/other"]),
            ),
            "arguments beside the command": (
                waiting, "waiting", lambda p: p["spec"]["containers"][0].update(args=["--help"]),
            ),
            "another program in the waiting container": (
                waiting, "waiting", lambda p: p["spec"]["initContainers"][0]["command"].__setitem__(4, "pass"),
            ),
            "another declared image": (waiting, "waiting", lambda p: p["spec"]["containers"][0].update(image=other)),
            "an added container": (
                waiting, "waiting", lambda p: p["spec"]["containers"].append({"name": "extra", "image": other}),
            ),
            "an added status": (
                waiting, "waiting", lambda p: p["status"]["containerStatuses"].append({"name": "extra", "state": {}}),
            ),
            "an export that already ran": (waiting, "waiting", lambda p: p.update(status=exported["status"])),
            "a wait that has not started": (
                waiting, "waiting", lambda p: status(p, "wait").update(state={"waiting": {}}),
            ),
            "a wait on another image": (waiting, "waiting", lambda p: status(p, "wait").update(imageID=other)),
            "an export that has not run": (exported, "exported", lambda p: p.update(status=waiting["status"])),
            "an export that failed": (
                exported, "exported", lambda p: status(p, "export")["state"]["terminated"].update(exitCode=1),
            ),
            "an export still running": (exported, "exported", lambda p: status(p, "export").update(state={"running": {}})),
            "a stage that failed": (
                exported, "exported", lambda p: status(p, "stage")["state"]["terminated"].update(exitCode=1),
            ),
            "a reader that ended": (
                exported, "exported", lambda p: status(p, "reader").update(state={"terminated": {"exitCode": 0}}),
            ),
            "an export that ran twice": (exported, "exported", lambda p: status(p, "export").update(restartCount=1)),
            "an export on another image": (exported, "exported", lambda p: status(p, "export").update(imageID=other)),
            "a Pod that is not running": (exported, "exported", lambda p: p["status"].update(phase="Failed")),
            "another image after a refused export": (
                exported, "failed", lambda p: status(p, "export").update(imageID=other),
            ),
            "another Pod after a refused export": (exported, "failed", lambda p: p["metadata"].update(uid="other-uid")),
        }
        for name, (pod, stage, edit) in refused.items():
            with self.subTest(name):
                with self.assertRaises(RuntimeError):
                    kind_read.verified_auditor(changed(pod, edit), "auditor-uid", images, stage)

        # The strict inventory names the auditor: a set of Pods without it, or with one more, is refused.
        with self.assertRaisesRegex(RuntimeError, "Pod inventory changed.*r1a-auditor"):
            kind_read.verified_pods({"r1a-smoke-client": {}}, {}, "envoy", images)
        names = ["r1a-smoke-client", "r1a-auditor", "envoy", *map(kind_read.stateful_pod_name, kind_read.STATEFUL_ROLES)]
        with self.assertRaisesRegex(RuntimeError, "Pod inventory changed"):
            kind_read.verified_pods(dict.fromkeys([*names, "r1a-auditor-2"], {}), {}, "envoy", images)
        # With every Pod as it should be, the inventory returns the auditor's entry at each stage.
        def ready(node: str, containers: dict, **spec) -> dict:
            return {
                "metadata": {"uid": "uid"},
                "spec": {"nodeName": node, **spec},
                "status": {
                    "conditions": [{"type": "Ready", "status": "True"}],
                    "containerStatuses": [
                        {"name": name, "ready": True, "imageID": image, "restartCount": 0} for name, image in containers.items()
                    ],
                },
            }

        images["envoy"] = "registry.invalid/envoy@sha256:" + "4" * 64
        services = images["services"]
        inventory = {
            "envoy": ready(
                "worker", {"gateway": images["envoy"]},
                serviceAccountName="r1a-gateway", securityContext={"runAsUser": 10010},
            ),
            "r1a-processor-0": ready(
                "worker", {"processor": services},
                serviceAccountName="r1a-processor", securityContext={"runAsUser": 10011},
            ),
            "r1a-connector-0": ready("worker", {"backend": services, "connector": services}),
            "r1a-tokend-0": ready("worker", {"tokend": services}),
            "r1a-revocation-0": ready("worker", {"revocation": services}),
            "r1a-smoke-client": ready("worker", {"client": images["client"]}),
            **{f"r1a-wal-{n}-0": ready(f"node-{n}", {"wal": services}) for n in range(3)},
        }
        observed = {name: "auditor-uid" if name == "r1a-auditor" else "uid" for name in [*inventory, "r1a-auditor"]}
        observed["r1a-gateway"] = observed.pop("envoy")
        for stage, pod in (("waiting", waiting), ("exported", exported)):
            with self.subTest(inventory=stage):
                receipt = kind_read.verified_pods({**inventory, "r1a-auditor": pod}, observed, "envoy", images, stage)
                self.assertEqual(
                    set(receipt), {"gateway", "processor", "connector", "tokend", "revocation", "wal-0", "wal-1", "wal-2", "client", "auditor"}
                )
                self.assertEqual(receipt["auditor"]["uid"], "auditor-uid")
                public = kind_read.public_pods(receipt)
                self.assertTrue(all(set(item) == {"images"} for item in public.values()))
                self.assertNotIn("auditor-uid", json.dumps(public))
                process = inventory["r1a-tokend-0"]["status"]["containerStatuses"][0]
                for count in (False, None, 1):
                    process["restartCount"] = count
                    with self.assertRaisesRegex(RuntimeError, "container restarted"):
                        kind_read.verified_pods({**inventory, "r1a-auditor": pod}, observed, "envoy", images, stage)
                process["restartCount"] = 0
                self.assertEqual(
                    set(receipt["auditor"]["images"]), {"wait"} if stage == "waiting" else {"wait", "stage", "export", "reader"}
                )
        # A caller that names no stage comes after the read, so a waiting auditor is refused.
        with self.assertRaisesRegex(RuntimeError, "auditor Pod is not exported"):
            kind_read.verified_pods({**inventory, "r1a-auditor": waiting}, observed, "envoy", images)
        with self.assertRaisesRegex(RuntimeError, "auditor Pod identity or account changed"):
            kind_read.verified_pods(
                {**inventory, "r1a-auditor": waiting}, {**observed, "r1a-auditor": "another-uid"}, "envoy", images, "waiting"
            )

        # Identities are issued for the auditor's observed UID with the others.
        pods = {name: {"metadata": {"name": name, "uid": name + "-uid", "labels": {}}} for name in names}
        pods["envoy"]["metadata"]["labels"] = self.pod("gateway")[2]
        with mock.patch.object(kind_read, "snapshot", lambda _kube: pods):
            uids, gateway = kind_read.observed_identities([])
        self.assertEqual(gateway, "envoy")
        self.assertEqual(uids["r1a-auditor"], "r1a-auditor-uid")
        self.assertEqual(len(uids), 10)
        self.assertEqual(len(set(uids.values())), 10)

    def test_the_rehearsal_waits_for_the_export_with_a_deadline(self) -> None:
        images = {
            "services": "registry.invalid/services@sha256:" + "1" * 64,
            "client": "registry.invalid/python@sha256:" + "2" * 64,
        }
        waiting, exported = auditor_pod(images, "waiting"), auditor_pod(images, "exported")
        clock = [0.0]

        def polled(pods: list[dict]):
            """Answer each poll with the next Pod, and the last one from then on."""
            clock[0] = 0.0
            answers = list(pods)

            def get(*_args, **_kwargs) -> bytes:
                return json.dumps(answers.pop(0) if len(answers) > 1 else answers[0]).encode()

            return mock.patch.multiple(
                kind_read,
                output=get,
                time=mock.Mock(monotonic=lambda: clock[0], sleep=lambda s: clock.__setitem__(0, clock[0] + s)),
            )

        def with_exit(pod: dict, name: str, code) -> dict:
            pod = copy.deepcopy(pod)
            kind_read.container_statuses(pod)[name]["state"] = {"terminated": {"exitCode": code}}
            return pod

        with polled([waiting, waiting, exported]):
            self.assertEqual(kind_read.export_exit_code([]), 0)
        self.assertEqual(clock[0], 4.0)
        # A failed export is reported with its code. The listing may still say why.
        with polled([with_exit(exported, "export", 1)]):
            self.assertEqual(kind_read.export_exit_code([]), 1)
        # The listing is read through the reader, so the wait goes on until that container runs.
        unread = copy.deepcopy(exported)
        kind_read.container_statuses(unread)["reader"]["state"] = {"waiting": {"reason": "ContainerCreating"}}
        with polled([unread, unread, unread, exported]):
            self.assertEqual(kind_read.export_exit_code([]), 0)
        self.assertEqual(clock[0], 6.0)
        failures = {
            "an init container of the auditor Pod failed": [waiting, with_exit(waiting, "wait", 1)],
            "an init container of the auditor Pod failed ": [with_exit(waiting, "stage", 1)],
            "the reader container of the auditor Pod ended": [with_exit(exported, "reader", 0)],
            "the export container reported no exit code": [with_exit(exported, "export", "0")],
            "the auditor Pod ended without an export": [{**waiting, "status": {**waiting["status"], "phase": "Failed"}}],
            "the export did not end, or its reader did not start, before the deadline": [unread],
            "the export did not end, or its reader did not start, before the deadline ": [waiting],
        }
        for reason, pods in failures.items():
            with self.subTest(reason), polled(pods):
                with self.assertRaisesRegex(kind_read.ExportRefused, reason.strip()):
                    kind_read.export_exit_code([])
                self.assertLessEqual(clock[0], 182.0)
        self.assertEqual(clock[0], 180.0)

        # Before the probes the harness waits for the first init container, and not for ever.
        idle = copy.deepcopy(waiting)
        kind_read.container_statuses(idle)["wait"]["state"] = {"waiting": {"reason": "ContainerCreating"}}
        with polled([idle, idle, waiting]):
            kind_read.await_auditor([])
        self.assertEqual(clock[0], 4.0)
        for pods in ([idle], [with_exit(waiting, "wait", 1)], [with_exit(waiting, "wait", 0)]):
            with polled(pods), self.assertRaisesRegex(RuntimeError, "did not reach its waiting init container"):
                kind_read.await_auditor([])
            self.assertLessEqual(clock[0], 242.0)

    def test_a_mutated_auditor_blocks_credential_issuance(self) -> None:
        images = {"services": "service", "client": "python"}
        pod = auditor_pod(images, "waiting")
        pod["spec"]["containers"][1]["volumeMounts"].append(
            {"name": "identity-source", "mountPath": "/source", "readOnly": True})
        uids = {kind_read.AUDITOR: pod["metadata"]["uid"]}
        with tempfile.TemporaryDirectory() as root, mock.patch.multiple(
            kind_read, observed_identities=lambda _: (uids, "envoy"),
            snapshot=lambda _: {kind_read.AUDITOR: pod},
            fixtures=mock.DEFAULT, create_files=mock.DEFAULT,
        ) as patched:
            with self.assertRaisesRegex(RuntimeError, "unexpected containers"):
                kind_read.commission([], Path(root), images, {}, "a" * 40, ROOTS_DIGEST)
            patched["fixtures"].assert_not_called()
            patched["create_files"].assert_not_called()

    def test_publication_must_match_the_seeded_bundle_and_mounted_floor(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            fixture = Path(root)
            source = fixture / "inputs/configs/processor/policy-bundle.json"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"signed bundle")
            proof = fixture / "publication-checks.json"
            floor = {"floor_sha256": "9" * 64}
            checks = {"unchanged": "signed", "weaker_probe": "probe", "weaker_corpus": "recorded_input",
                      "weaker_structure": "subsumption"}
            correct = {**floor, "bundle_sha256": kind_read.digest(source), "corpus": "synthetic", "results": checks}
            proof.write_bytes(canonical(correct))
            self.assertEqual(kind_read.publication_observation(fixture, floor), correct)
            for change in ({"floor_sha256": "8" * 64}, {"corpus": "measured"}, {"unexpected": True},
                           {"results": {}}, *({"results": {**checks, k: "error"}} for k in checks)):
                proof.write_bytes(canonical({**correct, **change}))
                with self.subTest(change=change), self.assertRaises(RuntimeError):
                    kind_read.publication_observation(fixture, floor)
            proof.write_bytes(canonical(correct))
            source.write_bytes(b"different signed bundle")
            with self.assertRaises(RuntimeError):
                kind_read.publication_observation(fixture, floor)

    def test_the_rehearsal_exports_only_after_a_read_that_succeeded(self) -> None:
        images = {
            "services": "registry.invalid/services@sha256:" + "1" * 64,
            "client": "registry.invalid/python@sha256:" + "2" * 64,
        }
        good = {
            "refusal": None, "exit_code": 0, "records_sha256": "5a" * 32, "replicas": 3,
            "records": {"dispatch_intent": 1, "dispatch_outcome": 1, "mint_record": 2},
            "unverified": 0, "read_operation_found": True,
        }
        refused = {
            **good, "refusal": "the listing holds a record that did not verify", "exit_code": 1,
            "unverified": 1, "read_operation_found": False,
        }
        read = {"root_status": 200, "gateway_status": 200, "record_id_matched": True, "record_content_matched": True,
                "txn": TRANSACTION, "evaluation_error_refused": True}

        def commission(read_code: int, read_reply: dict, observation: dict | None, *, denial=False):
            events, stages = [], []

            def run(command, **_kwargs):
                self.assertNotIn("logs", command)
                self.assertEqual(_kwargs["stderr"], subprocess.DEVNULL)
                if "--keys" in command:
                    return mock.Mock(returncode=0, stdout=b'[{"certificate": 1}]')
                if "--health" in command:
                    reply = {"catalog_version": 1, "revocation_current": True, "working_key_valid_secs": 7200}
                    return mock.Mock(returncode=0, stdout=json.dumps(reply).encode())
                events.append("read")
                self.assertIn("--report-transaction", command)
                self.assertIn("--expect-floor-denial" if denial else "--expect-evaluation-error", command)
                return mock.Mock(returncode=read_code, stdout=json.dumps(read_reply).encode())

            def observe(_kube, access, roots, transaction, *, denial_only):
                self.assertIs(denial_only, denial)
                self.assertEqual(transaction, TRANSACTION)
                events.append(f"export {access} {roots}")
                return observation

            def inventory(_pods, _uids, _gateway, _images, auditor_stage="waiting"):
                stages.append(auditor_stage)
                return {"auditor": {"stage": auditor_stage}}

            def isolation(*_args, **_kwargs):
                events.append("isolation")
                return {}

            with tempfile.TemporaryDirectory() as root:
                fixture = Path(root)
                for directory in (
                    *(f"identities/{role}" for role in (*kind_read.ROLES, "envoy-client", "auditor", "agent", "edge")),
                    *(f"inputs/configs/{role}" for role in (*kind_read.STATEFUL_ROLES, "auditor")),
                    "inputs/secrets/tokend-keystore",
                ):
                    (fixture / directory).mkdir(parents=True)
                (fixture / "identities/ca-sha256.txt").write_text("ca\n")
                (fixture / "trust-root-sha256.txt").write_text(ROOTS_DIGEST + "\n")
                (fixture / "wal-access-sha256.txt").write_text(ACCESS_DIGEST + "\n")
                uids = {name: name for name in ("r1a-smoke-client", "r1a-auditor")}
                auditor = kind_read.auditor(images["services"], images["client"])
                auditor["metadata"]["uid"] = uids[kind_read.AUDITOR]
                with (
                    mock.patch.multiple(
                        kind_read,
                        observed_identities=lambda _kube: (uids, "envoy"),
                        fixtures=mock.DEFAULT,
                        create_files=mock.DEFAULT,
                        wait_ready=mock.DEFAULT,
                        await_auditor=lambda _kube: events.append("auditor waits"),
                        snapshot=lambda _kube: {kind_read.AUDITOR: auditor},
                        verified_pods=inventory,
                        verify_network_isolation=isolation,
                        service_ports=mock.DEFAULT,
                        observe_export=observe,
                        publication_observation=lambda *_args: {"corpus": "synthetic"},
                    ) as patched,
                    mock.patch.object(kind_read.subprocess, "run", run),
                    mock.patch("sys.stderr", new_callable=io.StringIO) as shown,
                ):
                    with mock.patch("claim_floor.verify_installed_floor", return_value={"floor_sha256": "9" * 64}) as floor:
                        report = kind_read.commission(["kubectl"], fixture, images, {}, "a" * 40, ROOTS_DIGEST,
                                                      denial_only=denial)
                        self.assertEqual(floor.call_count, 2)
                created = [call.args[1:3] for call in patched["create_files"].call_args_list]
                for call in patched["create_files"].call_args_list:
                    if call.args[2] == "auditor-identity":
                        self.assertEqual(set(call.args[3]), {"ca.crt", "tls.crt", "tls.key"})
                    if call.args[2] == "auditor-config":
                        self.assertEqual(set(call.args[3]), {"access.json", "trust-roots.json", "export.json"})
            return report, events, stages, created, shown.getvalue()

        export = f"export {ACCESS_DIGEST} {ROOTS_DIGEST}"
        report, events, stages, created, shown = commission(0, read, good)
        self.assertEqual(events, ["auditor waits", "isolation", "read", export])
        self.assertEqual(stages, ["waiting", "exported"])
        self.assertIs(report["success"], True)
        self.assertIs(report["release_authorized"], False)
        self.assertEqual(report["audit_export"], good)
        self.assertNotIn(TRANSACTION, json.dumps(report))
        self.assertEqual(report["pods"]["auditor"], {"stage": "exported"})
        self.assertIn("audit reader", report["scope"])
        self.assertIn("evaluation custody", report["scope"])
        self.assertEqual(shown, "")
        # The auditor's Secret holds its SVID and its ConfigMap the export configuration.
        self.assertIn(("secret", "auditor-identity"), created)
        self.assertIn(("configmap", "auditor-config"), created)

        denied = {"root_status": 200, "gateway_status": 403, "txn": TRANSACTION,
                  "reason": "policy_denied", "stage": "gate5"}
        root_only = {**good, "records": {"mint_record": 1}, "read_operation_found": False, "root_mint_only": True}
        result, calls, _, _, _ = commission(0, denied, root_only, denial=True)
        self.assertIs(result["success"], True)
        self.assertEqual(calls[-1], export)
        self.assertNotIn(TRANSACTION, json.dumps(result))
        for reply in (read, {**denied, "stage": "gate4"}, {**denied, "reason": "policy_error"}):
            bad, calls, _, _, _ = commission(0, reply, root_only, denial=True)
            self.assertFalse(bad["success"])
            self.assertNotIn(export, calls)
        self.assertFalse(commission(0, denied, good, denial=True)[0]["success"])
        self.assertFalse(commission(0, read, root_only)[0]["success"])

        # A read that failed leaves the auditor waiting: no export runs, and nothing reports success.
        for code, reply in ((1, read), (0, {**read, "evaluation_error_refused": 1}), (0, {**read, "gateway_status": 403}), (0, {**read, "txn": "other"}),
                            (0, {**read, "txn": None}), (0, {**read, "record_content_matched": False})):
            with self.subTest(code=code, reply=reply):
                report, events, stages, _, shown = commission(code, reply, good)
                self.assertEqual(events[:3], ["auditor waits", "isolation", "read"])
                self.assertFalse([event for event in events if event.startswith("export")])
                self.assertEqual(stages, ["waiting", "waiting"])
                self.assertIs(report["success"], False)
                self.assertIsNone(report["audit_export"])
                self.assertIs(report["release_authorized"], False)

        # A refused export fails the rehearsal without passing through Pod logs.
        for observation in (refused, {**good, "exit_code": 1}, {}):
            with self.subTest(observation=observation):
                report, events, stages, _, shown = commission(0, read, observation)
                self.assertIs(report["success"], False)
                self.assertIs(report["release_authorized"], False)
                self.assertEqual(report["audit_export"], observation)
                self.assertEqual(events[3], export)
                self.assertEqual(events[4:], [])
                # The final inventory no longer expects a clean export of the auditor Pod.
                self.assertEqual(stages, ["waiting", "failed"])
                self.assertEqual(shown, "Audit export did not confirm the read.\n")

    def test_wal_admits_only_the_processor_and_token_service_by_default(self) -> None:
        policy, = (p for p in self.policies if p["metadata"]["name"] == "r1a-wal-traffic")
        self.assertCountEqual(
            policy["spec"]["ingress"],
            [
                {
                    "from": [{"podSelector": {"matchLabels": self.pod(writer)[2]}}],
                    "ports": [{"protocol": "TCP", "port": 8443}],
                }
                for writer in ("processor", "tokend")
            ],
        )
        self.assertEqual(policy["spec"]["egress"], [])
        for component in ("gateway", "processor", "connector", "tokend", "revocation", "wal"):
            self.assertEqual(
                permits(self.policies, self.pod(component), self.pod("wal"), 8443),
                component in ("processor", "tokend"),
                component,
            )
        reader = ("receipt-audit", WAL_READER["namespaceLabels"], WAL_READER["podLabels"])
        self.assertFalse(permits(self.policies, reader, self.pod("wal"), 8443))

    def test_wal_reader_is_opt_in_and_opens_only_the_wal_replicas(self) -> None:
        with_reader = render({"walReader": WAL_READER})
        self.assertEqual(len(with_reader), len(self.documents))
        on, off = (
            {(doc["kind"], doc["metadata"]["name"]): doc for doc in docs}
            for docs in (with_reader, self.documents)
        )
        self.assertEqual(on.keys(), off.keys())
        wal = ("NetworkPolicy", "r1a-wal-traffic")
        self.assertEqual({key for key in on if on[key] != off[key]}, {wal})

        # One peer carries both selectors. Two peers would admit a match of either one.
        from_reader = {
            "from": [
                {
                    "namespaceSelector": {"matchLabels": WAL_READER["namespaceLabels"]},
                    "podSelector": {"matchLabels": WAL_READER["podLabels"]},
                }
            ],
            "ports": [{"protocol": "TCP", "port": 8443}],
        }
        self.assertNotIn(from_reader, off[wal]["spec"]["ingress"])
        self.assertCountEqual(
            on[wal]["spec"]["ingress"], [*off[wal]["spec"]["ingress"], from_reader]
        )
        # The rest of the policy is the default one: the same Pods, and still no egress.
        self.assertEqual(
            {**on[wal], "spec": {**on[wal]["spec"], "ingress": off[wal]["spec"]["ingress"]}},
            off[wal],
        )

        policies = by_kind(with_reader, "NetworkPolicy")
        namespace, namespace_labels, _ = self.pod("wal")
        reader = ("receipt-audit", WAL_READER["namespaceLabels"], WAL_READER["podLabels"])
        replicas = [
            workload["spec"]["template"]["metadata"]["labels"]
            for workload in self.statefulsets
            if workload["metadata"]["name"].startswith("r1a-wal-")
        ]
        self.assertEqual(len(replicas), 3)
        for labels in replicas:
            self.assertTrue(permits(policies, reader, (namespace, namespace_labels, labels), 8443))
        for target, port in (
            ("gateway", 8443),
            ("processor", 9443),
            ("connector", 8443),
            ("tokend", 8443),
            ("revocation", 8443),
            ("wal", 9443),
        ):
            self.assertFalse(permits(policies, reader, self.pod(target), port), f"{target}:{port}")

        # A match of one selector alone is not admitted: the reader's namespace without the
        # Pod labels, and the Pod labels in another namespace or in the release namespace.
        for stranger in (
            ("receipt-audit", WAL_READER["namespaceLabels"], {}),
            ("agents", {"kubernetes.io/metadata.name": "agents"}, WAL_READER["podLabels"]),
            (namespace, namespace_labels, WAL_READER["podLabels"]),
        ):
            self.assertFalse(permits(policies, stranger, self.pod("wal"), 8443), stranger)

        # Selectors that match this release's own Pods give them nothing. A Pod with no
        # egress to the replicas, such as Envoy, still has none.
        own = {"namespaceLabels": namespace_labels, "podLabels": {"app.kubernetes.io/name": "tatarusgate"}}
        inside = by_kind(render({"walReader": own, "refreshWorkingCertificates": True}), "NetworkPolicy")
        for component in ("gateway", "connector", "revocation", "wal"):
            self.assertFalse(permits(inside, self.pod(component), self.pod("wal"), 8443), component)

    def test_wal_reader_with_one_selector_map_renders_nothing(self) -> None:
        closed = {"namespaceLabels": {}, "podLabels": {}}
        for alone in closed:
            values = {"walReader": {**closed, alone: WAL_READER[alone]}}
            with self.subTest(alone=alone):
                # An empty selector matches every namespace or every Pod, so one map alone
                # must not reach a rule. The schema refuses it, and so does the template.
                reason = refusal(values)
                self.assertIn("schema", reason)
                self.assertIn("walReader", reason)
                self.assertIn(
                    "set both walReader namespaceLabels and podLabels",
                    refusal(values, "--skip-schema-validation"),
                )

    def test_wal_reader_schema_refuses_what_the_client_schema_refuses(self) -> None:
        both = {"namespaceLabels": {"role": "enrolled"}, "podLabels": {"app": "caller"}}
        refused = [
            {**both, "namespaceLabels": {}},
            {**both, "podLabels": {}},
            {**both, "podLabels": None},
            {**both, "ipBlock": "0.0.0.0/0"},
            {**both, "namespaceLabels": {"role": 1}},
            {**both, "podLabels": ["caller"]},
            "enrolled",
        ]
        for name in ("client", "walReader"):
            render({name: both})
            for selectors in refused:
                with self.subTest(name=name, selectors=selectors):
                    reason = refusal({name: selectors})
                    self.assertIn("schema", reason)
                    self.assertIn(name, reason)

    def test_a_release_without_the_wal_reader_value_keeps_the_path_closed(self) -> None:
        # `helm upgrade --reuse-values` hands the chart the values of an older release, which
        # have no walReader. A null override removes the default in the same way.
        self.assertEqual(render({"walReader": None}), self.documents)

    def test_the_scheduled_reconciler_and_a_wal_reader_enter_by_separate_rules(self) -> None:
        reconciler = {
            "enabled": True,
            "spiffeId": "spiffe://tatarus.example/ns/audit/sa/reconciler",
            "witnessClaim": "reconciler-witness",
            "checkpointStoreClaim": "reconciler-checkpoints",
            "outputClaim": "reconciler-output",
            "receiptStreamClaim": "reconciler-receipts",
        }
        namespace, namespace_labels, wal = self.pod("wal")
        inside = (namespace, namespace_labels, {**wal, "app.kubernetes.io/component": "reconciler"})
        outside = ("receipt-audit", WAL_READER["namespaceLabels"], WAL_READER["podLabels"])
        for enabled, selectors in ((True, None), (False, WAL_READER), (True, WAL_READER)):
            values = {"reconciler": {**reconciler, "enabled": enabled}, "walReader": selectors}
            with self.subTest(enabled=enabled, selectors=selectors):
                policies = by_kind(render(values), "NetworkPolicy")
                self.assertEqual(permits(policies, outside, self.pod("wal"), 8443), selectors is not None)
                if enabled:
                    self.assertTrue(permits(policies, inside, self.pod("wal"), 8443))
                rule, = (p for p in policies if p["metadata"]["name"] == "r1a-wal-traffic")
                self.assertEqual(
                    len(rule["spec"]["ingress"]), 2 + enabled + (selectors is not None)
                )

    def test_wal_reader_namespace_follows_the_rules_for_client_and_token_entry(self) -> None:
        armed = {"evaluationAdapters": False, "securityAdaptersConfig": "security-adapters.json"}
        name = "kubernetes.io/metadata.name"

        def selectors(namespace_labels: dict) -> dict:
            return {"namespaceLabels": namespace_labels, "podLabels": {"app": "caller"}}

        refused = [
            ({"walReader": selectors({"role": "audit"})}, "must name the caller namespace"),
            ({"walReader": selectors({name: ""})}, "must name the caller namespace"),
            ({"walReader": selectors({name: "tatarus-system"})}, "must not select the release namespace"),
            (
                {"walReader": selectors({name: "agents", "tier": "audit"}), "client": selectors({name: "agents"})},
                "walReader and client must select distinct namespaces",
            ),
            (
                {"walReader": selectors({name: "edges", "tier": "audit"}), "tokenEntry": selectors({name: "edges"})},
                "walReader and tokenEntry must select distinct namespaces",
            ),
        ]
        for overrides, reason in refused:
            with self.subTest(overrides=overrides):
                self.assertIn(reason, refusal({**armed, **overrides}))

        # Three callers in three namespaces render. Each enters at its own component alone.
        entries = {
            "client": ("gateway", "agents"),
            "tokenEntry": ("tokend", "enrolled-edges"),
            "walReader": ("wal", "receipt-audit"),
        }
        admitted = {
            key: {"namespaceLabels": {name: namespace}, "podLabels": {"tatarusgate.io/caller": key}}
            for key, (_, namespace) in entries.items()
        }
        policies = by_kind(render({**armed, **admitted}), "NetworkPolicy")
        for key, (entry, namespace) in entries.items():
            source = (namespace, admitted[key]["namespaceLabels"], admitted[key]["podLabels"])
            for component in ("gateway", "processor", "connector", "tokend", "revocation", "wal"):
                port = 9443 if component == "processor" else 8443
                self.assertEqual(
                    permits(policies, source, self.pod(component), port),
                    component == entry,
                    f"{key} to {component}",
                )

        # Evaluation mode keeps the rehearsal's single namespace for every caller.
        shared = selectors({name: "tatarus-system"})
        render({"client": shared, "tokenEntry": shared, "walReader": shared})

    def test_wal_replicas_require_distinct_nodes(self) -> None:
        """Pin the placement that the cluster record check requires of a deployment.

        Only a live cluster shows where the replicas run. A chart that stops
        spreading them fails here.
        """
        key, value = cluster_record.REPLICA_LABEL
        replicas = [
            workload["spec"]["template"]
            for workload in self.workloads
            if workload["spec"]["template"]["metadata"]["labels"].get(key) == value
        ]
        self.assertEqual(len(replicas), cluster_record.REPLICAS)
        for replica in replicas:
            affinity = replica["spec"].get("affinity")
            self.assertEqual(
                affinity,
                {
                    "podAntiAffinity": {
                        "requiredDuringSchedulingIgnoredDuringExecution": [
                            {
                                "topologyKey": "kubernetes.io/hostname",
                                "labelSelector": {"matchLabels": self.pod("wal")[2]},
                            }
                        ]
                    }
                },
            )
            term, = affinity["podAntiAffinity"]["requiredDuringSchedulingIgnoredDuringExecution"]
            # The term selects all three replicas, so no two of them share a node.
            for other in replicas:
                self.assertTrue(matches(term["labelSelector"], other["metadata"]["labels"]))

    def test_staged_certificate_refresh_replaces_only_consumer_inputs(self):
        replacements = {"processor": "processor-config-v2", "connector": "connector-config-v2"}
        docs = render({"configMaps": replacements})
        updated = {
            doc["metadata"]["name"]: doc["spec"]["template"]
            for doc in by_kind(docs, "Deployment") + by_kind(docs, "StatefulSet")
        }
        self.assertCountEqual(updated, [doc["metadata"]["name"] for doc in self.workloads])
        for doc in self.workloads:
            name = doc["metadata"]["name"]
            role = name.removeprefix("r1a-")
            expected = copy.deepcopy(doc["spec"]["template"])
            if role in replacements:
                spec = expected["spec"]
                source, = (v for v in spec["volumes"] if v["name"] == "config-source")
                source["configMap"]["name"] = replacements[role]
                consumer, = (c for c in spec["containers"] if c["name"] == role)
                args = consumer["args"]
                self.assertEqual(args[args.index("--working-certificates") + 1],
                                 "/run/tatarus/config/working-certificates.json")
                self.assertNotIn("--refresh-working-certificates", args)
                if role == "connector":
                    self.assertNotIn("--token-service-address", args)
            self.assertEqual(updated[name], expected, name)

    def test_single_image_archive_uses_the_composite_chart_and_exact_manifest(self):
        digest = "sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as root:
            stage = Path(root)
            distribution.package_chart(stage, digest, helm=HELM)
            archive = stage / distribution.HELM_PACKAGE
            values = stage / distribution.VALUES
            self.assertEqual(yaml.safe_load(values.read_text()), {
                "images": {"services": f"registry.invalid/tatarusgate/services@{digest}"}
            })
            rendered = subprocess.check_output(
                [HELM, "template", "r1a", archive, "-f", FIXTURE, "-f", values],
                text=True, timeout=30,
            )
        docs = [doc for doc in yaml.safe_load_all(rendered) if doc]
        workloads = by_kind(docs, "Deployment") + by_kind(docs, "StatefulSet")
        self.assertEqual(len(workloads), 8)
        for workload in workloads:
            spec = workload["spec"]["template"]["spec"]
            for container in spec["initContainers"] + spec["containers"]:
                if container["name"] != "gateway":
                    self.assertEqual(container["image"], f"registry.invalid/tatarusgate/services@{digest}")

    def installation(self, overrides: dict, release: str = "r1a"):
        """Return the manifest and image inventory of a render, its cluster, the values and the render."""
        # image-values.yaml installs the selected platform manifests, distinct
        # from the image indexes in the packaged chart.
        defaults = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
        envoy_index = defaults["images"]["envoy"]
        envoy_child = envoy_index.partition("@")[0] + "@sha256:" + "e" * 64
        opa_index = defaults["images"]["opa"]
        opa_child = opa_index.partition("@")[0] + "@sha256:" + "f" * 64
        overrides = deep_merge({"images": {"envoy": envoy_child, "opa": opa_child}}, overrides)
        documents = render(overrides, release=release)
        values = deep_merge(defaults, deep_merge(yaml.safe_load(FIXTURE.read_text(encoding="utf-8")), overrides))
        inventory = json.dumps({
            "version": build_record.VERSION, "binary_source_commit": "a" * 40, "packaging_source_commit": "a" * 40,
            "files": {f"tatarusgate-{build_record.VERSION}.tgz": {"sha256": "c" * 64},
                      **{f"bin/{name}": {"sha256": "d" * 64} for name in build_record.SERVICES}},
            "oci_image": values["images"]["services"], "envoy_index": envoy_index,
            "opa_index": opa_index, "opa_image": values["images"]["opa"],
            "programs": {name: "d" * 64 for name in build_record.SERVICES},
            "containers": build_record.containers(values["images"]["services"], values["images"]["envoy"]),
            "security_adapter_containers": build_record.adapter_containers(
                values["images"]["services"], values["images"]["opa"]),
        }).encode()
        nodes = {"kind": "List", "items": [{"kind": "Node", "metadata": {"name": "node"}, "spec": {},
                                            "status": {"nodeInfo": {"kubeletVersion": "v1.35.0"}}}]}
        pods = [admitted(workload)
                for workload in by_kind(documents, "Deployment") + by_kind(documents, "StatefulSet")]
        written = deployment_manifest.describe(inventory, values, nodes, release, "tatarus-system")
        return written, inventory, nodes, pods, values, documents

    def deployed(self, overrides: dict, release: str = "r1a",
                 qualification: str = "production") -> tuple[bytes, list[str], list[dict]]:
        """Return the deployment manifest of a render, why its Pods are refused, and the render."""
        written, inventory, nodes, pods, values, documents = self.installation(overrides, release)
        installed = deployment_manifest.check(written, inventory)
        refusals, _ = cluster_record.check_deployment(
            nodes, {"kind": "List", "items": pods}, installed, qualification)
        if values.get("securitySidecars", {}).get("enabled"):
            references = renewal_evidence.effective_references(values, installed.release)
            sources = renewal_evidence.pod_sources(references)
            renewal_evidence.installed_sources({"kind": "List", "items": pods}, installed, sources, values)
            processor = next(pod["spec"] for pod in pods if pod["metadata"]["name"] == f"{release}-processor-0")
            for mount in processor["containers"][0]["volumeMounts"]:
                if mount["name"] == "receipt-ledger-socket":
                    mount["subPath"] = "other"
            with self.assertRaisesRegex(ValueError, "does not mount the reviewed source"):
                renewal_evidence.installed_sources({"kind": "List", "items": pods}, installed, sources, values)
        return written, refusals, documents

    def test_the_cluster_record_accepts_every_value_set_that_changes_a_pod(self) -> None:
        armed = {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False}
        notifier = {"externalDependencies": {"notifier": {
            "namespaceLabels": {"kubernetes.io/metadata.name": "notifier-ns"},
            "podLabels": {"app": "approval-notifier"}, "port": 8443}}}
        desk = deep_merge(notifier, {"tokend": {"approvalDesk": {
            "enabled": True, "allowProcessorIntake": True,
            "ceremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                                "podLabels": {"app": "approval-ingress"}}}}})
        authority = deep_merge(deep_merge(armed, notifier), {
            "grantCounter": {"mode": "dir"},
            "processor": {"writeAuthority": {
                "enabled": True, "port": 9445, "approvalOrigin": "https://approve.example.org",
                "approvalRpId": "approve.example.org",
                "taskGrantSpiffeIds": ["spiffe://tatarus.example/ns/grants/sa/issuer"],
                "writeCeremonySpiffeIds": ["spiffe://tatarus.example/ns/agents/sa/agent"],
                "taskGrantCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"},
                                     "podLabels": {"app": "task-grant-issuer"}},
                "writeCeremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                                         "podLabels": {"app": "agent"}}}},
            "tokend": {"approvalDesk": {
                "enabled": True, "port": 9447, "allowProcessorIntake": True,
                "ceremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                                    "podLabels": {"app": "approval-ingress"}}}},
        })
        encrypted = deep_merge(armed, {"securitySidecars": {
            "enabled": True, "ledgerConfigMap": "ledger-config", "ledgerSecret": "ledger-keys",
            "ledgerDataClaim": "ledger-data", "ledgerHeadClaim": "ledger-head"}})
        claims = {role: f"kept-{role}" for role in build_record.containers("", "") if role != "gateway"}
        cases = {
            "evaluation": {},
            "armed": armed,
            "working certificate refresh": {"refreshWorkingCertificates": True},
            "backend and revocation bootstrap": {
                "bootstrap": {"backend": True, "revocation": True, "notAfter": 4_102_444_800_000}},
            "drill timing": {"revocationDrillTiming": True},
            "delegation check": {"testEnvironmentDelegationCheck": True},
            "publication check": {"testEnvironmentPublicationCheck": True},
            "directory grant counter": {"grantCounter": {"mode": "dir"}},
            "database grant counter": deep_merge(armed, {
                "grantCounter": {"mode": "postgres", "postgresConfig": "grants.json"}}),
            "encrypted ledger": encrypted,
            "revocation capacity plan": {"revocationJournalBudget": "journal.json"},
            "hardware receipt log signer": {"processorWalPkcs11Config": "wal-signer.json"},
            "keyless egress": {"processor": {"keylessEgressBinding": True}},
            "approval desk": desk,
            "write authority": authority,
            "workload API socket": {"spiffeCsi": {"enabled": True}},
            "another socket driver and path": {"spiffeCsi": {
                "enabled": True, "driver": "csi.example.org", "mountPath": "/run/workload"}},
            "existing claims": {"existingClaims": claims},
            "existing ledger claim": deep_merge(armed, {"existingClaims": {"receipt-ledger": "kept-ledger"}}),
            "storage class and tolerations": {
                "storage": {"className": "fast", "size": "4Gi"},
                "wal": {"tolerations": [{"key": "rig", "operator": "Exists"}]}},
            "other resources and pull policy": {
                "resources": {"limits": {"memory": "512Mi", "ephemeral-storage": "1Gi"}},
                "imagePullPolicy": "Always"},
        }
        for label, overrides in cases.items():
            # Only the test-environment profile takes the two read-only checks.
            profile = "test-environment" if label.endswith(" check") else "production"
            with self.subTest(label):
                _, refusals, _ = self.deployed(overrides, qualification=profile)
                self.assertEqual(refusals, [])
        # A node that also holds the Envoy index reports the index for the gateway.
        written, inventory, nodes, pods, _, _ = self.installation({})
        index = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))["images"]["envoy"]
        next(pod for pod in pods if pod["metadata"]["name"].startswith("r1a-gateway-")
             )["status"]["containerStatuses"][0]["imageID"] = index
        self.assertEqual(cluster_record.check_deployment(
            nodes, {"kind": "List", "items": pods}, deployment_manifest.check(written, inventory))[0], [])
        long = "records-gateway-production-eu-central-1-blue-2027-ab"
        self.assertEqual(len(long), 52)
        for label in ("evaluation", "encrypted ledger", "write authority", "backend and revocation bootstrap"):
            with self.subTest(label, release=long):
                _, refusals, _ = self.deployed(cases[label], long)
                self.assertEqual(refusals, [])

    def test_the_cluster_record_accepts_the_documented_approval_pilot(self) -> None:
        armed = {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False}
        # What docs/release-1a-approval-pilot.md sets in the processor's arguments.
        pilot = {"--engineering-approval-pilot": "/var/lib/tatarus/private/pilot",
                 "--listen": "127.0.0.1:9443", "--token-service-address": "127.0.0.1:8443",
                 "--working-certificates": "/var/lib/tatarus/private/pilot/working-certificates.json",
                 "--envoy-client-certificate-chain": "/var/lib/tatarus/private/pilot/sender.crt",
                 "--envoy-client-private-key": "/var/lib/tatarus/private/pilot/sender.key",
                 "--annotation-task": "/var/lib/tatarus/private/task",
                 "--annotation-authority": "/var/lib/tatarus/private/authority",
                 "--approval-origin": "https://approve.example.org", "--approval-rp-id": "approve.example.org"}
        for keyless in (False, True):
            with self.subTest(keyless=keyless):
                written, inventory, nodes, pods, _, _ = self.installation(
                    {**armed, "processor": {"keylessEgressBinding": keyless}})
                args = {pod["metadata"]["name"]: pod["spec"]["containers"][0]["args"] for pod in pods}
                processor = args["r1a-processor-0"]
                self.assertEqual("--keyless-egress-binding" in processor, keyless)
                if keyless:
                    # The pilot holds the sender's key.
                    processor.remove("--keyless-egress-binding")
                for flag, value in pilot.items():
                    if flag in processor:
                        processor[processor.index(flag) + 1] = value
                    else:
                        processor += [flag, value]
                processor.append("--refresh-working-certificates")
                args["r1a-connector-0"] += ["--annotation-task", "/run/tatarus/config/annotation"]
                installed = deployment_manifest.check(written, inventory)
                listed = {"kind": "List", "items": pods}
                self.assertEqual(
                    cluster_record.check_deployment(nodes, listed, installed, "test-environment")[0], [])
                self.assertTrue(cluster_record.check_deployment(nodes, listed, installed, "production")[0])

    def test_the_cluster_record_refuses_what_the_chart_does_not_render(self) -> None:
        def container(spec: dict, name: str) -> dict:
            return next(c for c in spec["initContainers"] + spec["containers"] if c["name"] == name)

        def member(name: str, **members):
            return lambda spec: container(spec, name).update(members)

        def confinement(name: str, **members):
            return lambda spec: container(spec, name)["securityContext"].update(members)

        def pod(**members):
            return lambda spec: spec.update(members)

        def mounted(name: str, source: dict, consumer: str, path: str):
            def edit(spec):
                spec["volumes"].append({"name": name, **source})
                container(spec, consumer)["volumeMounts"].append({"name": name, "mountPath": path})
            return edit

        def replaced(name: str, source: dict):
            def edit(spec):
                spec["volumes"] = [{"name": name, **source} if volume["name"] == name else volume
                                   for volume in spec["volumes"]]
            return edit

        def argument(name: str, change):
            def edit(spec):
                target = container(spec, name)
                target["args"] = change(list(target["args"]))
            return edit

        def value_of(flag: str, value: str):
            return lambda args: args[:args.index(flag) + 1] + [value] + args[args.index(flag) + 2:]

        def single_replica(args):
            del args[args.index("--wal-quorum"):args.index("--wal-quorum") + 2]
            del args[args.index("--wal-replica") + 2:]
            return args

        shell = {"exec": {"command": ["/bin/true"]}, "periodSeconds": 5}
        empty = {"emptyDir": {}}
        processor_cases = {
            # Additions that change what runs.
            "a host directory over the programs": mounted(
                "programs", {"hostPath": {"path": "/opt/programs"}}, "processor", "/usr/local/bin"),
            "a preloaded library": member("processor", env=[{"name": "LD_PRELOAD", "value": "/tmp/lib.so"}]),
            "another variable on the stager": lambda spec: container(spec, "stage-inputs")["env"].append(
                {"name": "TATARUS_EXTRA", "value": "1"}),
            "variables from a ConfigMap": member("processor", envFrom=[{"configMapRef": {"name": "extra"}}]),
            "a start hook": member("processor", lifecycle={"postStart": shell}),
            "a stop hook": member("processor", lifecycle={"preStop": shell}),
            "the host process namespace": pod(hostPID=True),
            "the host IPC namespace": pod(hostIPC=True),
            "a shared process namespace": pod(shareProcessNamespace=True),
            "a privileged container": confinement("processor", privileged=True),
            "a root container": confinement("processor", runAsUser=0),
            "a root Pod": lambda spec: spec["securityContext"].update(runAsUser=0, runAsNonRoot=False),
            "an added capability": confinement("processor", capabilities={"drop": ["ALL"], "add": ["SYS_ADMIN"]}),
            "privilege escalation": confinement("processor", allowPrivilegeEscalation=True),
            "a writable root filesystem": confinement("processor", readOnlyRootFilesystem=False),
            "an unmasked proc": confinement("processor", procMount="Unmasked"),
            "host aliases": pod(hostAliases=[{"ip": "10.0.0.1", "hostnames": ["r1a-revocation"]}]),
            "another resolver": pod(dnsConfig={"nameservers": ["10.0.0.53"]}),
            "another runtime": pod(runtimeClassName="debug"),
            "another service account": pod(serviceAccountName="default", serviceAccount="default"),
            "a mounted service account token": pod(automountServiceAccountToken=True),
            "an extra volume": lambda spec: spec["volumes"].append({"name": "extra", **empty}),
            "an extra volume and mount": mounted("extra", empty, "processor", "/etc"),
            "another mount of a staged source": lambda spec: container(spec, "processor")["volumeMounts"].append(
                {"name": "identity-source", "mountPath": "/run/identity"}),
            "a writable input mount": lambda spec: container(spec, "processor")["volumeMounts"][0].pop("readOnly"),
            "a block device": member("processor", volumeDevices=[{"name": "disk", "devicePath": "/dev/xvda"}]),
            "a device resource": member("processor", resources={"limits": {"example.com/gpu": "1"}}),
            "a working directory": member("processor", workingDir="/tmp"),
            "a terminal": member("processor", stdin=True, tty=True),
            "a host directory for the inputs": replaced("inputs", {"hostPath": {"path": "/srv/inputs"}}),
            "a writable secret": lambda spec: next(
                v for v in spec["volumes"] if v["name"] == "identity-source")["secret"].update(defaultMode=0o666),
            "an optional Secret": lambda spec: next(
                v for v in spec["volumes"] if v["name"] == "identity-source")["secret"].update(optional=True),
            "an optional ConfigMap": lambda spec: next(
                v for v in spec["volumes"] if v["name"] == "config-source")["configMap"].update(optional=True),
            "another termination message file": member("processor", terminationMessagePath="/tmp/message"),
            "no Pod securityContext": lambda spec: spec.pop("securityContext"),
            "a token setting left to the default": lambda spec: spec.pop("automountServiceAccountToken"),
            # Other arguments than the chart's.
            "one log replica and no quorum": argument("processor", single_replica),
            "a replica outside the release": argument("processor", lambda args: args[:-1] + [
                "attacker:8443=spiffe://tatarus.example/ns/audit/sa/wal-2"]),
            "a second Envoy identity": argument("processor", lambda args: args + [
                "--envoy", "spiffe://tatarus.example/ns/gateway/sa/other"]),
            "another issuer": argument("processor", value_of("--issuer", "https://tokens.example.net")),
            # Probes and state.
            "no readiness probe": lambda spec: container(spec, "processor").pop("readinessProbe"),
            "a readiness probe that always passes": member("processor", readinessProbe=shell),
            "a liveness probe": member("processor", livenessProbe=shell),
            "a startup probe": member("processor", startupProbe=shell),
            "state that a restart empties": replaced("state", empty),
            "another state claim": replaced("state", {"persistentVolumeClaim": {"claimName": "state-other"}}),
        }
        other_cases = {
            "gateway": {
                "a second configuration": argument("gateway", lambda args: args + [
                    "--config-yaml", "admin: {address: {socket_address: {port_value: 9901}}}"]),
                "another configuration file": argument("gateway", value_of("-c", "/run/tatarus/envoy.yaml")),
                "another bootstrap ConfigMap": replaced("envoy-config", {"configMap": {"name": "other"}}),
                "no readiness probe": lambda spec: container(spec, "gateway").pop("readinessProbe"),
                "an admin port": lambda spec: container(spec, "gateway")["ports"].append(
                    {"name": "admin", "containerPort": 9901, "hostPort": 9901}),
            },
            "connector": {
                "a backend bootstrap": argument("backend", lambda args: args + [
                    "--bootstrap-seed", "/seed/records.json", "--bootstrap-not-after", "4102444800000"]),
                "a readiness probe that always passes": member("backend", readinessProbe=shell),
                "state that a restart empties": replaced("state", empty),
            },
            "revocation": {
                "a journal bootstrap": argument("stage-inputs", lambda args: args + [
                    "--bootstrap-journal", "/var/lib/tatarus/private/journal",
                    "--bootstrap-not-after", "4102444800000"]),
                "a hook on the stager": member("stage-inputs", lifecycle={"preStop": shell}),
            },
            "tokend": {
                "a variable": member("tokend", env=[{"name": "SSLKEYLOGFILE", "value": "/tmp/keys"}]),
                "state that a restart empties": replaced("state", empty),
            },
            "wal-0": {"state that a restart empties": replaced("state", empty)},
        }
        armed = {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False}
        for overrides, cases in (
            ({}, {"processor": processor_cases, **other_cases}),
            (armed, {"processor": {
                "receipts that a restart empties": replaced("receipt-ledger-state", empty),
                "another policy directory": replaced("opa-policy-source", {"hostPath": {"path": "/srv/policy"}}),
                "no ledger readiness": lambda spec: container(spec, "receipt-ledger").pop("readinessProbe"),
                "a variable on OPA": member("opa", env=[{"name": "HTTP_PROXY", "value": "http://proxy:3128"}]),
            }}),
        ):
            written, inventory, nodes, pods, _, _ = self.installation(overrides)
            installed = deployment_manifest.check(written, inventory)
            self.assertEqual(cluster_record.check_deployment(
                nodes, {"kind": "List", "items": pods}, installed)[0], [])
            for workload, edits in cases.items():
                for label, edit in edits.items():
                    with self.subTest(label, workload=workload):
                        changed = copy.deepcopy(pods)
                        target = next(p for p in changed if p["metadata"]["name"].startswith(f"r1a-{workload}-"))
                        edit(target["spec"])
                        refusals, _ = cluster_record.check_deployment(
                            nodes, {"kind": "List", "items": changed}, installed)
                        self.assertTrue([reason for reason in refusals if workload in reason], refusals)
        # Each of these annotations replaces a confinement that the securityContext sets.
        written, inventory, nodes, pods, _, _ = self.installation({})
        installed = deployment_manifest.check(written, inventory)
        for key in ("container.apparmor.security.beta.kubernetes.io/processor",
                    "container.seccomp.security.alpha.kubernetes.io/processor",
                    "seccomp.security.alpha.kubernetes.io/pod"):
            with self.subTest(annotation=key):
                changed = copy.deepcopy(pods)
                target = next(p for p in changed if p["metadata"]["name"] == "r1a-processor-0")
                target["metadata"]["annotations"][key] = "unconfined"
                self.assertEqual(
                    cluster_record.check_deployment(nodes, {"kind": "List", "items": changed}, installed)[0],
                    ["processor differs from the chart's Pod in annotations"])

    def test_the_build_record_lists_every_container_of_the_chart(self) -> None:
        manifests = set()
        for overrides in ({}, {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False},
                          {"refreshWorkingCertificates": True}, {"revocationDrillTiming": True}):
            with self.subTest(overrides=overrides):
                written, refusals, _ = self.deployed(overrides)
                self.assertEqual(refusals, [])
                manifests.add(written)
        self.assertEqual(len(manifests), 4)

    def test_armed_encrypted_ledger_matches_the_build_and_renewal_mounts(self):
        _, refusals, _ = self.deployed({
            "securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False,
            "revocationJournalBudget": "journal.json",
            "securitySidecars": {"enabled": True, "ledgerConfigMap": "ledger-config",
                                 "ledgerSecret": "ledger-keys", "ledgerDataClaim": "ledger-data",
                                 "ledgerHeadClaim": "ledger-head"}})
        self.assertEqual(refusals, [])

    def test_armed_security_adapters_isolate_opa_and_receipt_ledger_sidecars(self) -> None:
        armed = {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False}
        _, refusals, docs = self.deployed(armed)
        self.assertEqual(refusals, [])
        processor = next(
            d for d in by_kind(docs, "StatefulSet") if d["metadata"]["name"] == "r1a-processor"
        )
        pod = processor["spec"]["template"]["spec"]
        self.assertEqual(pod["securityContext"]["runAsUser"], 10011)
        self.assertEqual(pod["securityContext"]["runAsGroup"], 12001)
        self.assertEqual(pod["securityContext"]["fsGroup"], 12001)

        inits = {c["name"]: c for c in pod["initContainers"]}
        self.assertEqual(set(inits), {"stage-inputs", "stage-opa", "stage-receipt-ledger"})
        self.assertEqual(inits["stage-opa"]["securityContext"]["runAsUser"], 10018)
        self.assertEqual({m["name"] for m in inits["stage-opa"]["volumeMounts"]}, {"opa-socket"})
        self.assertEqual(inits["stage-receipt-ledger"]["securityContext"]["runAsUser"], 10019)
        self.assertEqual(
            {m["name"] for m in inits["stage-receipt-ledger"]["volumeMounts"]},
            {"config-source", "receipt-ledger-config", "receipt-ledger-socket", "receipt-ledger-state"},
        )
        # Neither sidecar initContainer touches processor identity or Envoy client Secrets.
        for name in ("stage-opa", "stage-receipt-ledger"):
            mounts = {m["name"] for m in inits[name]["volumeMounts"]}
            self.assertTrue(mounts.isdisjoint({"identity-source", "envoy-client-source", "inputs", "state"}))

        containers = {c["name"]: c for c in pod["containers"]}
        self.assertEqual(set(containers), {"processor", "opa", "receipt-ledger"})
        proc_mounts = {m["name"]: m for m in containers["processor"]["volumeMounts"]}
        self.assertTrue(proc_mounts["opa-socket"]["readOnly"])
        self.assertTrue(proc_mounts["receipt-ledger-socket"]["readOnly"])
        self.assertNotIn("receipt-ledger-state", proc_mounts)
        self.assertNotIn("opa-policy-source", proc_mounts)

        opa = containers["opa"]
        self.assertEqual(opa["securityContext"]["runAsUser"], 10018)
        self.assertEqual(opa["command"], ["/opa"])
        self.assertIn("--addr=unix:///run/opa/private/opa.sock", opa["args"])
        self.assertIn("--unix-socket-perm=660", opa["args"])
        self.assertIn("--skip-version-check", opa["args"])
        self.assertEqual({m["name"] for m in opa["volumeMounts"]}, {"opa-socket", "opa-policy-source"})
        self.assertTrue(next(m for m in opa["volumeMounts"] if m["name"] == "opa-policy-source")["readOnly"])

        ledger = containers["receipt-ledger"]
        self.assertEqual(ledger["securityContext"]["runAsUser"], 10019)
        self.assertEqual(ledger["command"], ["/usr/local/bin/tatarusctl"])
        self.assertEqual(ledger["args"][:2], ["receipt-ledger", "serve"])
        self.assertIn("10011", ledger["args"])
        self.assertIn("12001", ledger["args"])
        self.assertEqual(
            {m["name"] for m in ledger["volumeMounts"]},
            {"receipt-ledger-config", "receipt-ledger-socket", "receipt-ledger-state"},
        )
        self.assertEqual(
            ledger["readinessProbe"]["exec"]["command"],
            ["/usr/local/bin/tatarusctl", "check-socket", "--path", "/run/receipt-ledger/private/ledger.sock"],
        )

        pvc_names = {pvc["metadata"]["name"] for pvc in processor["spec"]["volumeClaimTemplates"]}
        self.assertEqual(pvc_names, {"state", "receipt-ledger-state"})

        # Backend container enforces QL-15 arrival attribution by default in the chart.
        connector = next(
            d for d in by_kind(docs, "StatefulSet") if d["metadata"]["name"] == "r1a-connector"
        )
        backend = next(c for c in connector["spec"]["template"]["spec"]["containers"] if c["name"] == "backend")
        self.assertIn("--require-attribution", backend["args"])

        # Anti-adoption and ConfigMap distinctness fail closed for armed sidecars.
        render({**armed, "opaPolicyConfigMap": "r1a-processor-config"}, success=False)
        render({**armed, "existingClaims": {"receipt-ledger": "state-r1a-processor-0"}}, success=False)
        render({**armed, "existingClaims": {"processor": "receipt-ledger-state-r1a-processor-0"}}, success=False)

    def test_a_renewal_keeps_the_deployment_manifest(self) -> None:
        roles = build_record.containers("", "").keys()
        renewal = {
            "identitySecrets": {role: f"{role}-identity-v2" for role in roles},
            "configMaps": {role: f"{role}-config-v2" for role in roles - {"gateway"}},
            "backendCredentialSecret": "backend-credential-v2", "backendSeedConfigMap": "backend-seed-v2",
            "opaPolicyConfigMap": "opa-policy-v2",
            "tokenKeyStoreSecret": "token-keys-v2", "envoyClientSecret": "envoy-client-v2", "inputRevision": "2",
            "tokend.approvalDesk.codeMasterSecret": "approval-code-master-v2",
            "approvalVerifier.identitySecret": "verifier-identity-v2", "approvalVerifier.originSecret": "origin-v2",
            "reconciler.identitySecret": "reconciler-identity-v2", "reconciler.configMap": "reconciler-config-v2",
            "reconciler.checkpointKeySecret": "checkpoint-key-v2",
            "securitySidecars.ledgerConfigMap": "ledger-config-v2",
            "securitySidecars.ledgerSecret": "ledger-keys-v2",
        }
        before, _, documents = self.deployed({})
        for path, value in renewal.items():
            with self.subTest(path):
                overrides = value
                for name in reversed(path.split(".")):
                    overrides = {name: overrides}
                after, refusals, renewed = self.deployed(overrides)
                self.assertEqual((after, refusals), (before, []))
                # Mounted only while the backend is bootstrapped, armed, or in a workload that is off here.
                if path not in ("backendSeedConfigMap", "opaPolicyConfigMap") and "." not in path:
                    self.assertNotEqual(renewed, documents)

        # A new chart value that names a Secret or a ConfigMap has to be left out as well.
        schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))

        def paths(item: dict, parent: str = ""):
            """Every value the chart takes, by the dotted path that Helm uses for it."""
            if "$ref" in item:
                item = schema["definitions"][item["$ref"].rpartition("/")[2]]
            for name, value in item.get("properties", {}).items():
                yield parent + name
                yield from paths(value, f"{parent}{name}.")

        names = {path for path in paths(schema) if re.search("secret|configmap", path.rpartition(".")[2], re.IGNORECASE)}
        self.assertEqual(names | {"inputRevision"}, deployment_manifest.RENEWED)
        self.assertEqual(renewal.keys(), deployment_manifest.RENEWED)

    def test_bootstrap_not_after_renders_exact_unix_ms_when_enabled(self) -> None:
        docs = render(
            {
                "bootstrap": {
                    "backend": True,
                    "revocation": True,
                    "notAfter": 1800000000000,
                }
            }
        )
        stateful = {d["metadata"]["name"]: d for d in by_kind(docs, "StatefulSet")}
        rev_args = stateful["r1a-revocation"]["spec"]["template"]["spec"]["initContainers"][0]["args"]
        self.assertIn("--bootstrap-journal", rev_args)
        self.assertIn("--bootstrap-not-after", rev_args)
        self.assertIn("1800000000000", rev_args)
        backend_args = next(
            c["args"]
            for c in stateful["r1a-connector"]["spec"]["template"]["spec"]["containers"]
            if c["name"] == "backend"
        )
        self.assertIn("--bootstrap-seed", backend_args)
        self.assertIn("--bootstrap-not-after", backend_args)
        self.assertIn("1800000000000", backend_args)

    def test_values_refuse_downgrades_and_misconfigurations(self) -> None:
        invalid = [
            {"images": {"services": "ghcr.io/aisecnomad/tatarusgate:latest"}},
            {"trustRootsSha256": "0" * 64},
            {"walAccess": {"sha256": "0" * 64}},
            {"walAccess": {"version": 0}},
            {"evaluationAdapters": False, "securityAdaptersConfig": ""},
            {"evaluationAdapters": True, "securityAdaptersConfig": "adapters.json"},
            {"securityAdaptersConfig": "../escape.json"},
            {"identities": {"envoyClient": "spiffe://tatarus.example/ns/gateway/sa/processor"}},
            {"identities": {"agent": "spiffe://other.example/ns/agents/sa/agent"}},
            {"client": {"namespaceLabels": {"role": "agents"}, "podLabels": {}}},
            {"bootstrap": {"backend": True, "revocation": False, "notAfter": None}},
            {"bootstrap": {"backend": False, "revocation": True, "notAfter": None}},
            {"bootstrap": {"backend": True, "revocation": False, "notAfter": 0}},
            {"unknownTopLevelKey": True},
            # In a template the string "false" is true.
            {"refreshWorkingCertificates": "false"},
            {"refreshWorkingCertificates": None},
        ]
        for bad in invalid:
            with self.subTest(bad=bad):
                render(bad, success=False)

    def test_processor_hardware_key_replaces_the_file_option(self) -> None:
        expected = copy.deepcopy(self.documents)
        server = next(doc for doc in by_kind(expected, "StatefulSet") if doc["metadata"]["name"] == "r1a-processor")
        args = server["spec"]["template"]["spec"]["containers"][0]["args"]
        key = args.index("--node-key")
        self.assertEqual(args[key + 1], "/run/tatarus/identity/node.key")
        args[key:key + 2] = ["--node-pkcs11", "/run/tatarus/config/wal.json"]
        self.assertEqual(render({"processorWalPkcs11Config": "wal.json"}), expected)
        for invalid in ("../config.json", "/file", "a/b", ".private", "a" * 254):
            render({"processorWalPkcs11Config": invalid}, success=False)
            refusal({"processorWalPkcs11Config": invalid}, "--skip-schema-validation")

    def test_revocation_timing_only_changes_the_evaluation_authority_command(self) -> None:
        expected = copy.deepcopy(self.documents)
        authority = next(doc for doc in by_kind(expected, "StatefulSet")
                         if doc["metadata"]["name"] == "r1a-revocation")
        container = authority["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(container["command"], ["/usr/local/bin/tatarusctl"])
        self.assertEqual(container["args"][0], "serve")
        self.assertNotIn("--drill-timing", container["args"])
        container["args"].append("--drill-timing")
        self.assertEqual(render({"revocationDrillTiming": True}), expected)

    def test_timing_requires_explicit_evaluation_and_cannot_enable_writes(self) -> None:
        armed = {"evaluationAdapters": False, "securityAdaptersConfig": "security-adapters.json"}
        render(armed)
        render({**armed, "revocationDrillTiming": True}, success=False)
        render({"revocationDrillTiming": "false"}, success=False)
        for values in ({}, armed):
            with self.subTest(values=values):
                render({**values, "testEnvironmentWrite": {"enabled": True}}, success=False)

    def test_local_grant_counter_gets_a_private_persistent_directory(self) -> None:
        docs = render({"grantCounter": {"mode": "dir"}})
        processor = next(doc for doc in docs if doc["kind"] == "StatefulSet"
                         and doc["metadata"]["name"] == "r1a-processor")
        pod = processor["spec"]["template"]["spec"]
        args = pod["containers"][0]["args"]
        directory = args[args.index("--grant-counter-dir") + 1]
        self.assertEqual(directory, "/var/lib/tatarus/private/grant-counters")
        init = pod["initContainers"][0]
        self.assertIn("0700:" + directory, init["args"])
        self.assertIn({"name": "state", "mountPath": "/var/lib/tatarus"}, init["volumeMounts"])

    def test_opt_in_write_path_reconciler_and_external_dependencies_preserve_lockdown(self) -> None:
        digest = "ghcr.io/aisecnomad/tatarus-approval-verifier@sha256:" + "a" * 64
        overrides = {
            "evaluationAdapters": False,
            "securityAdaptersConfig": "security-adapters.json",
            "grantCounter": {"mode": "postgres", "postgresConfig": "grant-counter-pg.json"},
            "approvalVerifier": {
                "enabled": True,
                "image": digest,
                "spiffeId": "spiffe://tatarus.example/ns/approvals/sa/verifier",
                "origin": "https://approve.example.org",
                "deskService": "tickets",
                "deskSpiffeId": "spiffe://tatarus.example/ns/desk/sa/tickets",
                "ingress": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                    "podLabels": {"app.kubernetes.io/name": "approval-ingress"},
                },
            },
            "reconciler": {
                "enabled": True,
                "schedule": "*/10 * * * *",
                "spiffeId": "spiffe://tatarus.example/ns/audit/sa/reconciler",
                "witnessClaim": "reconciler-witness",
                "checkpointStoreClaim": "reconciler-checkpoints",
                "outputClaim": "reconciler-output",
                "receiptStreamClaim": "reconciler-receipts",
            },
            "externalDependencies": {
                "approvalDesk": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "desk"},
                    "podLabels": {"app": "tickets"},
                    "port": 9443,
                },
                "openfga": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "openfga-ns"},
                    "podLabels": {"app.kubernetes.io/name": "openfga"},
                    "port": 8080,
                },
                "postgres": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "postgres-ns"},
                    "podLabels": {"app.kubernetes.io/name": "postgres"},
                    "port": 5432,
                    "allowProcessor": True,
                },
                "vault": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "vault-ns"},
                    "podLabels": {"app.kubernetes.io/name": "vault"},
                    "port": 8200,
                },
            },
        }
        docs = render(overrides)
        by_kind: dict[tuple[str, str], dict] = {
            (doc["kind"], doc["metadata"]["name"]): doc for doc in docs
        }
        # A qualified deployment keeps these two parts off, so the build record leaves their containers out.
        listed = {(workload, name) for workload, images in build_record.containers("", "").items() for name in images}
        listed |= {("processor", name) for name in build_record.adapter_containers("", "")}
        rendered = set()
        for (kind, name), doc in by_kind.items():
            if kind in ("Deployment", "StatefulSet", "CronJob"):
                spec = doc["spec"]["jobTemplate"]["spec"] if kind == "CronJob" else doc["spec"]
                rendered |= {(name.removeprefix("r1a-"), container["name"])
                             for group in ("initContainers", "containers")
                             for container in spec["template"]["spec"].get(group, [])}
        self.assertEqual(rendered - listed, {
            ("approval-verifier", "stage-approval-verifier"), ("approval-verifier", "approval-verifier"),
            ("reconciler", "stage-reconciler"), ("reconciler", "reconciler"),
        })
        self.assertEqual(listed - rendered, set())
        # Processor receives --grant-counter-postgres flag.
        processor = by_kind[("StatefulSet", "r1a-processor")]
        proc_args = processor["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertIn("--grant-counter-postgres", proc_args)
        self.assertIn("/run/tatarus/config/grant-counter-pg.json", proc_args)

        # Approval verifier StatefulSet + Service + NetworkPolicy rendered with full lockdown.
        av = by_kind[("StatefulSet", "r1a-approval-verifier")]
        av_pod = av["spec"]["template"]["spec"]
        self.assertFalse(av_pod["automountServiceAccountToken"])
        self.assertFalse(av_pod["enableServiceLinks"])
        self.assertEqual(av_pod["securityContext"]["runAsUser"], 10016)
        self.assertIn(("Service", "r1a-approval-verifier"), by_kind)
        self.assertIn(("NetworkPolicy", "r1a-approval-verifier-traffic"), by_kind)

        args = av_pod["containers"][0]["args"]
        for option, value in {
            "--origin": "https://approve.example.org",
            "--origin-certificate-chain": "/run/tatarus/origin/tls.crt",
            "--origin-private-key": "/run/tatarus/origin/tls.key",
            "--expected-identity": overrides["approvalVerifier"]["spiffeId"],
            "--trust-domain": "tatarus.example",
            "--desk-address": "tickets.desk.svc:9443",
            "--desk-spiffe-id": overrides["approvalVerifier"]["deskSpiffeId"],
        }.items():
            self.assertEqual(args[args.index(option) + 1], value)
        self.assertIn("/source/origin:/work/origin", av_pod["initContainers"][0]["args"])
        secrets = {v["secret"]["secretName"] for v in av_pod["volumes"] if "secret" in v}
        self.assertEqual(secrets, {"r1a-approval-verifier-identity", "r1a-approval-verifier-origin"})
        egress = by_kind[("NetworkPolicy", "r1a-approval-verifier-traffic")]["spec"]["egress"]
        self.assertEqual(len(egress), 2)
        self.assertEqual(egress[1]["to"][0]["podSelector"]["matchLabels"], {"app": "tickets"})
        self.assertEqual(egress[1]["ports"], [{"protocol": "TCP", "port": 9443}])

        # Reconciler CronJob runs distroless tatarusctl reconcile-wal --auto-chain with UID 10017.
        cron = by_kind[("CronJob", "r1a-reconciler")]
        self.assertEqual(cron["spec"]["concurrencyPolicy"], "Forbid")
        rec_pod = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]
        self.assertFalse(rec_pod["automountServiceAccountToken"])
        self.assertEqual(rec_pod["securityContext"]["runAsUser"], 10017)
        rec_args = rec_pod["containers"][0]["args"]
        self.assertIn("reconcile-wal", rec_args)
        self.assertEqual(rec_args[rec_args.index("--expected-identity") + 1],
                         overrides["reconciler"]["spiffeId"])
        self.assertIn("--auto-chain", rec_args)
        self.assertIn("--checkpoint-store", rec_args)
        init = rec_pod["initContainers"][0]
        for volume, directory in (("witness-state", "witness"), ("checkpoint-store", "checkpoints"),
                                  ("scan-output", "output")):
            self.assertIn("0700:/state/" + directory + "/private", init["args"])
            self.assertIn({"name": volume, "mountPath": "/state/" + directory}, init["volumeMounts"])
            self.assertIn(
                {"name": volume, "mountPath": "/var/lib/tatarus/" + directory, "subPath": "private"},
                rec_pod["containers"][0]["volumeMounts"],
            )

        # Every NetworkPolicy preserves policyTypes=[Ingress,Egress] and zero ipBlock.
        for doc in docs:
            if doc["kind"] == "NetworkPolicy":
                self.assertEqual(doc["spec"]["policyTypes"], ["Ingress", "Egress"])
                self.assertNotIn("ipBlock", str(doc["spec"]))

        # WAL NetworkPolicy admits reconciler ingress; tokend has no Desk API.
        wal_np = by_kind[("NetworkPolicy", "r1a-wal-traffic")]
        wal_sources = [
            peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"]
            for rule in wal_np["spec"]["ingress"]
            for peer in rule["from"]
            if "podSelector" in peer
        ]
        self.assertIn("reconciler", wal_sources)
        tokend_np = by_kind[("NetworkPolicy", "r1a-tokend-traffic")]
        tokend_sources = [
            peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"]
            for rule in tokend_np["spec"]["ingress"]
            for peer in rule["from"]
            if "podSelector" in peer
        ]
        self.assertNotIn("approval-verifier", tokend_sources)

        # Adversarial negative cases must fail closed.
        bad_opt_ins = [
            {**overrides, "walReader": {
                "namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                "podLabels": {"app": "auditor"},
            }},
            *[{**overrides, "approvalVerifier": {**overrides["approvalVerifier"], field: value}}
              for field, value in (
                  ("origin", ""), ("origin", "https://bad.example/path"),
                  ("originSecret", "r1a-approval-verifier-identity"),
                  ("deskSpiffeId", overrides["approvalVerifier"]["spiffeId"]), ("deskService", ""),
              )],
            {"approvalVerifier": overrides["approvalVerifier"]},
            {"grantCounter": {"mode": "postgres", "postgresConfig": ""}},
            {"grantCounter": {"mode": "postgres", "postgresConfig": "../bad.json"}},
            {
                "approvalVerifier": {
                    "enabled": True,
                    "image": "ghcr.io/aisecnomad/tatarus-approval-verifier:latest",
                    "spiffeId": "spiffe://tatarus.example/ns/approvals/sa/verifier",
                }
            },
            {
                "approvalVerifier": {
                    "enabled": True,
                    "image": digest,
                    "spiffeId": "spiffe://tatarus.example/ns/gateway/sa/processor",
                }
            },
            {
                "reconciler": {
                    "enabled": True,
                    "spiffeId": "spiffe://tatarus.example/ns/audit/sa/reconciler",
                    "witnessClaim": "state-r1a-wal-0-0",
                    "checkpointStoreClaim": "c2",
                    "outputClaim": "c3",
                    "receiptStreamClaim": "c4",
                }
            },
            {
                "reconciler": {
                    "enabled": True,
                    "spiffeId": "spiffe://tatarus.example/ns/audit/sa/reconciler",
                    "witnessClaim": "shared-claim",
                    "checkpointStoreClaim": "shared-claim",
                    "outputClaim": "c3",
                    "receiptStreamClaim": "c4",
                }
            },
            {
                "evaluationAdapters": False,
                "securityAdaptersConfig": "security-adapters.json",
                "externalDependencies": {
                    "openfga": {
                        "namespaceLabels": {"role": "openfga"},
                        "podLabels": {"app": "openfga"},
                        "port": 8080,
                    }
                },
            },
        ]
        for bad in bad_opt_ins:
            with self.subTest(bad=bad):
                render(bad, success=False)

    def test_tokend_requires_the_desk_to_be_disabled_by_default(self) -> None:
        pod = next(workload["spec"]["template"]["spec"] for workload in self.statefulsets
                   if workload["metadata"]["name"] == "r1a-tokend")
        token = pod["containers"][0]
        self.assertEqual(token["args"], ["serve", "--config", "/run/tatarus/config/tokend.json",
                                          "--expected-token-port", "8443"])
        self.assertEqual(token["ports"], [{"name": "tls", "containerPort": 8443, "protocol": "TCP"}])
        self.assertEqual(token["readinessProbe"]["tcpSocket"]["port"], "tls")
        self.assertNotIn("startupProbe", token)
        self.assertNotIn("approval-code-master", json.dumps(pod))

    def test_tokend_hosted_approval_desk_and_verifier_opt_in_boundaries(self) -> None:
        digest = "ghcr.io/aisecnomad/tatarus-approval-verifier@sha256:" + "b" * 64
        base = {
            "evaluationAdapters": False,
            "securityAdaptersConfig": "security-adapters.json",
            "tokend": {
                "approvalDesk": {
                    "enabled": True,
                    "port": 8444,
                    "intakeCallers": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "intake-ns"},
                        "podLabels": {"app": "intake-gateway"},
                    },
                }
            },
            "approvalVerifier": {
                "enabled": True,
                "image": digest,
                "spiffeId": "spiffe://tatarus.example/ns/approvals/sa/verifier",
                "origin": "https://approve.example.org",
                "useTokendDesk": True,
                "ingress": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                    "podLabels": {"app.kubernetes.io/name": "approval-ingress"},
                },
            },
            "externalDependencies": {
                "notifier": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "notifier-ns"},
                    "podLabels": {"app": "approval-notifier"},
                    "port": 8443,
                }
            },
        }
        docs = render(base)
        by_key: dict[tuple[str, str], dict] = {
            (doc["kind"], doc["metadata"]["name"]): doc for doc in docs
        }
        policies = by_kind(docs, "NetworkPolicy")

        # tokend Service exposes both tls (8443) and desk (8444).
        tokend_svc = by_key[("Service", "r1a-tokend")]
        self.assertEqual(
            {(p["name"], p["port"], p["targetPort"]) for p in tokend_svc["spec"]["ports"]},
            {("tls", 8443, "tls"), ("desk", 8444, "desk")},
        )

        # tokend StatefulSet stages approval code-master Secret (0400, single key) and exposes desk port.
        tokend_pod = by_key[("StatefulSet", "r1a-tokend")]["spec"]["template"]["spec"]
        stage_init = tokend_pod["initContainers"][0]
        self.assertIn(
            "/source/approval-code-master/code-master.key:/work/approval/code-master.key",
            stage_init["args"],
        )
        self.assertIn(
            {"name": "approval-code-master-source", "mountPath": "/source/approval-code-master", "readOnly": True},
            stage_init["volumeMounts"],
        )
        tokend_container = tokend_pod["containers"][0]
        self.assertEqual(tokend_container["args"][-4:], ["--expected-token-port", "8443",
                                                          "--expected-desk-port", "8444"])
        self.assertEqual(tokend_container["startupProbe"]["tcpSocket"]["port"], "desk")
        self.assertEqual(tokend_container["readinessProbe"]["tcpSocket"]["port"], "tls")
        self.assertNotIn("approval-code-master-source", json.dumps(tokend_container))
        self.assertEqual(
            {(p["name"], p["containerPort"]) for p in tokend_container["ports"]},
            {("tls", 8443), ("desk", 8444)},
        )
        code_master_vol = next(
            v for v in tokend_pod["volumes"] if v["name"] == "approval-code-master-source"
        )
        self.assertEqual(code_master_vol["secret"]["secretName"], "r1a-tokend-approval-code-master")
        self.assertEqual(code_master_vol["secret"]["defaultMode"], 0o400)
        self.assertEqual(
            code_master_vol["secret"]["items"],
            [{"key": "code-master.key", "path": "code-master.key"}],
        )

        # approval-verifier targets tokend:8444 with tokenService SPIFFE ID.
        av_args = by_key[("StatefulSet", "r1a-approval-verifier")]["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(av_args[av_args.index("--desk-address") + 1], "r1a-tokend:8444")
        self.assertEqual(
            av_args[av_args.index("--desk-spiffe-id") + 1],
            "spiffe://tatarus.example/ns/identity/sa/token-service",
        )

        # Strict port-level NetworkPolicy separation: verifier and external intake may ONLY hit 8444, never 8443.
        intake_caller = ("intake-ns", {"kubernetes.io/metadata.name": "intake-ns"}, {"app": "intake-gateway"})
        notifier = ("notifier-ns", {"kubernetes.io/metadata.name": "notifier-ns"}, {"app": "approval-notifier"})
        self.assertTrue(permits(policies, self.pod("approval-verifier"), self.pod("tokend"), 8444))
        self.assertFalse(permits(policies, self.pod("approval-verifier"), self.pod("tokend"), 8443))
        self.assertTrue(permits(policies, intake_caller, self.pod("tokend"), 8444))
        self.assertFalse(permits(policies, intake_caller, self.pod("tokend"), 8443))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("tokend"), 8443))
        self.assertFalse(permits(policies, self.pod("processor"), self.pod("tokend"), 8444))
        self.assertTrue(permits(policies, self.pod("tokend"), notifier, 8443))
        for denied_src in ("gateway", "connector", "revocation", "wal"):
            self.assertFalse(
                permits(policies, self.pod(denied_src), self.pod("tokend"), 8444),
                f"{denied_src} must not reach tokend desk port 8444",
            )
            self.assertFalse(
                permits(policies, self.pod(denied_src), notifier, 8443),
                f"{denied_src} must not reach approval notifier",
            )
        self.assertFalse(permits(policies, self.pod("approval-verifier"), notifier, 8443))
        self.assertFalse(permits(policies, self.pod("processor"), notifier, 8443))
        self.assertFalse(permits(policies, self.pod("tokend"), notifier, 9443))

        explicit = deep_merge(base, {"tokend": {"approvalDesk": {"allowProcessorIntake": True}}})
        opt_in = by_kind(render(explicit), "NetworkPolicy")
        self.assertTrue(permits(opt_in, self.pod("processor"), self.pod("tokend"), 8444))
        self.assertFalse(permits(opt_in, self.pod("approval-verifier"), self.pod("tokend"), 8443))

        for policy in policies:
            self.assertEqual(set(policy["spec"]["policyTypes"]), {"Ingress", "Egress"})
            self.assertNotIn("ipBlock", str(policy["spec"]))
            for rule in policy["spec"].get("ingress", []):
                self.assertTrue(rule.get("from"))
                for peer in rule["from"]:
                    self.assertTrue(peer.get("podSelector", {}).get("matchLabels"))

        # Explicit allowProcessorIntake=false blocks processor egress/ingress on the desk port,
        # while supporting external ceremonyCallers on a custom port and custom Secret name.
        ext_ceremony_cfg = {
            "evaluationAdapters": False,
            "securityAdaptersConfig": "security-adapters.json",
            "tokend": {
                "approvalDesk": {
                    "enabled": True,
                    "port": 9444,
                    "codeMasterSecret": "custom-approval-code-master",
                    "allowProcessorIntake": False,
                    "intakeCallers": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "intake-ns"},
                        "podLabels": {"app": "intake-gateway"},
                    },
                    "ceremonyCallers": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "ceremony-ns"},
                        "podLabels": {"app": "external-verifier"},
                    },
                }
            },
            "externalDependencies": base["externalDependencies"],
        }
        ext_docs = render(ext_ceremony_cfg)
        ext_policies = by_kind(ext_docs, "NetworkPolicy")
        ext_tokend = next(
            d for d in ext_docs if d["kind"] == "StatefulSet" and d["metadata"]["name"] == "r1a-tokend"
        )
        ext_vol = next(
            v for v in ext_tokend["spec"]["template"]["spec"]["volumes"]
            if v["name"] == "approval-code-master-source"
        )
        self.assertEqual(ext_vol["secret"]["secretName"], "custom-approval-code-master")
        ext_args = ext_tokend["spec"]["template"]["spec"]["containers"][0]["args"]
        self.assertEqual(ext_args[-2:], ["--expected-desk-port", "9444"])
        ceremony_caller = ("ceremony-ns", {"kubernetes.io/metadata.name": "ceremony-ns"}, {"app": "external-verifier"})
        self.assertTrue(permits(ext_policies, self.pod("processor"), self.pod("tokend"), 8443))
        self.assertFalse(permits(ext_policies, self.pod("processor"), self.pod("tokend"), 9444))
        self.assertTrue(permits(ext_policies, intake_caller, self.pod("tokend"), 9444))
        self.assertFalse(permits(ext_policies, intake_caller, self.pod("tokend"), 8443))
        self.assertTrue(permits(ext_policies, ceremony_caller, self.pod("tokend"), 9444))
        self.assertFalse(permits(ext_policies, ceremony_caller, self.pod("tokend"), 8443))

        # Pod labels can overlap within a namespace, even with different selectors.
        entry = {"namespaceLabels": {"kubernetes.io/metadata.name": "token-entry"},
                 "podLabels": {"role": "edge"}}
        restricted = by_kind(render(deep_merge(ext_ceremony_cfg, {"tokenEntry": entry})), "NetworkPolicy")
        edge = ("token-entry", entry["namespaceLabels"], {"role": "edge", "app": "external-verifier"})
        self.assertTrue(permits(restricted, edge, self.pod("tokend"), 8443))
        self.assertFalse(permits(restricted, edge, self.pod("tokend"), 9444))
        for namespace in ("intake-ns", "ceremony-ns"):
            for access in ("tokenEntry", "walReader"):
                with self.subTest(namespace=namespace, access=access):
                    render(deep_merge(ext_ceremony_cfg, {
                        access: {**entry, "namespaceLabels": {"kubernetes.io/metadata.name": namespace}},
                    }), success=False)
        for role in ("intakeCallers", "ceremonyCallers", "notifier"):
            for labels in ({"tier": "trusted"}, {"kubernetes.io/metadata.name": "tatarus-system"}):
                with self.subTest(role=role, labels=labels):
                    changed = copy.deepcopy(ext_ceremony_cfg)
                    controls = (changed["externalDependencies"] if role == "notifier"
                                else changed["tokend"]["approvalDesk"])
                    controls[role]["namespaceLabels"] = labels
                    render(changed, success=False)

        # Adversarial misconfigurations must fail closed.
        missing_notifier = copy.deepcopy(base)
        missing_notifier["externalDependencies"]["notifier"] = {
            "namespaceLabels": {},
            "podLabels": {},
            "port": 8443,
        }
        missing_intake = copy.deepcopy(base)
        missing_intake["tokend"]["approvalDesk"]["allowProcessorIntake"] = False
        missing_intake["tokend"]["approvalDesk"]["intakeCallers"] = {
            "namespaceLabels": {},
            "podLabels": {},
        }
        bad_desk = [
            deep_merge(base, {"tokend": {"approvalDesk": {"port": 8443}}}),
            deep_merge(base, {"tokend": {"approvalDesk": {"codeMasterSecret": "r1a-tokend-keystore"}}}),
            deep_merge(base, {"approvalVerifier": {"identitySecret": "r1a-tokend-approval-code-master"}}),
            deep_merge(base, {"approvalVerifier": {"originSecret": "r1a-tokend-approval-code-master"}}),
            deep_merge(base, {"externalDependencies": {"notifier": {"port": None}}}),
            missing_notifier,
            missing_intake,
            {
                "evaluationAdapters": False,
                "securityAdaptersConfig": "security-adapters.json",
                "tokend": {"approvalDesk": {"enabled": True}},
                "externalDependencies": base["externalDependencies"],
            },
            deep_merge(ext_ceremony_cfg, {
                "tokend": {
                    "approvalDesk": {
                        "ceremonyCallers": {
                            "namespaceLabels": {"kubernetes.io/metadata.name": "intake-ns"},
                            "podLabels": {"app": "external-verifier"},
                        }
                    }
                }
            }),
            deep_merge(ext_ceremony_cfg, {
                "tokend": {
                    "approvalDesk": {
                        "intakeCallers": {
                            "namespaceLabels": {"kubernetes.io/metadata.name": "tatarus-system"},
                            "podLabels": {"app": "intake-gateway"},
                        }
                    }
                }
            }),
            deep_merge(base, {"tokend": {"approvalDesk": {"enabled": False}}}),
            deep_merge(base, {"approvalVerifier": {"deskService": "remote-desk"}}),
            deep_merge(base, {
                "approvalVerifier": {
                    "deskSpiffeId": "spiffe://tatarus.example/ns/desk/sa/tickets"
                }
            }),
            deep_merge(base, {
                "externalDependencies": {
                    "approvalDesk": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "desk"},
                        "podLabels": {"app": "tickets"},
                        "port": 9443,
                    }
                }
            }),
        ]
        for bad in bad_desk:
            with self.subTest(bad=bad):
                render(bad, success=False)

    def test_processor_write_authority_opt_in_boundaries(self) -> None:
        digest = "ghcr.io/aisecnomad/tatarus-approval-verifier@sha256:" + "c" * 64
        base = {
            "evaluationAdapters": False,
            "securityAdaptersConfig": "security-adapters.json",
            "grantCounter": {"mode": "dir"},
            "processor": {
                "writeAuthority": {
                    "enabled": True,
                    "port": 9444,
                    "approvalOrigin": "https://approve.example.org",
                    "approvalRpId": "approve.example.org",
                    "taskGrantSpiffeIds": [
                        "spiffe://tatarus.example/ns/grants/sa/issuer",
                    ],
                    "writeCeremonySpiffeIds": [
                        "spiffe://tatarus.example/ns/agents/sa/agent",
                    ],
                    "taskGrantCallers": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"},
                        "podLabels": {"app": "task-grant-issuer"},
                    },
                    "writeCeremonyCallers": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                        "podLabels": {"app": "agent"},
                    },
                },
            },
            "tokend": {
                "approvalDesk": {
                    "enabled": True,
                    "port": 8444,
                    "allowProcessorIntake": True,
                }
            },
            "approvalVerifier": {
                "enabled": True,
                "image": digest,
                "spiffeId": "spiffe://tatarus.example/ns/approvals/sa/verifier",
                "origin": "https://approve.example.org",
                "useTokendDesk": True,
                "ingress": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"},
                    "podLabels": {"app.kubernetes.io/name": "approval-ingress"},
                },
            },
            "externalDependencies": {
                "notifier": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "notifier-ns"},
                    "podLabels": {"app": "approval-notifier"},
                    "port": 8443,
                }
            },
        }
        docs = render(base)
        by_key: dict[tuple[str, str], dict] = {
            (doc["kind"], doc["metadata"]["name"]): doc for doc in docs
        }
        policies = by_kind(docs, "NetworkPolicy")

        proc_svc = by_key[("Service", "r1a-processor")]
        self.assertEqual(
            {(p["name"], p["port"], p["targetPort"]) for p in proc_svc["spec"]["ports"]},
            {("tls", 9443, "tls"), ("write-authority", 9444, "write-authority")},
        )

        proc_container = by_key[("StatefulSet", "r1a-processor")]["spec"]["template"]["spec"]["containers"][0]
        self.assertEqual(
            {(p["name"], p["containerPort"]) for p in proc_container["ports"]},
            {("tls", 9443), ("write-authority", 9444)},
        )
        args = proc_container["args"]
        self.assertEqual(args[args.index("--write-authority-listen") + 1], "0.0.0.0:9444")
        self.assertEqual(args[args.index("--approval-desk-address") + 1], "r1a-tokend:8444")
        self.assertEqual(args[args.index("--approval-origin") + 1], "https://approve.example.org")
        self.assertEqual(args[args.index("--approval-rp-id") + 1], "approve.example.org")
        self.assertEqual(
            args[args.index("--task-grant-caller") + 1],
            "spiffe://tatarus.example/ns/grants/sa/issuer",
        )
        self.assertEqual(
            args[args.index("--write-ceremony-caller") + 1],
            "spiffe://tatarus.example/ns/agents/sa/agent",
        )

        grant_caller = ("grants-ns", {"kubernetes.io/metadata.name": "grants-ns"}, {"app": "task-grant-issuer"})
        agent_caller = ("agents-ns", {"kubernetes.io/metadata.name": "agents-ns"}, {"app": "agent"})
        self.assertTrue(permits(policies, grant_caller, self.pod("processor"), 9444))
        self.assertFalse(permits(policies, grant_caller, self.pod("processor"), 9443))
        self.assertTrue(permits(policies, agent_caller, self.pod("processor"), 9444))
        self.assertFalse(permits(policies, agent_caller, self.pod("processor"), 9443))
        # The ceremony caller is the agent, which is also a gateway client.
        # It may share the client namespace. A task-grant issuer may not.
        shared_client = deep_merge(base, {
            "client": {
                "namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                "podLabels": {"app": "agent"},
            },
        })
        render(shared_client)
        grant_in_client = deep_merge(shared_client, {
            "processor": {"writeAuthority": {"taskGrantCallers": {
                "namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                "podLabels": {"app": "task-grant-issuer"},
            }}},
        })
        render(grant_in_client, success=False)
        self.assertTrue(permits(policies, self.pod("gateway"), self.pod("processor"), 9443))
        self.assertFalse(permits(policies, self.pod("gateway"), self.pod("processor"), 9444))
        self.assertTrue(permits(policies, self.pod("processor"), self.pod("tokend"), 8444))
        for denied_src in ("connector", "tokend", "revocation", "wal", "approval-verifier"):
            self.assertFalse(
                permits(policies, self.pod(denied_src), self.pod("processor"), 9444),
                f"{denied_src} must not reach processor write-authority port 9444",
            )
        for policy in policies:
            self.assertEqual(set(policy["spec"]["policyTypes"]), {"Ingress", "Egress"})
            self.assertNotIn("ipBlock", str(policy["spec"]))

        missing_tg_callers = copy.deepcopy(base)
        missing_tg_callers["processor"]["writeAuthority"]["taskGrantCallers"] = {
            "namespaceLabels": {},
            "podLabels": {},
        }
        missing_wc_callers = copy.deepcopy(base)
        missing_wc_callers["processor"]["writeAuthority"]["writeCeremonyCallers"] = {
            "namespaceLabels": {},
            "podLabels": {},
        }
        bad_cases = [
            deep_merge(base, {"grantCounter": {"mode": ""}}),
            deep_merge(base, {"tokend": {"approvalDesk": {"enabled": False}}}),
            deep_merge(base, {"tokend": {"approvalDesk": {"allowProcessorIntake": False}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"port": 9443}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"approvalOrigin": "http://approve.example.org"}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"approvalRpId": "other.example.org"}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"approvalOrigin": "https://other.example.org", "approvalRpId": "other.example.org"}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantSpiffeIds": []}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonySpiffeIds": []}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantSpiffeIds": ["spiffe://foreign.example/ns/grants/sa/issuer"]}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantSpiffeIds": ["spiffe://tatarus.example/ns/agents/sa/agent"]}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantSpiffeIds": ["spiffe://tatarus.example/ns/gateway/sa/envoy"]}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonySpiffeIds": ["spiffe://tatarus.example/ns/gateway/sa/envoy"]}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonySpiffeIds": ["spiffe://tatarus.example/ns/approvals/sa/verifier"]}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonySpiffeIds": ["spiffe://tatarus.example/ns/grants/sa/issuer"]}}}),
            missing_tg_callers,
            missing_wc_callers,
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "tatarus-system"}, "podLabels": {"app": "task-grant-issuer"}}}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"taskGrantCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"}, "podLabels": {"app": "task-grant-issuer"}}}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"}, "podLabels": {"app": "agent"}}}}}),
            deep_merge(base, {"processor": {"writeAuthority": {"writeCeremonyCallers": {"namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"}, "podLabels": {"app": "agent"}}}}}),
            deep_merge(base, {
                "client": {"namespaceLabels": {"kubernetes.io/metadata.name": "approval-ui"}, "podLabels": {"app": "client"}}
            }),
            deep_merge(base, {
                "walReader": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"},
                    "podLabels": {"app": "wal-reader"},
                }
            }),
            deep_merge(base, {
                "client": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "clients-ns"},
                    "podLabels": {"app": "client"},
                },
                "approvalVerifier": {
                    "ingress": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "clients-ns"},
                        "podLabels": {"app": "browser-proxy"},
                    }
                },
            }),
            deep_merge(base, {
                "tokenEntry": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "entry-ns"},
                    "podLabels": {"app": "edge-entry"},
                },
                "approvalVerifier": {
                    "ingress": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "entry-ns"},
                        "podLabels": {"app": "browser-proxy"},
                    }
                },
            }),
            deep_merge(base, {
                "approvalVerifier": {
                    "ingress": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "grants-ns"},
                        "podLabels": {"app": "browser-proxy"},
                    }
                }
            }),
            deep_merge(base, {
                "approvalVerifier": {
                    "ingress": {
                        "namespaceLabels": {"kubernetes.io/metadata.name": "agents-ns"},
                        "podLabels": {"app": "browser-proxy"},
                    }
                }
            }),
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                render(bad, success=False)
        # Template guards must still enforce origin/port validation when --skip-schema-validation is passed.
        for skip_bad in (
            deep_merge(base, {"approvalVerifier": {"origin": "http://approve.example.org"}}),
            deep_merge(base, {"approvalVerifier": {"port": 80}}),
            deep_merge(base, {"externalDependencies": {"notifier": {"port": 70000}}}),
        ):
            with self.subTest(skip_schema=skip_bad):
                refusal(skip_bad, "--skip-schema-validation")

    def test_pod_disruption_budget_and_spiffe_csi_opt_in_boundaries(self) -> None:
        default_docs = render()
        self.assertEqual(by_kind(default_docs, "PodDisruptionBudget"), [])
        for workload in by_kind(default_docs, "Deployment") + by_kind(default_docs, "StatefulSet"):
            vols = {v["name"] for v in workload["spec"]["template"]["spec"].get("volumes", [])}
            self.assertNotIn("spiffe-workload-api", vols)

        digest = "ghcr.io/aisecnomad/tatarus-approval-verifier@sha256:" + "d" * 64
        enabled_docs = render({
            "podDisruptionBudget": {"enabled": True, "walMaxUnavailable": 1},
            "spiffeCsi": {
                "enabled": True,
                "driver": "csi.spiffe.io",
                "mountPath": "/run/spire/sockets",
            },
            "tokend": {
                "approvalDesk": {
                    "enabled": True,
                    "allowProcessorIntake": True,
                }
            },
            "externalDependencies": {
                "notifier": {
                    "namespaceLabels": {"kubernetes.io/metadata.name": "notify-ns"},
                    "podLabels": {"app": "notifier"},
                    "port": 8443,
                }
            },
            "approvalVerifier": {
                "enabled": True,
                "image": digest,
                "spiffeId": "spiffe://tatarus.example/ns/gateway/sa/approval-verifier",
                "origin": "https://approve.tatarus.example",
                "useTokendDesk": True,
            },
        })
        pdbs = by_kind(enabled_docs, "PodDisruptionBudget")
        self.assertEqual(len(pdbs), 1)
        pdb = pdbs[0]
        self.assertEqual(pdb["apiVersion"], "policy/v1")
        self.assertEqual(pdb["metadata"]["name"], "r1a-wal-quorum")
        self.assertEqual(pdb["spec"]["maxUnavailable"], 1)
        self.assertEqual(pdb["spec"]["selector"]["matchLabels"], {
            "app.kubernetes.io/name": "tatarusgate",
            "app.kubernetes.io/instance": "r1a",
            "app.kubernetes.io/component": "wal",
        })

        workloads = by_kind(enabled_docs, "Deployment") + by_kind(enabled_docs, "StatefulSet")
        self.assertEqual(len(workloads), 9)  # gateway + 7 core roles + approval-verifier
        for workload in workloads:
            pod_spec = workload["spec"]["template"]["spec"]
            csi_vols = [v for v in pod_spec.get("volumes", []) if v["name"] == "spiffe-workload-api"]
            self.assertEqual(csi_vols, [{
                "name": "spiffe-workload-api",
                "csi": {"driver": "csi.spiffe.io", "readOnly": True},
            }])
            primary = pod_spec["containers"][0]
            csi_mounts = [m for m in primary.get("volumeMounts", []) if m["name"] == "spiffe-workload-api"]
            self.assertEqual(csi_mounts, [{
                "name": "spiffe-workload-api",
                "mountPath": "/run/spire/sockets",
                "readOnly": True,
            }])
            for sidecar_or_init in pod_spec["containers"][1:] + pod_spec.get("initContainers", []):
                names = {m["name"] for m in sidecar_or_init.get("volumeMounts", [])}
                self.assertNotIn("spiffe-workload-api", names)

        for bad in (
            {"podDisruptionBudget": {"enabled": True, "walMaxUnavailable": 0}},
            {"podDisruptionBudget": {"enabled": True, "walMaxUnavailable": 2}},
            {"spiffeCsi": {"enabled": True, "driver": "../evil"}},
            {"spiffeCsi": {"enabled": True, "driver": "UPPERCASE.csi"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "relative/path"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run/tatarus"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run/tatarus/spire"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/var/lib/tatarus"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/etc/tatarus"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run/./tatarus"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run/tatarus/.."}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/run/../var/lib/tatarus"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/./custom"}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/custom/."}},
            {"spiffeCsi": {"enabled": True, "mountPath": "/custom/.."}},
            # A driver serves the files of this directory, so it holds no program or library.
            *({"spiffeCsi": {"enabled": True, "mountPath": path}} for path in (
                "/lib", "/lib64", "/lib/x86_64-linux-gnu", "/bin", "/sbin", "/etc/ssl", "/spiffe-workload-api")),
        ):
            with self.subTest(bad=bad):
                render(bad, success=False)
                refusal(bad, "--skip-schema-validation")

    def test_wal_revocation_and_ledger_runtime_containers_isolate_private_subpaths(self) -> None:
        armed_docs = render({
            "evaluationAdapters": False,
            "securityAdaptersConfig": "security-adapters.json",
        })
        by_name = {
            doc["metadata"]["name"]: doc
            for doc in by_kind(armed_docs, "StatefulSet")
        }
        for workload in ("r1a-processor", "r1a-tokend", "r1a-revocation", "r1a-wal-0", "r1a-wal-1", "r1a-wal-2"):
            pod = by_name[workload]["spec"]["template"]["spec"]
            init = next(c for c in pod["initContainers"] if c["name"] == "stage-inputs")
            self.assertIn({"name": "state", "mountPath": "/var/lib/tatarus"}, init["volumeMounts"])
            primary = pod["containers"][0]
            state_mounts = [m for m in primary["volumeMounts"] if m["name"] == "state"]
            self.assertEqual(
                state_mounts,
                [{"name": "state", "mountPath": "/var/lib/tatarus/private", "subPath": "private"}],
                workload,
            )

        proc_pod = by_name["r1a-processor"]["spec"]["template"]["spec"]
        ledger_init = next(c for c in proc_pod["initContainers"] if c["name"] == "stage-receipt-ledger")
        self.assertIn(
            {"name": "receipt-ledger-state", "mountPath": "/var/lib/tatarus/receipt-ledger"},
            ledger_init["volumeMounts"],
        )
        ledger = next(c for c in proc_pod["containers"] if c["name"] == "receipt-ledger")
        ledger_mounts = [m for m in ledger["volumeMounts"] if m["name"] == "receipt-ledger-state"]
        self.assertEqual(
            ledger_mounts,
            [{
                "name": "receipt-ledger-state",
                "mountPath": "/var/lib/tatarus/receipt-ledger/private",
                "subPath": "private",
            }],
        )


def main(argv: list[str] | None = None) -> int:
    global HELM
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--helm", default=HELM)
    args, remaining = parser.parse_known_args(argv)
    HELM = args.helm
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CompositeChartTests)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
