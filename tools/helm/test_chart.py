#!/usr/bin/env python3
"""Render the composite deploy/helm/tatarusgate chart and verify security boundaries."""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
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
import engineering_distribution as distribution
import kind_read
from kind_read import verify_services
import manifest as build_record

CHART = ROOT / "deploy" / "helm" / "tatarusgate"
FIXTURE = CHART / "ci" / "render-values.yaml"
HELM = os.environ.get("HELM") or shutil.which("helm") or "/tmp/helm-4.3.3/linux-amd64/helm"


def deep_merge(base: dict, patch: dict) -> dict:
    merged = copy.deepcopy(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def render(overrides: dict | None = None, *, success: bool = True) -> list[dict]:
    base_values = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    combined = deep_merge(base_values, overrides or {})
    result = subprocess.run(
        [
            HELM,
            "template",
            "r1a",
            str(CHART),
            "--namespace",
            "tatarus-system",
            "--kube-version",
            "1.35.0",
            "-f",
            "-",
        ],
        input=json.dumps(combined),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    if success:
        if result.returncode:
            raise AssertionError(result.stderr)
        return [item for item in yaml.safe_load_all(result.stdout) if item]
    if not result.returncode:
        raise AssertionError(f"invalid values unexpectedly rendered: {overrides}")
    return []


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
            self.assertFalse(spec.get("hostNetwork", False))
            self.assertFalse(spec.get("hostPID", False))
            self.assertFalse(spec.get("hostIPC", False))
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

    def test_services_resolve_to_single_named_listeners_and_envoy_upstreams(self):
        services = by_kind(self.documents, "Service")
        pods = {}
        gateway = "r1a-gateway-generated-name"
        for workload in self.workloads:
            name = workload["metadata"]["name"]
            pod = workload["spec"]["template"]
            pods[gateway if workload["kind"] == "Deployment" else name + "-0"] = pod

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
        sources = {
            caller["name"]: (
                kind_read.NAMESPACE,
                {"kubernetes.io/metadata.name": kind_read.NAMESPACE},
                caller["labels"],
            ),
            kind_read.GATEWAY_PROBE: self.pod("gateway"),
            kind_read.PROCESSOR_PROBE: self.pod("processor"),
            kind_read.CONNECTOR_PROBE: self.pod("connector"),
        }
        # Each Pod's address is the name of its role, so the fake probe can tell them apart.
        pods = {kind_read.stateful_pod_name(role): {"status": {"podIP": role}} for role in kind_read.STATEFUL_ROLES}
        pods["envoy"] = {"status": {"podIP": "gateway"}}
        ports = {role: 9443 if role == "processor" else 8443 for role in kind_read.ROLES}

        def probe(_kube, source, role, port):
            target = self.pod("wal" if role in kind_read.WALS else role)
            return "open" if permits(policies, sources[source], target, port) else "timeout"

        with mock.patch.multiple(
            kind_read, checked=mock.DEFAULT, service_ports=lambda *_: ports, tcp_probe=probe
        ):
            seen = kind_read.verify_network_isolation([], pods, "envoy", image)["probes"]
        reached = {name for name, state in seen.items() if state == "open"}
        self.assertTrue(all(name.endswith("_denied") != (name in reached) for name in seen), seen)
        self.assertEqual(
            {name for name in reached if name.startswith("connector_to_")}, {"connector_to_tokend"}
        )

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

    def deployed(self, overrides: dict) -> tuple[bytes, list[str], list[dict]]:
        """Return the deployment manifest of a render, why its Pods are refused, and the render."""
        # image-values.yaml installs the selected platform manifest, distinct
        # from the image index in the packaged chart.
        defaults = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))
        index = defaults["images"]["envoy"]
        child = index.partition("@")[0] + "@sha256:" + "e" * 64
        overrides = deep_merge({"images": {"envoy": child}}, overrides)
        documents = render(overrides)
        values = deep_merge(defaults, deep_merge(yaml.safe_load(FIXTURE.read_text(encoding="utf-8")), overrides))
        inventory = json.dumps({
            "version": build_record.VERSION, "binary_source_commit": "a" * 40, "packaging_source_commit": "a" * 40,
            "files": {f"tatarusgate-{build_record.VERSION}.tgz": {"sha256": "c" * 64},
                      **{f"bin/{name}": {"sha256": "d" * 64} for name in build_record.SERVICES}},
            "oci_image": values["images"]["services"], "envoy_index": index,
            "programs": {name: "d" * 64 for name in build_record.SERVICES},
            "containers": build_record.containers(values["images"]["services"], values["images"]["envoy"]),
        }).encode()
        nodes = {"kind": "List", "items": [{"kind": "Node", "metadata": {"name": "node"}, "spec": {},
                                            "status": {"nodeInfo": {"kubeletVersion": "v1.35.0"}}}]}
        pods = []
        for workload in by_kind(documents, "Deployment") + by_kind(documents, "StatefulSet"):
            template = workload["spec"]["template"]
            # Every Pod runs on the one node, which reports the image that the chart names.
            status = {kind + "Statuses": [{"name": container["name"], "imageID": container["image"],
                                           "state": state, "ready": True}
                                          for container in template["spec"][kind + "s"]]
                      for kind, state in (("initContainer", {"terminated": {"exitCode": 0}}),
                                          ("container", {"running": {}}))}
            pods.append({"kind": "Pod", "spec": {**template["spec"], "nodeName": "node"},
                         "status": {**status, "phase": "Running"}, "metadata": {
                **template["metadata"], "name": workload["metadata"]["name"] + "-0", "namespace": "tatarus-system"}})
        written = deployment_manifest.describe(inventory, values, nodes, "r1a", "tatarus-system")
        refusals, _ = cluster_record.check_deployment(
            nodes, {"kind": "List", "items": pods}, deployment_manifest.check(written, inventory))
        return written, refusals, documents

    def test_the_build_record_lists_every_container_of_the_chart(self) -> None:
        manifests = set()
        for overrides in ({}, {"securityAdaptersConfig": "security-adapters.json", "evaluationAdapters": False},
                          {"refreshWorkingCertificates": True}, {"revocationDrillTiming": True}):
            with self.subTest(overrides=overrides):
                written, refusals, _ = self.deployed(overrides)
                self.assertEqual(refusals, [])
                manifests.add(written)
        self.assertEqual(len(manifests), 4)

    def test_a_renewal_keeps_the_deployment_manifest(self) -> None:
        roles = build_record.containers("", "").keys()
        renewal = {
            "identitySecrets": {role: f"{role}-identity-v2" for role in roles},
            "configMaps": {role: f"{role}-config-v2" for role in roles - {"gateway"}},
            "backendCredentialSecret": "backend-credential-v2", "backendSeedConfigMap": "backend-seed-v2",
            "tokenKeyStoreSecret": "token-keys-v2", "envoyClientSecret": "envoy-client-v2", "inputRevision": "2",
            "tokend.approvalDesk.codeMasterSecret": "approval-code-master-v2",
            "approvalVerifier.identitySecret": "verifier-identity-v2", "approvalVerifier.originSecret": "origin-v2",
            "reconciler.identitySecret": "reconciler-identity-v2", "reconciler.configMap": "reconciler-config-v2",
            "reconciler.checkpointKeySecret": "checkpoint-key-v2",
        }
        before, _, documents = self.deployed({})
        for path, value in renewal.items():
            with self.subTest(path):
                overrides = value
                for name in reversed(path.split(".")):
                    overrides = {name: overrides}
                after, refusals, renewed = self.deployed(overrides)
                self.assertEqual((after, refusals), (before, []))
                # Mounted only while the backend is bootstrapped, or in a workload that is off here.
                if path != "backendSeedConfigMap" and "." not in path:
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
            with self.subTest(namespace=namespace):
                render(deep_merge(ext_ceremony_cfg, {
                    "tokenEntry": {**entry, "namespaceLabels": {"kubernetes.io/metadata.name": namespace}},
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
