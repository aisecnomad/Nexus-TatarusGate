"""Exercise live inventory validation with the observation checker's offline fixtures."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_installation as installation
from claim_installation import commission
import test_qualify_1a as fixtures


class InstalledChart(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.fixture = self.root / "fixture"
        self.fixture.mkdir()
        self.kube = installation.cluster_kube(self.root / "kubeconfig", "kind-tg-read-" + "a" * 16)
        self.nodes, self.pods = fixtures.inventory()
        for node in self.nodes["items"]:
            node["spec"]["providerID"] = "kind://docker/example/" + node["metadata"]["name"]
            node["status"]["nodeInfo"]["bootID"] = "shared-boot"
        settings = commission.values(fixtures.SERVICES, fixtures.ENVOY, fixtures.ROOTS, fixtures.ACCESS,
                                     drill_timing=True)
        fixtures.write(self.root / "values.json", settings)
        self.values = {**fixtures.values(), **settings, "processorWalPkcs11Config": ""}
        self.values["images"] = {**fixtures.values()["images"], **settings["images"]}
        self.values["storage"]["className"] = ""
        (self.fixture / "trust-root-sha256.txt").write_text(fixtures.ROOTS)
        (self.fixture / "wal-access-sha256.txt").write_text(fixtures.ACCESS)
        self.uids = {commission.CHECKER: "private-client", commission.AUDITOR: "private-auditor"}
        for i, pod in enumerate(self.pods["items"]):
            meta = pod["metadata"]
            role = installation.cluster.workload(pod, "gateway")
            key = commission.RELEASE + "-gateway" if role == "gateway" else commission.stateful_pod_name(role)
            meta["labels"]["app.kubernetes.io/instance"] = commission.RELEASE
            self.uids[key] = f"private-uid-{i}"
            meta.update(name=key + "-hash" if role == "gateway" else key, namespace=commission.NAMESPACE,
                        uid=self.uids[key])
            pod["status"]["conditions"] = [{"type": "Ready", "status": "True"}]
            if role == "processor":
                staging = pod["spec"]["initContainers"][0]["args"]
                staging[staging.index("--require-pod-name") + 1] = key
                args = pod["spec"]["containers"][0]["args"]
                args[args.index("--wal-access-version") + 1] = str(settings["walAccess"]["version"])
            if role == "revocation":
                pod["spec"]["containers"][0]["args"].append("--drill-timing")
        fixtures.write(self.fixture / "pod-uids.json", self.uids)
        pin = fixtures.write(self.root / "distribution.json", fixtures.distribution())
        self.receipt = {"source_commit": "b" * 40, "distribution_sha256": pin, "chart_sha256": "9" * 64,
                        "profile": "test-environment", "scope": "diagnostic", "success": True,
                        "release_authorized": False}

    def exercise(self, **kwargs):
        docs = [self.values, self.nodes, self.pods]
        with patch.object(commission, "bounded_output", side_effect=[(0, json.dumps(d).encode()) for d in docs]) as read:
            self.read = read
            return installation.run(self.kube, self.fixture, self.root, self.receipt, **kwargs)

    def capture(self, source):
        build = {key: self.receipt[key] for key in ("source_commit", "distribution_sha256", "chart_sha256")}
        build["service_image"] = fixtures.distribution()["oci_image"]
        for pod in self.pods["items"]:
            for status in commission.container_statuses(pod).values():
                status.setdefault("restartCount", 0)
        output = [(0, json.dumps(d).encode()) for d in (self.values, self.nodes, self.pods)]
        with patch.object(commission, "bounded_output", side_effect=output):
            return installation.snapshot(self.kube, self.fixture, self.root, build, source=source)

    def test_replay_verifies_the_exact_private_inventory_offline(self):
        source = {}
        result, deployment = self.capture(source)
        encode = installation.manifest.encode
        inventory = (self.root / "distribution.json").read_bytes()
        self.assertEqual(source, {
            "distribution.json": inventory,
            "deployment.json": installation.manifest.describe(inventory, self.values, self.nodes,
                                                                commission.RELEASE, commission.NAMESPACE),
            "values.json": encode(self.values), "nodes.json": encode(self.nodes), "pods.json": encode(self.pods),
        })
        self.assertNotIn("private-uid", json.dumps(result))
        self.assertNotIn(b"private-client", b"".join(source.values()))
        with patch.object(commission, "bounded_output", side_effect=AssertionError("live lookup")):
            self.assertEqual(installation.replay(source), (result, deployment))
        original = source.copy()
        with self.assertRaises(RuntimeError):
            self.capture(source)
        self.assertEqual(source, original)

    def test_failed_installation_never_fills_the_retained_inventory(self):
        source = {}
        for target, update in (
            (self.values, {"trustRootsSha256": "1" * 64}),
            (self.pods["items"][0]["metadata"], {"uid": "substitution"}),
            (self.pods["items"][0]["status"]["initContainerStatuses"][0], {"restartCount": 1}),
        ):
            with self.subTest(field=next(iter(update))), patch.dict(target, update), self.assertRaises(RuntimeError):
                self.capture(source)
            self.assertEqual(source, {})

    def test_replay_rejects_drift_in_the_pins_manifest_or_live_inventory(self):
        source = {}
        self.capture(source)
        ready = next(c for c in self.nodes["items"][0]["status"]["conditions"] if c["type"] == "Ready")
        for filename, target, update in (
            ("values.json", self.values, {"trustRootsSha256": "1" * 64}),
            ("values.json", self.values["walAccess"], {"sha256": "2" * 64}),
            ("values.json", self.values["storage"], {"size": "2Gi"}),
            ("nodes.json", ready, {"status": "False"}),
            ("pods.json", self.pods["items"][0]["status"]["conditions"][0], {"status": "False"}),
            ("pods.json", self.pods["items"][0]["metadata"], {"uid": self.pods["items"][1]["metadata"]["uid"]}),
            ("pods.json", self.pods["items"][0]["status"]["containerStatuses"][0], {"ready": False}),
            ("pods.json", self.pods["items"][0]["status"]["containerStatuses"][0], {"restartCount": False}),
            ("pods.json", self.pods["items"][0]["status"]["initContainerStatuses"][0], {"ready": False}),
            ("pods.json", self.pods["items"][0]["status"]["initContainerStatuses"][0], {"restartCount": 1}),
            ("pods.json", self.pods["items"][1]["status"]["containerStatuses"][0], {"imageID": fixtures.ENVOY}),
        ):
            with self.subTest(filename=filename, field=next(iter(update))), patch.dict(target, update):
                changed = {"values.json": self.values, "nodes.json": self.nodes, "pods.json": self.pods}[filename]
                with self.assertRaises(RuntimeError):
                    installation.replay({**source, filename: installation.manifest.encode(changed)})

    def test_replay_refuses_partial_malformed_or_extra_sources_without_echoing_them(self):
        source = {}
        self.capture(source)
        for bad in (None, {}, {**source, "private": b"contents"}, {**source, "nodes.json": "private"},
                    {**source, "distribution.json": b" " * ((1 << 20) + 1)},
                    {**source, "pods.json": b'{"private": 0, "private": 1}'},
                    {**source, "values.json": source["values.json"] + b" "},
                    {**source, "deployment.json": source["deployment.json"] + b" "},
                    {**source, "distribution.json": source["distribution.json"] + b" "}):
            with self.assertRaisesRegex(RuntimeError, "^" + installation.REFUSED + "$") as error:
                installation.replay(bad)
            self.assertIsNone(error.exception.__context__)

    def test_same_pod_uid_with_a_restarted_process_cannot_supply_first_attempt_evidence(self):
        self.assertEqual(self.capture(None)[0]["workloads"], 8)
        for count in (False, 1, None):
            self.pods["items"][0]["status"]["containerStatuses"][0]["restartCount"] = count
            with self.assertRaises(RuntimeError):
                self.capture(None)

    def test_all_eight_workloads_and_eighteen_containers_from_unfiltered_live_inventories(self):
        result = self.exercise()
        cmd = self.read.call_args_list
        self.assertEqual(cmd[0].args[0][1:], ["get", "values", commission.RELEASE,
                                              "--kubeconfig", self.kube[2], "--kube-context", self.kube[4],
                                              "--namespace", commission.NAMESPACE, "--all", "-o", "json"])
        self.assertEqual(cmd[1].args[0], [*self.kube, "get", "nodes", "-o", "json"])
        self.assertEqual(cmd[2].args[0], [*self.kube, "--namespace", commission.NAMESPACE, "get", "pods", "-o", "json"])
        raw = installation.manifest.describe((self.root / "distribution.json").read_bytes(), self.values,
                                             self.nodes, commission.RELEASE, commission.NAMESPACE)
        self.assertEqual(result, {"deployment_sha256": installation.sha256_bytes(raw), "profile": "test-environment",
                                  "nodes": 3, "log_replica_nodes": 3, "workloads": 8, "containers": 18})
        self.receipt.pop("profile")
        self.receipt.update(scope="commissioned read", service_image=fixtures.SERVICES)
        self.kube[5:5] = ["--namespace", commission.NAMESPACE]
        self.assertEqual(self.exercise(), result)
        self.values["storage"]["className"] = "other-default"
        self.assertNotEqual(self.exercise()["deployment_sha256"], result["deployment_sha256"])

    def test_all_claims_are_checked_separately_and_corrupt_proofs_abort(self):
        result = self.exercise()
        candidate = {"commit": self.receipt["source_commit"], "environment": "kind-test-environment",
                     "deployment_sha256": result["deployment_sha256"]}
        with self.assertRaisesRegex(RuntimeError, installation.REFUSED):
            self.exercise(candidate=candidate)
        nodes = fixtures.write(self.root / "cluster.nodes", self.nodes)
        pods = fixtures.write(self.root / "cluster.pods", self.pods)
        fixtures.write(self.root / "cluster", {"schema": "tatarus.cluster-record.v1", "candidate": candidate,
                                               "scope": "measured", "profile": "test-environment",
                                               "nodes_sha256": nodes, "pods_sha256": pods})
        expected = {f"RC-{i}": "missing-index" for i in range(1, 11)}
        expected["RC-9"] = "receipt-adapters-disabled"
        outcomes = self.exercise(candidate=candidate).pop("evidence_checks")
        self.assertEqual(outcomes, expected)
        fixtures.write(self.root / "RC-7", {"private": "not an index"})
        with self.assertRaisesRegex(RuntimeError, installation.REFUSED):
            self.exercise(candidate=candidate)

    def test_observers_never_substitute_for_workloads_in_the_release_namespace(self):
        def listing(name, namespace):
            return json.dumps({"items": [{"metadata": {"namespace": namespace, "name": name}}]}).encode()

        ns = installation.namespaced(self.kube)
        good = [listing("gateway", commission.NAMESPACE), listing(commission.CHECKER, commission.OBSERVERS_NAMESPACE)]
        with patch.object(commission, "output", side_effect=good) as get:
            self.assertEqual(set(commission.snapshot(ns)), {"gateway", commission.CHECKER})
            self.assertEqual(get.call_args_list[1].args[:len(ns)], tuple(commission.observer_kube(ns)))
        for docs in ([listing(commission.CHECKER, commission.NAMESPACE), good[1]],
                     [good[0], listing("other", commission.OBSERVERS_NAMESPACE)],
                     [good[0], listing(commission.AUDITOR, commission.NAMESPACE)]):
            with patch.object(commission, "output", side_effect=docs), self.assertRaisesRegex(RuntimeError, "misplaced"):
                commission.snapshot(ns)

    def test_context_and_build_mismatches_fail_before_querying_anything(self):
        for key, changed in (("source_commit", "c" * 40), ("profile", "production"),
                             ("chart_sha256", "d" * 64), ("distribution_sha256", "e" * 64),
                             ("release_authorized", True), ("success", False)):
            with self.subTest(key=key), patch.dict(self.receipt, {key: changed}):
                with self.assertRaisesRegex(RuntimeError, installation.REFUSED):
                    self.exercise()
                self.read.assert_not_called()
        for index, change in ((4, "production"), (2, str(self.root / "other-config"))):
            old, self.kube[index] = self.kube[index], change
            with self.assertRaisesRegex(RuntimeError, installation.REFUSED):
                self.exercise()
            self.read.assert_not_called()
            self.kube[index] = old

    def test_extra_pod_replacement_image_swap_unready_replica_and_changed_values_fail(self):
        pods = self.pods["items"]
        observer = fixtures.pod("rogue", "unknown")
        observer["metadata"].update(name=commission.CHECKER, namespace=commission.NAMESPACE)
        for item, update in (
            (self.pods, {"items": [*pods, observer]}),
            (pods[3]["metadata"], {"uid": "replacement"}),
            (pods[0]["status"]["initContainerStatuses"][0], {"imageID": fixtures.ENVOY}),
            (pods[1]["status"]["containerStatuses"][0], {"ready": False}),
            (pods[2]["spec"], {"nodeName": pods[0]["spec"]["nodeName"]}),
            (self.values, {"trustRootsSha256": "1" * 64}),
            (self.values["walAccess"], {"sha256": "2" * 64}),
            (self.values["storage"], {"size": "2Gi"}),
            (self.values["client"]["namespaceLabels"], {"kubernetes.io/metadata.name": commission.NAMESPACE}),
            (self.values["walReader"], {"podLabels": self.values["client"]["podLabels"]}),
        ):
            with self.subTest(key=next(iter(update))), patch.dict(item, update), \
                    self.assertRaisesRegex(RuntimeError, installation.REFUSED):
                self.exercise()
        del self.uids[commission.AUDITOR]
        fixtures.write(self.fixture / "pod-uids.json", self.uids)
        with self.assertRaisesRegex(RuntimeError, installation.REFUSED):
            self.exercise()

    def test_private_input_errors_never_leave_the_checker(self):
        for rc, raw in ((1, b"private"), (0, b'{"private":1,"private":2}'), (0, b"x" * ((1 << 20) + 1))):
            with patch.object(commission, "bounded_output", return_value=(rc, raw)), \
                    self.assertRaisesRegex(RuntimeError, "^" + installation.REFUSED + " during Helm release$"):
                installation.run(self.kube, self.fixture, self.root, self.receipt)
