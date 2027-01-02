"""A rehearsal cluster's inventory is refused; three machines with a log replica each pass."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import acceptance
import cluster_record as cluster
import qualify_1a as review
import release_drills
from test_qualify_1a import ENVOY_INDEX, deploy, inventory, pilot, pod, read, stage, stage_cluster, write


def kind_cluster(name="tatarus-review", *, armed=False):
    """What one control plane and two workers made by kind report: one kernel, one board."""
    names = (f"{name}-control-plane", f"{name}-worker", f"{name}-worker2")
    nodes, pods = inventory(names, armed=armed)
    for item in nodes["items"]:
        item["spec"]["providerID"] = f"kind://docker/{name}/{item['metadata']['name']}"
        item["status"]["nodeInfo"].update(bootID="7f1d0c53-6c0b-4f0e-9d53-0a3c1f1f0d11",
                                          systemUUID="4c4c4544-0042-3510-8054-b7c04f4a5332")
    return nodes, pods


class Nodes(unittest.TestCase):
    def refused(self, nodes, *pods):
        with self.assertRaises(ValueError) as caught:
            cluster.check(nodes, *pods)
        return str(caught.exception)

    def test_three_machines_with_a_log_replica_each_are_accepted(self):
        nodes, pods = inventory()
        self.assertEqual(cluster.check(nodes, pods),
                         {"nodes": 3, "log_replica_nodes": 3, "profile": "production"})
        self.assertEqual(cluster.check(nodes), {"nodes": 3, "profile": "production"})
        # A cluster installed without a cloud provider sets no providerID.
        for item in nodes["items"]:
            del item["spec"]["providerID"]
        self.assertEqual(cluster.check(nodes, pods),
                         {"nodes": 3, "log_replica_nodes": 3, "profile": "production"})

    def test_kind_is_accepted_only_under_the_test_environment_profile(self):
        nodes, pods = kind_cluster()
        self.assertEqual(
            cluster.check(nodes, pods, "test-environment"),
            {"nodes": 3, "log_replica_nodes": 3, "profile": "test-environment"},
        )
        with self.assertRaises(ValueError):
            cluster.check(nodes, pods, "production")

    def test_a_kind_cluster_is_refused_for_every_reason_at_once(self):
        nodes, pods = kind_cluster()
        message = self.refused(nodes, pods)
        self.assertEqual(message.split("; "), [
            "3 node(s) were created by kind (providerID kind://), "
            "which runs every node as a container on one machine",
            "3 nodes share a running kernel (the same bootID), so they are containers on one machine",
            "3 nodes report the same systemUUID",
        ])
        # No node, Pod or cluster name leaves the private inventory in a refusal.
        self.assertNotIn("tatarus-review", message)

    def test_renamed_containers_on_one_host_are_still_refused(self):
        # Another tool, or an edited providerID, leaves the shared kernel visible.
        nodes, pods = kind_cluster()
        for index, item in enumerate(nodes["items"]):
            item["metadata"]["name"] = f"node-{index}"
            item["spec"]["providerID"] = f"k3s://node-{index}"
            item["status"]["nodeInfo"]["systemUUID"] = f"uuid-{index}"
        for item, name in zip(pods["items"], ("node-0", "node-1", "node-2", "node-0", "node-0")):
            item["spec"]["nodeName"] = name
        self.assertEqual(self.refused(nodes, pods),
                         "3 nodes share a running kernel (the same bootID), so they are containers on one machine")

    def test_each_machine_fact_must_be_present_and_differ(self):
        for fact, reason in (("bootID", "share a running kernel"), ("machineID", "report the same machineID"),
                             ("systemUUID", "report the same systemUUID")):
            with self.subTest(fact=fact):
                nodes = inventory(("a", "b", "c", "d"))[0]
                first, second = (item["status"]["nodeInfo"] for item in nodes["items"][:2])
                first[fact], second[fact] = "ABCD-01", " abcd-01 "
                self.assertIn("2 nodes " + reason, self.refused(nodes))
                for absent in ({}, {fact: ""}, {fact: " "}, {fact: 7}):
                    changed = copy.deepcopy(nodes)
                    info = changed["items"][3]["status"]["nodeInfo"]
                    del info[fact]
                    info.update(absent)
                    self.assertEqual(self.refused(changed), f"a Node reports no {fact}")

    def test_fewer_than_three_machines_or_an_unready_node(self):
        self.assertIn("the inventory lists 2 node(s)", self.refused(inventory(("a", "b"))[0]))
        self.assertIn("the inventory lists 0 node(s)", self.refused({"kind": "List", "items": []}))
        for conditions in ([], [{"type": "Ready", "status": "False"}], [{"type": "Ready", "status": "Unknown"}],
                           [{"type": "Ready", "status": "True"}, {"type": "Ready", "status": "True"}],
                           [{"type": "DiskPressure", "status": "True"}]):
            with self.subTest(conditions=conditions):
                nodes = inventory()[0]
                nodes["items"][1]["status"]["conditions"] = conditions
                self.assertEqual(self.refused(nodes), "1 node(s) are not Ready")

    def test_malformed_inventories(self):
        nodes = inventory()[0]
        for change, reason in (
            (lambda d: d.update(kind="NodeList"), "expected the list printed by kubectl get nodes"),
            (lambda d: d.update(items={}), "expected the list printed by kubectl get nodes"),
            (lambda d: d["items"][0].update(kind="Pod"), "malformed Node"),
            (lambda d: d["items"][0].pop("spec"), "malformed Node"),
            (lambda d: d["items"][0]["metadata"].update(name=""), "malformed Node"),
            (lambda d: d["items"][0]["metadata"].update(name="x" * 254), "malformed Node"),
            (lambda d: d["items"].append(copy.deepcopy(d["items"][0])), "duplicate Node name"),
            (lambda d: d["items"][0]["status"].pop("nodeInfo"), "reports no nodeInfo"),
            (lambda d: d["items"][0]["status"]["nodeInfo"].pop("kubeletVersion"), "reports no kubeletVersion"),
            (lambda d: d["items"][0]["status"].update(conditions=None), "malformed Node conditions"),
            (lambda d: d["items"][0]["status"].update(conditions=["Ready"]), "malformed Node conditions"),
            (lambda d: d["items"][0]["spec"].update(providerID=["kind://"]), "malformed Node providerID"),
        ):
            changed = copy.deepcopy(nodes)
            change(changed)
            with self.subTest(reason=reason):
                self.assertIn(reason, self.refused(changed))
        for other in (None, [], "List", nodes["items"][0]):
            self.assertIn("expected the list printed by kubectl get nodes", self.refused(other))


class Replicas(unittest.TestCase):
    def refused(self, change):
        nodes, pods = inventory()
        change(pods["items"])
        with self.assertRaises(ValueError) as caught:
            cluster.check(nodes, pods)
        return str(caught.exception)

    def test_each_log_replica_needs_its_own_listed_machine(self):
        self.assertEqual(self.refused(lambda p: p[1]["spec"].update(nodeName="north")),
                         "the 3 log replicas run on 2 node(s); each needs its own machine")
        self.assertEqual(
            self.refused(lambda p: [item["spec"].update(nodeName="north") for item in p[:3]]),
            "the 3 log replicas run on 1 node(s); each needs its own machine")
        self.assertEqual(self.refused(lambda p: p[2]["spec"].update(nodeName="elsewhere")),
                         "1 log replica(s) run on a node the inventory does not list")
        # An unscheduled replica has no node. It is not a third machine.
        self.assertEqual(self.refused(lambda p: (p[2]["spec"].pop("nodeName"),
                                                 p[2]["status"].update(phase="Pending"))),
                         "1 log replica(s) are not Running; "
                         "1 log replica(s) run on a node the inventory does not list")

    def test_exactly_the_three_labelled_replicas_must_be_running(self):
        for phase in ("Pending", "Failed", "Succeeded", "Unknown", None):
            self.assertEqual(self.refused(lambda p: p[0]["status"].update(phase=phase)),
                             "1 log replica(s) are not Running")
        found = "expected the chart's 3 log replica Pods (app.kubernetes.io/component=wal); found "
        self.assertEqual(self.refused(lambda p: p.append(pod("wal-3", "north"))), found + "4")
        self.assertEqual(self.refused(lambda p: p.pop(0)), found + "2")
        self.assertEqual(self.refused(lambda p: [i["metadata"].pop("labels") for i in p]), found + "0")
        self.assertEqual(self.refused(lambda p: p.clear()), found + "0")

    def test_malformed_pod_inventories(self):
        for change, reason in (
            (lambda p: p[4]["metadata"].update(namespace="other"), "one release namespace"),
            (lambda p: p[4]["metadata"].pop("namespace"), "one release namespace"),
            (lambda p: p[4]["metadata"].update(namespace=["gateway"]), "one release namespace"),
            (lambda p: p[0]["metadata"].update(labels=[]), "malformed Pod labels"),
            (lambda p: p[0]["spec"].update(nodeName=3), "malformed Pod nodeName"),
            (lambda p: p[0].update(kind="Node"), "malformed Pod"),
            (lambda p: p.append(copy.deepcopy(p[0])), "duplicate Pod name"),
        ):
            with self.subTest(reason=reason):
                self.assertIn(reason, self.refused(change))


class Containers(unittest.TestCase):
    """Every container of the release runs the image that the build's inventory lists for it."""

    OTHER = "registry.invalid/tatarusgate@sha256:" + "f" * 64

    def setUp(self):
        self.deployment = deploy(Path(self.enterContext(tempfile.TemporaryDirectory())))

    def check(self, change=lambda pods: None):
        nodes, pods = inventory()
        items = {item["metadata"]["name"][len("gateway-"):-2]: item for item in pods["items"]}
        change(items)
        pods["items"] = list(items.values())
        return cluster.check(nodes, pods, deployment=self.deployment)

    def refused(self, change):
        with self.assertRaises(ValueError) as caught:
            self.check(change)
        return str(caught.exception)

    def test_the_record_holds_the_digest_that_runs_in_every_container(self):
        services, envoy = "sha256:" + "5" * 64, "sha256:" + "6" * 64
        self.assertEqual(self.check()["containers"], {
            "gateway": {"stage-gateway": services, "gateway": envoy},
            "processor": {"stage-inputs": services, "processor": services},
            "connector": {"stage-inputs": services, "stage-backend": services,
                          "connector": services, "backend": services},
            "tokend": {"stage-inputs": services, "tokend": services},
            "revocation": {"stage-inputs": services, "revocation": services},
            **{f"wal-{index}": {"stage-inputs": services, "wal": services} for index in range(3)},
        })
        # A node that pulled the image from a mirror names the mirror. The digest names the bytes.
        self.check(lambda pods: pods["tokend"]["status"]["containerStatuses"][0].update(
            imageID="mirror.invalid/copy@" + services))

    def test_processor_staging_requires_the_assigned_pod_and_exact_downward_api_binding(self):
        def alter(edit):
            def mutate(pods):
                processor = pods["processor"]
                edit(processor, processor["spec"]["initContainers"][0])
            return mutate

        for edit in (
            lambda p, s: p["metadata"].update(name="gateway-processor-1"),
            lambda p, s: s.pop("env"),
            lambda p, s: s["env"][0].update(value="gateway-processor-0"),
            lambda p, s: s["env"][0]["valueFrom"]["fieldRef"].update(fieldPath="metadata.namespace"),
            lambda p, s: s.update(envFrom=[{"configMapRef": {"name": "different"}}]),
            lambda p, s: s.update(args=["stage-runtime"]),
            lambda p, s: s["args"].extend(["--require-pod-name", "gateway-processor-0"]),
            lambda p, s: s["args"].__setitem__(2, "gateway-processor-1"),
        ):
            with self.subTest(edit=edit):
                self.assertIn("single assigned Pod", self.refused(alter(edit)))

    def test_private_backend_requires_the_socket_peer_and_credential_in_both_containers(self):
        for index, flag in ((0, "--backend-socket"), (0, "--backend-uid"), (0, "--backend-credential"),
                            (1, "--socket"), (1, "--connector-uid"), (1, "--credential")):
            def change(pods):
                args = pods["connector"]["spec"]["containers"][index]["args"]
                args[args.index(flag) + 1] = "other"
            with self.subTest(flag=flag):
                self.assertIn("private backend socket binding", self.refused(change))
        self.assertIn("host network", self.refused(lambda p: p["connector"]["spec"].update(hostNetwork=True)))
        self.assertIn("network port", self.refused(lambda p: p["connector"]["spec"]["containers"][1].update(
            ports=[{"containerPort": 8443}])))

    def test_a_changed_image_is_refused_wherever_it_shows(self):
        reason = " runs another image than the inventory lists"
        for workload, group, position, name in (
            ("processor", "containers", 0, "processor"), ("connector", "containers", 1, "backend"),
            ("connector", "initContainers", 1, "stage-backend"), ("gateway", "containers", 0, "gateway"),
            ("wal-2", "initContainers", 0, "stage-inputs"),
        ):
            statuses = group[:-1] + "Statuses"
            with self.subTest(workload=workload, name=name):
                # The Pod asks for the listed image and the node runs another one.
                self.assertEqual(self.refused(lambda pods: pods[workload]["status"][statuses][position].update(
                    imageID=self.OTHER)), f"{workload}/{name}{reason}")
                # The Pod asks for another image. The node has not replaced the container yet.
                self.assertEqual(self.refused(lambda pods: pods[workload]["spec"][group][position].update(
                    image=self.OTHER)), f"{workload}/{name}{reason}")
        # Both images are in the inventory. Each belongs in its own containers.
        def swap(pods):
            services = pods["tokend"]["spec"]["containers"][0]["image"]
            pods["gateway"]["spec"]["containers"][0]["image"] = services
            pods["gateway"]["status"]["containerStatuses"][0]["imageID"] = services
        self.assertEqual(self.refused(swap), "gateway/gateway" + reason)

    def test_a_node_that_holds_the_envoy_index_reports_it_for_the_gateway(self):
        def reports(workload, statuses="containerStatuses"):
            return lambda pods: pods[workload]["status"][statuses][0].update(imageID=ENVOY_INDEX)

        self.check(reports("gateway"))
        reason = " runs another image than the inventory lists"
        # Only for the gateway's Envoy, and only in what its node reports.
        self.assertEqual(self.refused(reports("processor")), "processor/processor" + reason)
        self.assertEqual(self.refused(reports("gateway", "initContainerStatuses")), "gateway/stage-gateway" + reason)
        self.assertEqual(self.refused(lambda pods: pods["gateway"]["spec"]["containers"][0].update(
            image=ENVOY_INDEX)), "gateway/gateway" + reason)

    def test_an_image_without_a_digest_is_refused(self):
        digest = "sha256:" + "5" * 64
        reason = "tokend/tokend is not identified by an image digest"
        for image in ("registry.invalid/tatarusgate:0.1", "registry.invalid/tatarusgate", digest, "",
                      "registry.invalid/tatarusgate@sha256:" + "0" * 64,
                      "registry.invalid/tatarusgate@" + digest[:-1], "registry.invalid/a b@" + digest,
                      "registry.invalid/tatarusgate@" + digest + "\n", None, 7):
            with self.subTest(image=image):
                self.assertEqual(self.refused(lambda pods: pods["tokend"]["spec"]["containers"][0].update(
                    image=image)), reason)
                # containerd reports a bare configuration digest for an image it did not pull.
                self.assertEqual(self.refused(lambda pods: pods["tokend"]["status"]["containerStatuses"][0].update(
                    imageID=image)), reason)
        for absent in (lambda s: s.pop("containerStatuses"), lambda s: s.update(containerStatuses=None),
                       lambda s: s["containerStatuses"][0].pop("imageID")):
            self.assertEqual(self.refused(lambda pods: absent(pods["tokend"]["status"])), reason)

    def test_a_missing_or_an_unknown_container_is_refused(self):
        def remove(pods):
            pods["connector"]["spec"]["containers"].pop()
            pods["connector"]["status"]["containerStatuses"].pop()
        self.assertEqual(self.refused(remove), "connector/backend is missing")
        # Even a container that runs the listed image is a program nobody reviewed.
        image = "registry.invalid/tatarusgate@sha256:" + "5" * 64
        for group in ("initContainers", "containers", "ephemeralContainers"):
            def add(pods):
                pods["processor"]["spec"].setdefault(group, []).append({"name": "debugger", "image": image})
                pods["processor"]["status"].setdefault(group[:-1] + "Statuses", []).append(
                    {"name": "debugger", "imageID": image})
            with self.subTest(group=group):
                self.assertEqual(self.refused(add),
                                 "processor has 1 container(s) that the image inventory does not list")

    def test_every_pod_of_the_namespace_is_one_workload_of_the_release(self):
        unlisted = " Pod(s) are more than the one Pod of each workload in the image inventory"
        for name, value in (("app.kubernetes.io/name", "other"), ("app.kubernetes.io/instance", "other"),
                            ("app.kubernetes.io/component", "agent"), ("tatarusgate.io/replica", "0")):
            with self.subTest(label=name):
                self.assertEqual(self.refused(lambda pods: pods["tokend"]["metadata"]["labels"].update({name: value})),
                                 "1" + unlisted + "; tokend has no Pod")

        def second(pods):
            pods["other"] = copy.deepcopy(pods["gateway"])
            pods["other"]["metadata"]["name"] = "gateway-gateway-7d"
        self.assertEqual(self.refused(second), "1" + unlisted)

        def caller(pods):
            pods["other"] = pod("tokend", "north")
            pods["other"]["metadata"].update(name="private-caller", labels={"app": "caller"})
        self.assertEqual(self.refused(caller), "1" + unlisted)
        self.assertEqual(self.refused(lambda pods: pods.pop("revocation")), "revocation has no Pod")
        self.assertEqual(
            self.refused(lambda pods: [item["metadata"].update(namespace="other") for item in pods.values()]),
            "8 Pod(s) are not in the namespace the manifest names")

    def test_every_workload_is_running_on_a_listed_node(self):
        # The node still reports the image of a Pod that stopped. A node outside the
        # inventory escapes the checks of the machines and the Kubernetes version.
        for change in (lambda p: p["status"].update(phase="Failed"), lambda p: p["status"].update(phase="Pending"),
                       lambda p: p["status"].pop("phase"), lambda p: p["spec"].update(nodeName="elsewhere"),
                       lambda p: p["spec"].update(nodeName=["north"]), lambda p: p["spec"].pop("nodeName"),
                       lambda p: p["metadata"].update(deletionTimestamp="2026-01-01T00:00:00Z")):
            self.assertEqual(self.refused(lambda pods: change(pods["gateway"])),
                             "gateway is not Running on a listed node")

    def test_running_phase_alone_is_insufficient_for_a_deployment(self):
        for status in ({"ready": False}, {"ready": 1}, {"state": {"waiting": {"reason": "CrashLoopBackOff"}}},
                       {"state": {"terminated": {"exitCode": 0}}}, {"state": {"running": None}},
                       {"state": {"running": {}, "waiting": {}}}, {"state": None}):
            with self.subTest(status=status):
                self.assertIn("connector/backend is not a ready running container",
                              self.refused(lambda p: p["connector"]["status"]["containerStatuses"][1].update(status)))
        for state in ({"terminated": {"exitCode": 1}}, {"terminated": {"exitCode": False}},
                      {"running": {}}, {"terminated": {}}, {}):
            with self.subTest(state=state):
                self.assertIn("wal-0/stage-inputs is not a completed init",
                              self.refused(lambda p: p["wal-0"]["status"]["initContainerStatuses"][0].update(state=state)))
        nodes, pods = inventory()
        pods["items"][0]["status"].pop("containerStatuses")
        self.assertEqual(cluster.check(nodes, pods)["log_replica_nodes"], 3)
        with self.assertRaisesRegex(ValueError, "wal-0/wal is not identified"):
            cluster.check(nodes, pods, deployment=self.deployment)

    def test_stagers_and_services_cannot_change_container_kinds(self):
        for kind in ("initContainer", "ephemeralContainer"):
            def move_backend(pods):
                item = pods["connector"]
                item["spec"].setdefault(kind + "s", []).append(item["spec"]["containers"].pop())
                item["status"].setdefault(kind + "Statuses", []).append(item["status"]["containerStatuses"].pop())
            with self.subTest(kind=kind):
                self.assertIn("connector/backend is not a ready running container", self.refused(move_backend))
        self.assertIn("connector/stage-inputs is not a completed init", self.refused(
            lambda p: p["connector"]["spec"]["initContainers"][0].update(restartPolicy="Always")))

    def test_a_shared_image_does_not_authorize_another_command(self):
        for group, index, change in (
            ("containers", 0, {"command": ["/usr/local/bin/tatarusctl"]}),
            ("containers", 1, {"args": ["serve"]}),
            ("initContainers", 0, {"args": ["kill"]}),
            ("initContainers", 1, {"command": None}),
            ("containers", 1, {"args": ["backend", 7]}),
            ("containers", 1, {"args": ["backend", "$(HIDDEN)"]}),
        ):
            with self.subTest(change=change):
                reason = self.refused(lambda p: p["connector"]["spec"][group][index].update(change))
                self.assertIn("is not started with the chart's command", reason)

    def test_options_cannot_be_repeated_or_contradict_the_manifest(self):
        for extra, reason in (("--trust-roots-sha256=other", "--trust-roots-sha256"),
                              ("--security-adapters=other", "--evaluation-adapters")):
            self.assertIn("manifest's " + reason,
                          self.refused(lambda p: p["processor"]["spec"]["containers"][0]["args"].append(extra)))
        self.assertIn("revocation drill timing differs", self.refused(
            lambda p: p["revocation"]["spec"]["containers"][0]["args"].append("--drill-timing")))

    def test_approval_pilot_and_evaluation_custody_are_only_for_an_armed_test_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            armed = deploy(Path(directory), armed=True)
        custody = "--test-environment-evaluation-custody"

        def piloted(*extra, **listen):
            nodes, pods = inventory(armed=True)
            processor = pods["items"][3]["spec"]["containers"][0]
            pilot(processor, *extra, **listen)
            return nodes, pods, processor["args"]

        listener = ("--test-environment-approval-listen",)
        for extra, listen in (((), {}), ((custody,), {}), ((custody, *listener), {"listen": "10.1.2.3:9443"})):
            with self.subTest(extra=extra, listen=listen):
                nodes, pods, _ = piloted(*extra, **listen)
                with self.assertRaisesRegex(ValueError, "outside an armed test environment") as caught:
                    cluster.check(nodes, pods, "production", armed)
                self.assertNotIn("/var/lib", str(caught.exception))
                cluster.check(nodes, pods, "test-environment", armed)
        # `--flag=value` is the same documented start.
        nodes, pods, args = piloted()
        at = args.index("--engineering-approval-pilot")
        args[at:at + 2] = ["=".join(args[at:at + 2])]
        cluster.check(nodes, pods, "test-environment", armed)

        def changed(flag, value):
            return lambda args: args[:args.index(flag) + 1] + [value] + args[args.index(flag) + 2:]

        def without(flag):
            return lambda args: args[:args.index(flag)] + args[args.index(flag) + 2:]

        # Each one is something that the documented pilot does not say.
        for label, edit in {
            "another listener": changed("--listen", "0.0.0.0:9443"),
            "a Pod address without the switch": changed("--listen", "10.1.2.3:9443"),
            "a name as listener": changed("--listen", "localhost:9443"),
            "a Token Service in another Pod": changed("--token-service-address", "gateway-tokend:8443"),
            "one socket for both": changed("--token-service-address", "127.0.0.1:9443"),
            "no sender key": without("--envoy-client-private-key"),
            "no annotation task": without("--annotation-task"),
            "no approval origin": without("--approval-origin"),
            "another relying party": changed("--approval-rp-id", "attacker.example"),
            "an origin without TLS": changed("--approval-origin", "http://approve.drill.example"),
            "a relative directory": changed("--annotation-authority", "authority"),
            "no certificate refresh": lambda args: [a for a in args if a != "--refresh-working-certificates"],
            "the switch twice": lambda args: args + ["--refresh-working-certificates"],
            "one option twice": lambda args: args + ["--approval-rp-id", "approve.drill.example"],
            "a second Envoy": lambda args: args + ["--envoy", "spiffe://drill.example/ns/drill/sa/other"],
            "another issuer": changed("--issuer", "https://tokens.other.example"),
            "one log replica": lambda args: args[:-4],
            "no log quorum": without("--wal-quorum"),
        }.items():
            with self.subTest(label):
                nodes, pods, args = piloted()
                pods["items"][3]["spec"]["containers"][0]["args"] = edit(list(args))
                with self.assertRaises(ValueError) as caught:
                    cluster.check(nodes, pods, "test-environment", armed)
                self.assertNotIn("/var/lib", str(caught.exception))
        # The pilot is no reason for another container or an unarmed deployment to differ.
        for option in (["--engineering-approval-pilot", "/private/pilot"], [custody, listener[0]]):
            nodes, pods = inventory()
            pods["items"][3]["spec"]["containers"][0]["args"] += option
            with self.assertRaisesRegex(ValueError, "outside an armed test environment"):
                cluster.check(nodes, pods, "test-environment", self.deployment)

        for bad_opa in (
            ["-c/tmp/evil.yaml"],
            ["--watch"],
            ["/tmp/override.rego"],
        ):
            with self.subTest(bad_opa=bad_opa):
                nodes, pods = inventory(armed=True)
                opa = next(c for c in pods["items"][3]["spec"]["containers"] if c["name"] == "opa")
                opa["args"] += bad_opa
                with self.assertRaisesRegex(ValueError, "opa passes unexpected arguments"):
                    cluster.check(nodes, pods, "production", armed)

        nodes, pods = inventory(armed=True)
        ledger = next(
            c for c in pods["items"][3]["spec"]["containers"] if c["name"] == "receipt-ledger"
        )
        ledger["args"] += ["--max-bytes", "1024"]
        with self.assertRaisesRegex(ValueError, "receipt-ledger passes unexpected arguments"):
            cluster.check(nodes, pods, "production", armed)

    def test_the_pilot_connector_may_also_read_its_copy_of_the_task(self):
        with tempfile.TemporaryDirectory() as directory:
            armed = deploy(Path(directory), armed=True)
        task = ["--annotation-task", "/run/tatarus/config/annotation"]

        def started(extra, *, piloted=True, container=0):
            nodes, pods = inventory(armed=True)
            if piloted:
                pilot(pods["items"][3]["spec"]["containers"][0])
            pods["items"][4]["spec"]["containers"][container]["args"] += extra
            return nodes, pods

        for extra in (task, ["=".join(task)]):
            cluster.check(*started(extra), "test-environment", armed)
        refused = "connector/connector arguments differ from the chart"
        with self.assertRaisesRegex(ValueError, refused):
            cluster.check(*started(task), "production", armed)
        with self.assertRaisesRegex(ValueError, refused):
            cluster.check(*started(task, piloted=False), "test-environment", armed)
        for extra in (task + task, task + ["=".join(task)], ["--annotation-task", "annotation"],
                      ["--annotation-task"], task + ["--replay-capacity", "1"], ["--backend-timeout-ms", "1"]):
            with self.subTest(extra=extra), self.assertRaisesRegex(ValueError, refused):
                cluster.check(*started(extra), "test-environment", armed)
        with self.assertRaisesRegex(ValueError, "connector/backend arguments differ from the chart"):
            cluster.check(*started(task, container=1), "test-environment", armed)

    def test_the_pods_run_with_the_values_of_the_manifest(self):
        reason = " is not started with the manifest's "
        for workload, option, value in (
            ("processor", "--trust-roots-sha256", "0" * 64), ("connector", "--trust-roots-sha256", "0" * 64),
            ("processor", "--wal-access-version", "2"), ("processor", "--wal-access-sha256", "0" * 64),
        ):
            def replace(pods):
                args = pods[workload]["spec"]["containers"][0]["args"]
                args[args.index(option) + 1] = value

            def repeat(pods):
                pods[workload]["spec"]["containers"][0]["args"] += [option, value]
            for change in (replace, repeat):
                with self.subTest(workload=workload, option=option):
                    self.assertEqual(self.refused(change), workload + reason + option)
        for args in ([], None, "serve --evaluation-adapters"):
            message = self.refused(lambda pods: pods["processor"]["spec"]["containers"][0].update(args=args))
            self.assertEqual(message.count(reason), 4)
        with tempfile.TemporaryDirectory() as directory:
            armed = deploy(Path(directory), armed=True)
        nodes, pods = inventory()
        with self.assertRaises(ValueError) as caught:
            cluster.check(nodes, pods, deployment=armed)
        self.assertIn("processor is not started with the manifest's --security-adapters", str(caught.exception))
        self.assertIn("processor is not started with the manifest's --accounting-dir", str(caught.exception))
        for missing in ("stage-opa", "stage-receipt-ledger", "opa", "receipt-ledger"):
            self.assertIn(f"processor/{missing} is missing", str(caught.exception))
        nodes, pods = inventory(armed=True)
        cluster.check(nodes, pods, deployment=armed)
        with self.assertRaises(ValueError) as caught:
            cluster.check(nodes, pods, deployment=self.deployment)
        self.assertIn("processor is not started with the manifest's --evaluation-adapters", str(caught.exception))
        self.assertIn("processor has 4 container(s) that the image inventory does not list", str(caught.exception))

        # Tampering with OPA's socket path or receipt-ledger's processor UID fails closed.
        for target_name, bad_arg, expected_flag in (
            ("opa", "--addr=0.0.0.0:8181", "--addr=unix:///run/opa/private/opa.sock"),
            ("receipt-ledger", "0", "--processor-uid"),
        ):
            nodes, pods = inventory(armed=True)
            proc = next(p for p in pods["items"] if p["metadata"]["name"] == "gateway-processor-0")
            container = next(c for c in proc["spec"]["containers"] if c["name"] == target_name)
            if target_name == "opa":
                idx = next(i for i, a in enumerate(container["args"]) if a.startswith("--addr="))
                container["args"][idx] = bad_arg
            else:
                idx = container["args"].index("--processor-uid")
                container["args"][idx + 1] = bad_arg
            with self.assertRaises(ValueError) as caught:
                cluster.check(nodes, pods, deployment=armed)
            self.assertIn(f"processor is not started with the manifest's {expected_flag}", str(caught.exception))

        # Unexpected OPA override flags (including short aliases and extra positional files) fail closed.
        for extra_args in (
            ["--set=decision_logs.console=true"],
            ["-a", ":8181"],
            ["/evil/allow.rego"],
        ):
            nodes, pods = inventory(armed=True)
            proc = next(p for p in pods["items"] if p["metadata"]["name"] == "gateway-processor-0")
            opa = next(c for c in proc["spec"]["containers"] if c["name"] == "opa")
            opa["args"].extend(extra_args)
            with self.assertRaisesRegex(ValueError, "opa passes unexpected arguments"):
                cluster.check(nodes, pods, deployment=armed)

        # receipt-ledger must keep `serve` directly after `receipt-ledger`.
        nodes, pods = inventory(armed=True)
        proc = next(p for p in pods["items"] if p["metadata"]["name"] == "gateway-processor-0")
        ledger = next(c for c in proc["spec"]["containers"] if c["name"] == "receipt-ledger")
        ledger["args"] = ["receipt-ledger", "--processor-uid", "10011", "serve"] + ledger["args"][2:]
        with self.assertRaisesRegex(ValueError, "receipt-ledger passes unexpected arguments"):
            cluster.check(nodes, pods, deployment=armed)

    def test_the_nodes_run_the_kubernetes_version_of_the_manifest(self):
        nodes, pods = inventory()
        nodes["items"][1]["status"]["nodeInfo"]["kubeletVersion"] = "v1.36.4"
        with self.assertRaisesRegex(ValueError, r"^1 node\(s\) run another Kubernetes version than the manifest names$"):
            cluster.check(nodes, pods, deployment=self.deployment)

    def test_malformed_containers_and_statuses(self):
        for change, reason in (
            (lambda p: p["spec"].update(containers={"name": "tokend"}), "malformed containers"),
            (lambda p: p["spec"].update(containers=["tokend"]), "malformed containers"),
            (lambda p: p["spec"]["containers"][0].update(name=["tokend"]), "malformed containers"),
            (lambda p: p["spec"]["containers"].append(dict(p["spec"]["containers"][0])), "duplicate container name"),
            # A debug container cannot take the name of a container it would hide.
            (lambda p: (p["spec"].update(ephemeralContainers=p["spec"]["containers"]),
                        p["status"].update(ephemeralContainerStatuses=p["status"]["containerStatuses"])),
             "their statuses disagree"),
            (lambda p: p["status"]["containerStatuses"][0].update(name="other"), "their statuses disagree"),
            (lambda p: p["metadata"]["labels"].update({"app.kubernetes.io/component": 1}), "malformed Pod labels"),
        ):
            with self.subTest(reason=reason):
                self.assertIn(reason, self.refused(lambda pods: change(pods["tokend"])))


class Qualifier(unittest.TestCase):
    """The qualifier reads no observation until the inventory under it is accepted."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(release_drills.profile, "PRODUCTION_DRILL_DAYS", 1))
        self.enterContext(patch.object(release_drills.profile, "PRODUCTION_DRILL_MINUTES", 2))
        self.enterContext(patch.object(review, "floor_sha256_for_commit",
                                       return_value=review.read(review.FLOOR)[1]))
        self.deployment = deploy(self.root, armed=True)
        self.identity = {"commit": "b" * 40, "environment": "lab", "deployment_sha256": self.deployment.sha256}
        self.gates = [{"id": key, "result": {
            "candidate": self.identity, "outcome": "pass", "level": "deployed",
            "conditions": "observed", "evidence": "https://example.org/" + key,
        }} for key in acceptance.RELEASE_1A]
        stage(self.root, {"candidate": self.identity, "gates": self.gates}, armed=True)

    def run_cli(self, *extra):
        args = ["--deployment", self.root / "deployment", "--image-inventory", self.root / "images",
                "--environment", "lab", "--commit", self.identity["commit"], "--proofs", self.root,
                "--profile", "production", *extra]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = review.main([str(arg) for arg in args])
        return status, out.getvalue(), err.getvalue()

    def test_passing_observations_from_a_kind_cluster_do_not_qualify_any_claim(self):
        self.assertEqual(self.run_cli()[0], 0)
        stage_cluster(self.root, self.identity, *kind_cluster(armed=True))
        for extra in ((), ("--claim", "RC-3"), ("--claim", "RC-2"), ("--include-series",)):
            status, out, err = self.run_cli(*extra)
            self.assertEqual((status, out), (1, ""))
            self.assertIn("Observation review refused: cluster inventory refused: "
                          "3 node(s) were created by kind", err)
            self.assertIn("3 nodes share a running kernel", err)
        with self.assertRaisesRegex(ValueError, "cluster inventory refused"):
            review.collect(self.root, self.identity, self.deployment, self.gates)

    def test_no_claim_qualifies_on_images_the_signed_inventory_does_not_list(self):
        nodes, pods = inventory(armed=True)
        pods["items"][3]["status"]["containerStatuses"][0]["imageID"] = Containers.OTHER
        stage_cluster(self.root, self.identity, nodes, pods)
        for extra in ((), ("--claim", "RC-3")):
            status, out, err = self.run_cli(*extra)
            self.assertEqual((status, out), (1, ""))
            self.assertEqual(err, "Observation review refused: cluster inventory refused: "
                                  "processor/processor runs another image than the inventory lists\n")

    def test_a_test_environment_runs_the_images_of_its_build_as_well(self):
        nodes, pods = kind_cluster(armed=True)
        pods["items"][3]["status"]["containerStatuses"][0]["imageID"] = Containers.OTHER
        stage_cluster(self.root, self.identity, nodes, pods)
        write(self.root / "cluster", read(self.root / "cluster") | {"profile": "test-environment"})
        status, out, err = self.run_cli("--profile", "test-environment")
        self.assertEqual((status, out), (1, ""))
        self.assertEqual(err, "Observation review refused: cluster inventory refused: "
                              "processor/processor runs another image than the inventory lists\n")

    def test_the_image_inventory_must_be_the_one_the_manifest_names(self):
        saved = (self.root / "images").read_bytes()
        for change, reason in ((saved + b" ", "the manifest names another image inventory"),
                               (None, "missing or unreadable input")):
            (self.root / "images").unlink()
            if change is not None:
                (self.root / "images").write_bytes(change)
            status, out, err = self.run_cli("--claim", "RC-3")
            self.assertEqual((status, out), (1, ""))
            self.assertIn(reason, err)
            (self.root / "images").write_bytes(saved)
        self.assertEqual(self.run_cli("--claim", "RC-3")[0], 0)

    def test_the_inventory_is_required_and_pinned(self):
        for name in ("cluster", "cluster.nodes", "cluster.pods"):
            with self.subTest(missing=name):
                saved = (self.root / name).read_bytes()
                (self.root / name).unlink()
                status, out, err = self.run_cli("--claim", "RC-3")
                self.assertEqual((status, out), (1, ""))
                self.assertEqual(err, "Observation review refused: cluster missing or unreadable input\n")
                (self.root / name).write_bytes(b"")
                self.assertEqual(self.run_cli()[0], 1)
                (self.root / name).write_bytes(saved)
        self.assertEqual(self.run_cli()[0], 0)
        # Saving the accepted bytes again in another form is another file.
        for name in ("cluster.nodes", "cluster.pods"):
            saved = (self.root / name).read_bytes()
            (self.root / name).write_text(json.dumps(read(self.root / name), indent=1))
            status, _, err = self.run_cli()
            self.assertEqual(status, 1)
            self.assertIn("cluster inventory refused: capture digest mismatch", err)
            (self.root / name).write_bytes(saved)
        (self.root / "cluster.nodes").write_bytes(b'{"kind":"List","items":[],"items":[]}')
        self.assertEqual(self.run_cli()[0], 1)

    def test_qualification_requires_a_pod_list_even_when_the_file_is_pinned(self):
        index = read(self.root / "cluster")
        index["pods_sha256"] = write(self.root / "cluster.pods", None)
        write(self.root / "cluster", index)
        status, out, err = self.run_cli("--claim", "RC-3")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("expected the list printed by kubectl get pods", err)

    def test_the_record_must_be_for_this_candidate_and_nothing_else(self):
        index = read(self.root / "cluster")
        other = dict(self.identity, environment="rehearsal")
        for change in (
            lambda r: r.update(schema="tatarus.cluster-record.v2"),
            lambda r: r.update(scope="rehearsal"),
            lambda r: r.update(candidate=other),
            lambda r: r.update(candidate=None),
            lambda r: r.update(nodes_sha256=r["nodes_sha256"].upper()),
            lambda r: r.update(pods_sha256=r["nodes_sha256"]),
            lambda r: r.update(accepted=True),
            lambda r: r.pop("pods_sha256"),
        ):
            changed = copy.deepcopy(index)
            change(changed)
            write(self.root / "cluster", changed)
            with self.assertRaisesRegex(ValueError, "cluster inventory refused"):
                review.collect(self.root, self.identity, self.deployment, self.gates)
        write(self.root / "cluster", ["cluster"])
        with self.assertRaisesRegex(ValueError, "wrong cluster record"):
            review.collect(self.root, self.identity, self.deployment, self.gates)
        write(self.root / "cluster", index)
        self.assertEqual(review.collect(self.root, self.identity, self.deployment, self.gates,
                                        image_inventory=(self.root / "images").read_bytes())["cluster"]["nodes"], 3)


class CommandLine(unittest.TestCase):
    OMITTED = object()

    def run_cli(self, nodes, pods=OMITTED):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        args = ["--nodes", str(root / "nodes"), "--profile", "production"]
        (root / "nodes").write_bytes(nodes if isinstance(nodes, bytes) else json.dumps(nodes).encode())
        if pods is not self.OMITTED:
            (root / "pods").write_text(json.dumps(pods))
            args += ["--pods", str(root / "pods")]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cluster.main(args)
        return status, out.getvalue(), err.getvalue()

    def test_nonfinite_numbers_are_refused_but_quoted_names_are_valid(self):
        nodes, _ = inventory()
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                status, out, err = self.run_cli(dict(nodes, extra=float(token)))
                self.assertEqual((status, out), (1, ""))
                self.assertIn(f"unsupported JSON constant: {token}", err)
                self.assertEqual(self.run_cli(dict(nodes, extra=token))[0], 0)

    def test_explicit_null_is_not_a_node_only_check(self):
        nodes, _ = inventory()
        status, out, err = self.run_cli(nodes, None)
        self.assertEqual((status, out), (1, ""))
        self.assertIn("expected the list printed by kubectl get pods", err)

    def test_an_operator_can_check_an_inventory_before_collecting(self):
        nodes, pods = inventory()
        self.assertEqual(self.run_cli(nodes, pods),
                         (0, '{"log_replica_nodes": 3, "nodes": 3, "profile": "production"}\n', ""))
        self.assertEqual(self.run_cli(nodes), (0, '{"nodes": 3, "profile": "production"}\n', ""))
        status, out, err = self.run_cli(*kind_cluster())
        self.assertEqual((status, out), (1, ""))
        self.assertTrue(err.startswith("Cluster inventory refused: 3 node(s) were created by kind"))
        for raw in (b"", b"{", b"\xff", b'{"kind":"List","items":[],"kind":"List"}', b"[" * 100_000):
            status, out, err = self.run_cli(raw)
            self.assertEqual((status, out), (1, ""))
            self.assertTrue(err.startswith("Cluster inventory refused: "))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (root / "real").write_text(json.dumps(nodes))
        (root / "link").symlink_to(root / "real")
        (root / "directory").mkdir()
        os.mkfifo(root / "pipe")
        for name, reason in (("absent", "missing or unreadable input"), ("link", "missing or unreadable input"),
                             ("directory", "missing or unreadable input"), ("pipe", "expected a regular file")):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(cluster.main(["--nodes", str(root / name), "--profile", "production"]), 1)
            self.assertEqual((out.getvalue(), err.getvalue()), ("", f"Cluster inventory refused: {reason}\n"))
        with patch.object(cluster, "MAX_REPORT_BYTES", 64):
            self.assertEqual(self.run_cli(nodes)[2], "Cluster inventory refused: inventory exceeds 32 MiB\n")


if __name__ == "__main__":
    unittest.main()
