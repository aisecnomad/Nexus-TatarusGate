"""A rehearsal cluster's inventory is refused; three machines with a log replica each pass."""

import contextlib
import copy
import hashlib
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
from test_qualify_1a import inventory, pod, read, stage, stage_cluster, write


def kind_cluster(name="tatarus-review"):
    """What one control plane and two workers made by kind report: one kernel, one board."""
    names = (f"{name}-control-plane", f"{name}-worker", f"{name}-worker2")
    nodes, pods = inventory(names)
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
        self.assertEqual(self.refused(lambda p: p.append(pod("gateway-wal-3", "north"))), found + "4")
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


class Qualifier(unittest.TestCase):
    """The qualifier reads no observation until the inventory under it is accepted."""

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(release_drills.profile, "PRODUCTION_DRILL_DAYS", 1))
        self.enterContext(patch.object(release_drills.profile, "PRODUCTION_DRILL_MINUTES", 2))
        self.enterContext(patch.object(review, "floor_sha256_for_commit",
                                       return_value=review.read(review.FLOOR)[1]))
        (self.root / "manifest").write_bytes(b"manifest")
        self.identity = {"commit": "b" * 40, "environment": "lab",
                         "deployment_sha256": hashlib.sha256(b"manifest").hexdigest()}
        self.gates = [{"id": key, "result": {
            "candidate": self.identity, "outcome": "pass", "level": "deployed",
            "conditions": "observed", "evidence": "https://example.org/" + key,
        }} for key in acceptance.RELEASE_1A]
        stage(self.root, {"candidate": self.identity, "gates": self.gates})

    def run_cli(self, *extra):
        args = ["--deployment", self.root / "manifest", "--environment", "lab",
                "--commit", self.identity["commit"], "--proofs", self.root,
                "--profile", "production", *extra]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = review.main([str(arg) for arg in args])
        return status, out.getvalue(), err.getvalue()

    def test_passing_observations_from_a_kind_cluster_do_not_qualify_any_claim(self):
        self.assertEqual(self.run_cli()[0], 0)
        stage_cluster(self.root, self.identity, *kind_cluster())
        for extra in ((), ("--claim", "RC-7"), ("--claim", "RC-2"), ("--include-series",)):
            status, out, err = self.run_cli(*extra)
            self.assertEqual((status, out), (1, ""))
            self.assertIn("Observation review refused: cluster inventory refused: "
                          "3 node(s) were created by kind", err)
            self.assertIn("3 nodes share a running kernel", err)
        with self.assertRaisesRegex(ValueError, "cluster inventory refused"):
            review.collect(self.root, self.identity, self.gates)

    def test_the_inventory_is_required_and_pinned(self):
        for name in ("cluster", "cluster.nodes", "cluster.pods"):
            with self.subTest(missing=name):
                saved = (self.root / name).read_bytes()
                (self.root / name).unlink()
                status, out, err = self.run_cli("--claim", "RC-7")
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
        status, out, err = self.run_cli("--claim", "RC-7")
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
                review.collect(self.root, self.identity, self.gates)
        write(self.root / "cluster", ["cluster"])
        with self.assertRaisesRegex(ValueError, "wrong cluster record"):
            review.collect(self.root, self.identity, self.gates)
        write(self.root / "cluster", index)
        self.assertEqual(review.collect(self.root, self.identity, self.gates)["cluster"]["nodes"], 3)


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
