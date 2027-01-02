"""Offline tests for the bounded, one-replica-at-a-time failover exercise."""

import contextlib
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claim_failover as failover


FIRST_TXN = "del-00000000-0000-4000-8000-000000000001"
NEW_TXN = "del-00000000-0000-4000-8000-000000000002"


class Failover(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(TemporaryDirectory(prefix="tatarus-kind-diagnostic-")))
        self.fixture = private / "fixture"
        (private / "kubeconfig").touch(mode=0o600)
        self.fixture.mkdir(mode=0o700)
        (self.fixture / "records.json").write_text(json.dumps([{"body": "secret"}]))
        self.cluster = "tg-read-0123456789abcdef"
        self.kube = failover.diagnostic.cluster_kube(private / "kubeconfig", "kind-" + self.cluster)
        self.nodes = {f"{self.cluster}-{suffix}": str(i + 1) * 64
                      for i, suffix in enumerate(("control-plane", "worker", "worker2"))}
        self.tasks = {str(i + 1) * 64: ch * 64 for i, ch in enumerate("abc")}
        self.uids = {f"r1a-wal-{i}-0": f"private-{i}" for i in range(3)}
        self.paused = set()
        self.changes = []
        self.probes = []
        self.private = {
            "root_status": 200, "gateway_status": 200, "record_id_matched": True, "record_content_matched": True,
            "extra": "secret",
        }, 100
        self.client = self.enterContext(patch.object(failover.diagnostic, "commissioned_client",
                                                     return_value=self.private))
        self.output = self.enterContext(patch.object(failover.commission, "bounded_output", side_effect=self.command))

    def command(self, cmd, limit, timeout):
        self.assertLessEqual(limit, 1 << 20)
        self.assertLessEqual(timeout, 15)
        if cmd[:2] == ("docker", "ps"):
            self.assertIn(f"label=io.x-k8s.kind.cluster={self.cluster}", cmd)
            return 0, "".join(f"{name} {ident}\n" for name, ident in self.nodes.items()).encode()
        if cmd[:2] == ("docker", "exec"):
            node = cmd[2]
            task = self.tasks[node]
            if cmd[3] == "crictl":
                self.assertEqual(cmd[4:], ("inspect", task))
                name = list(self.uids)[list(self.tasks).index(node)]
                return 0, json.dumps({"status": {
                    "state": "CONTAINER_RUNNING", "id": task, "metadata": {"name": "wal"},
                    "labels": {"io.kubernetes.pod.namespace": "commissioned-read", "io.kubernetes.pod.name": name,
                               "io.kubernetes.pod.uid": self.uids[name]},
                }}).encode()
            self.assertEqual(cmd[3:9], ("ctr", "--namespace", "k8s.io", "--timeout", "10s", "tasks"))
            if cmd[9:] == ("list",):
                state = "PAUSED" if task in self.paused else "RUNNING"
                return 0, f"TASK PID STATUS\n{task} 189 {state}\n".encode()
            self.assertEqual(cmd[10:], (task,))
            if cmd[9] == "pause":
                self.assertFalse(self.paused)
                self.paused.add(task)
            else:
                self.assertEqual(cmd[9], "resume")
                self.paused.remove(task)
            self.changes.append((cmd[9], task))
            return 0, b""
        if cmd[9] == "get":
            self.assertEqual(cmd[:9], (*self.kube, "--namespace", "commissioned-read"))
            name = cmd[11]
            index = list(self.uids).index(name)
            node = list(self.nodes)[index]
            pod = {"metadata": {"namespace": "commissioned-read", "name": name, "uid": self.uids[name],
                                "labels": {"app.kubernetes.io/component": "wal", "tatarusgate.io/replica": str(index)}},
                   "spec": {"nodeName": node,
                            "containers": [{"name": "wal", "command": ["/usr/local/bin/tatarus-wald"]}]},
                   "status": {"containerStatuses": [{"containerID": "containerd://" + self.tasks[self.nodes[node]],
                                                     "ready": True, "state": {"running": {}}, "name": "wal",
                                                     "restartCount": 0}]}}
            return 0, json.dumps(pod).encode()
        self.assertEqual(cmd[:9], (*self.kube, "--namespace", "commissioned-observers"))
        self.assertEqual(cmd[9:-1], ("exec", "r1a-auditor", "-c", "reader", "--",
                                     "python3", "-I", "-B", "-c", failover.TLS_PROBE))
        i = [f"r1a-wal-{k}.commissioned-read.svc.cluster.local" for k in range(3)].index(cmd[-1])
        task = list(self.tasks.values())[i]
        self.probes.append((task, task in self.paused))
        return 0, b"timeout\n" if task in self.paused else b"handshake\n"

    def exercise(self):
        return failover.run(self.kube, self.fixture, self.uids)

    def test_restart_requires_one_new_process_and_a_verified_read(self):
        original, replacement = ("node", "original"), ("node", "replacement")
        self.client.side_effect = [
            (dict(self.private[0], txn=FIRST_TXN), 7),
            (None, 2),
            (dict(self.private[0], txn=NEW_TXN), 3),
        ]
        with patch.object(failover, "_target", side_effect=[original, original, ValueError(), replacement,
                                                            replacement, replacement]) as target, \
                patch.object(failover, "_output") as command, \
                patch.object(failover, "_nodes", return_value=self.nodes), \
                patch.object(failover.time, "sleep"):
            result = failover.token_service_restart(self.kube, self.fixture, self.uids)
        command.assert_called_once_with("docker", "exec", "node", "crictl", "stop", "--timeout", "2", "original")
        self.assertEqual(target.call_args.kwargs, {"restarts": 1})
        self.assertTrue(result["same_pod"] and result["fresh_authorized_read"])
        self.assertGreater(result["elapsed_until_verified_ns"], 0)
        for call in self.client.call_args_list:
            self.assertIn("--report-transaction", call.args)
            self.assertLessEqual(call.kwargs["timeout"], 45)
        for private in (FIRST_TXN, NEW_TXN, "secret", "private"):
            self.assertNotIn(private, json.dumps(result))

    def test_restart_refuses_to_stop_if_the_original_target_changed(self):
        self.client.return_value = (dict(self.private[0], txn=FIRST_TXN), 1)
        with patch.object(failover, "_target", side_effect=[("node", "old"), ("node", "different")]), \
                patch.object(failover, "_output") as command, patch.object(failover, "_nodes"):
            with self.assertRaises(ValueError):
                failover.token_service_restart(self.kube, self.fixture, self.uids)
        command.assert_not_called()

    def test_echoed_or_invalid_transaction_cannot_establish_recovery(self):
        original, replacement = ("node", "original"), ("node", "replacement")
        for observed in (FIRST_TXN, FIRST_TXN + "\n", None):
            self.client.side_effect = [(dict(self.private[0], txn=txn), 1) for txn in (FIRST_TXN, observed)]
            with (self.subTest(observed=observed), patch.object(failover, "_nodes"),
                  patch.object(failover, "_target", side_effect=[original, original, replacement]),
                  patch.object(failover, "_output") as command, self.assertRaises(ValueError) as error):
                failover.token_service_restart(self.kube, self.fixture, self.uids)
            self.assertNotIn(FIRST_TXN, str(error.exception))
            command.assert_called_once()

    def test_recovery_read_uses_the_remaining_time_after_the_container_is_ready(self):
        original, replacement = ("node", "original"), ("node", "replacement")
        self.client.side_effect = [(dict(self.private[0], txn=txn), 1) for txn in (FIRST_TXN, NEW_TXN)]
        second = 1_000_000_000
        with (patch.object(failover, "_nodes"), patch.object(failover, "_output"),
              patch.object(failover, "_target", side_effect=[original, original, replacement, replacement]),
              patch.object(failover.time, "monotonic_ns", side_effect=[0, second, 114 * second, 115 * second])):
            result = failover.token_service_restart(self.kube, self.fixture, self.uids)
        self.assertEqual(self.client.call_args.kwargs["timeout"], 6)
        self.assertEqual(result["elapsed_until_verified_ns"], 115 * second)

    def test_token_task_requires_the_commissioned_pod_its_writable_state_and_matching_cri(self):
        node, node_id = next(iter(self.nodes.items()))
        name, uid, task = "r1a-tokend-0", "original-token-uid", "a" * 64
        self.uids[name] = uid
        claim = {"claimName": "state-r1a-tokend-0"}
        state = {"name": "state", "persistentVolumeClaim": claim}
        mount = {"name": "state", "mountPath": "/var/lib/tatarus/private", "subPath": "private"}
        spec = {"name": "tokend", "command": ["/usr/local/bin/tatarus-tokend"], "volumeMounts": [mount]}
        status = {"containerID": "containerd://" + task, "name": "tokend", "ready": True,
                  "state": {"running": {}}, "restartCount": 1}
        meta = {"name": name, "namespace": failover.commission.NAMESPACE, "uid": uid,
                "labels": {"app.kubernetes.io/component": "tokend"}}
        pod = {"metadata": meta, "spec": {"containers": [spec], "volumes": [state], "nodeName": node},
               "status": {"containerStatuses": [status]}}
        labels = {"io.kubernetes.pod.uid": uid, "io.kubernetes.pod.name": name,
                  "io.kubernetes.pod.namespace": failover.commission.NAMESPACE}
        cri = {"status": {"id": task, "metadata": {"name": "tokend"}, "state": "CONTAINER_RUNNING",
                          "labels": labels}}
        ns = failover.diagnostic.namespaced(self.kube)

        def observe(command, limit, timeout):
            if command == (*ns, "get", "pod", name, "-o", "json"):
                return 0, json.dumps(pod).encode()
            self.assertEqual(command, ("docker", "exec", node_id, "crictl", "inspect", task))
            return 0, json.dumps(cri).encode()

        self.output.side_effect = observe
        self.assertEqual(failover._target(ns, self.nodes, self.uids, "tokend", restarts=1), (node_id, task))
        for obj, changed in ((meta, {"uid": "other"}), (status, {"restartCount": True}),
                             (status, {"restartCount": 2}), (spec, {"command": ["/other"]}),
                             (state, {"persistentVolumeClaim": {}}), (mount, {"readOnly": True}),
                             (mount, {"subPath": "other"}), (mount, {"subPathExpr": "private"}),
                             (mount, {"mountPath": "/var/lib/tatarus"}),
                             (spec, {"volumeMounts": [mount, {"name": "state", "mountPath": "/var/lib/tatarus"}]}),
                             (spec, {"volumeMounts": [mount, dict(mount, name="other")]}),
                             (claim, {"readOnly": True}), (labels, {"io.kubernetes.pod.uid": "other"}),
                             (cri["status"], {"id": "b" * 64})):
            with self.subTest(changed=changed), patch.dict(obj, changed), self.assertRaises((ValueError, KeyError)):
                failover._target(ns, self.nodes, self.uids, "tokend", restarts=1)

    def test_each_outage_has_a_probe_on_both_sides_and_a_recovery(self):
        observed = self.exercise()
        self.assertEqual(observed, {"scope": "single-wal-pause", "replicas_exercised": 3,
                                    "reads_during_pause": 3, "reads_after_resume": 3})
        self.assertEqual(self.client.call_count, 6)
        self.assertEqual(self.changes, [(op, task) for task in self.tasks.values() for op in ("pause", "resume")])
        for task in self.tasks.values():
            self.assertEqual([state for ident, state in self.probes if ident == task], [False, True, True, False])
        self.assertFalse(self.paused)

    def test_failed_reads_are_counted_once_and_no_caller_data_is_exported(self):
        wrong, _ = self.private
        self.client.side_effect = [self.private, self.private, subprocess.TimeoutExpired("private", 45),
                                   self.private, (None, 4), (dict(wrong, record_content_matched=False), 5)]
        observed = self.exercise()
        self.assertEqual(observed["reads_during_pause"], 1)
        self.assertEqual(observed["reads_after_resume"], 2)
        self.assertNotIn("private", json.dumps(observed))
        self.assertNotIn("secret", json.dumps(observed))
        self.assertEqual(self.client.call_count, 6)
        self.assertFalse(self.paused)

    def test_collects_the_normal_and_each_verified_pause_with_every_outcome_in_p99(self):
        rows = [[ns, "ok"] for ns in range(98, 0, -1)] + [[100, "timeout"], [99, "failed"]]
        states = []

        def observe(kube, fixture, uids, *options, **kwargs):
            self.assertEqual((kube, fixture, uids), (self.kube, self.fixture, self.uids))
            if "--sample-read-latency" in options:
                states.append(set(self.paused))
                if self.paused:
                    self.assertIn("--paused-batch", options)
                    start = (len(states) - 2) % 5 * 20
                    return {"samples": rows[start:start+20]}, 500
                self.assertNotIn("--paused-batch", options)
                self.assertEqual(options[options.index("--record-body-sha256") + 1],
                                 failover.diagnostic.sha256_bytes(b"secret"))
                return {"samples": rows}, 500
            return self.private

        self.client.side_effect = observe
        result = failover.run(self.kube, self.fixture, self.uids, measure_latency=True)
        self.assertEqual(states, [set(), *[{task} for task in self.tasks.values() for _ in range(5)]])
        self.assertEqual(result["read_latency"]["paused_batches_per_replica"], 5)
        self.assertEqual(result["read_latency"]["samples_per_pause"], 20)
        self.assertEqual(result["reads_during_pause"], 3)
        self.assertEqual(result["reads_after_resume"], 3)
        self.assertEqual(self.changes, [(op, task) for task in self.tasks.values()
                                       for _ in range(5) for op in ("pause", "resume")])
        for task in self.tasks.values():
            self.assertEqual([state for ident, state in self.probes if ident == task],
                             [False] + [True, True, False] * 5)
        conditions = result["read_latency"]["conditions"]
        self.assertEqual(set(conditions), {"normal", "wal-0", "wal-1", "wal-2"})
        for observed in conditions.values():
            self.assertEqual(observed, {"samples": rows, "p99_ns": 99, "successes": 98})
        self.assertFalse(self.paused)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("secret", json.dumps(result))

    def test_one_failed_read_in_a_later_batch_fails_that_replica(self):
        observed = 0

        def observe(*args, **kwargs):
            nonlocal observed
            if "--sample-read-latency" in args:
                count = 20 if "--paused-batch" in args else 100
                return {"samples": [[1, "ok"] for _ in range(count)]}, 1
            observed += 1
            return (None, 1) if observed in (7, 28) else self.private

        self.client.side_effect = observe
        result = failover.run(self.kube, self.fixture, self.uids, measure_latency=True)
        self.assertEqual(observed, 30)
        self.assertEqual(result["reads_during_pause"], 2)
        self.assertEqual(result["reads_after_resume"], 2)
        self.assertFalse(self.paused)

    def test_second_paused_tls_probe_remains_mandatory_after_sampling(self):
        def missing(command, *args):
            answer = self.command(command, *args)
            if self.paused and "reader" in command and self.client.call_count == 3:
                return 1, b"private"
            return answer

        self.output.side_effect = missing
        self.client.side_effect = [({"samples": [[1, "ok"]] * 100}, 1), self.private,
                                   ({"samples": [[1, "ok"]] * 20}, 1)]
        with self.assertRaisesRegex(RuntimeError, "paused TLS probe after reads$") as caught:
            failover.run(self.kube, self.fixture, self.uids, measure_latency=True)
        self.assertIsNone(caught.exception.__context__)
        self.assertFalse(self.paused)
        self.assertEqual(self.changes, [("pause", "a" * 64), ("resume", "a" * 64)])

    def test_post_batch_faults_identify_only_the_public_phase_and_always_resume(self):
        rows = [[1, "ok"] for _ in range(100)]
        cases = (
            ("peer", None, "other replica states after reads"),
            ("probe", (1, b"connect-timeout\n"), "paused TLS probe after reads (TCP connect timed out)"),
            ("probe", (1, b"connect-error\n"), "paused TLS probe after reads (DNS or TCP connection failed)"),
            ("probe", (0, b"connect-timeout\n"), "paused TLS probe after reads"),
            ("probe", (1, b"timeout\n"), "paused TLS probe after reads"),
            ("probe", (1, b"private"), "paused TLS probe after reads"),
            ("probe", (0, b"handshake\n"), "paused TLS probe after reads"),
        )
        for fault, response, stage in cases:
            with self.subTest(fault=fault, stage=stage, response=response):
                self.client.reset_mock()
                paused = ({"samples": rows[:20]}, 1)
                self.client.side_effect = [({"samples": rows}, 1), self.private, paused, self.private,
                                           self.private, paused]

                def check(command, *args, fault=fault, response=response):
                    result = self.command(command, *args)
                    if self.client.call_count == 6 and self.paused:
                        if fault == "peer" and command[-1] == "list":
                            raise RuntimeError("private")
                        if fault == "probe" and "reader" in command:
                            return response
                    return result

                self.output.side_effect = check
                with self.assertRaises(RuntimeError) as caught:
                    failover.run(self.kube, self.fixture, self.uids, measure_latency=True)
                expected = f"WAL failover diagnostic failed during wal-0 batch 2/5 {stage}"
                self.assertEqual(str(caught.exception), expected)
                self.assertIsNone(caught.exception.__context__)
                self.assertFalse(self.paused)
                self.assertEqual(self.changes[-2:], [("pause", "a" * 64), ("resume", "a" * 64)])

    def test_incomplete_or_unsanitized_sample_aborts_and_resumes_the_paused_wal(self):
        rows = [[1, "ok"] for _ in range(100)]
        for bad in ({"samples": rows[:19]}, {"samples": rows[:20], "bearer": "private"},
                    {"samples": [*rows[:19], [True, "ok"]]}, {"samples": [*rows[:19], [1, "private"]]},
                    subprocess.TimeoutExpired("private", 180)):
            self.client.side_effect = [({"samples": rows}, 1), self.private,
                                       bad if isinstance(bad, Exception) else (bad, 1)]
            with self.subTest(payload=type(bad)), self.assertRaises(RuntimeError) as caught:
                failover.run(self.kube, self.fixture, self.uids, measure_latency=True)
            suffix = " (command timed out)" if isinstance(bad, subprocess.TimeoutExpired) else ""
            expected = "WAL failover diagnostic failed during wal-0 batch 1/5 read latency during verified pause"
            self.assertEqual(str(caught.exception), expected + suffix)
            self.assertIsNone(caught.exception.__context__)
            self.assertFalse(self.paused)
            self.assertEqual(self.changes[-2:], [("pause", "a" * 64), ("resume", "a" * 64)])

    def test_no_other_cluster_or_command_arguments(self):
        original = self.kube
        for altered in (original + ["--context", "other"], original[:4] + ["kind-production"] + original[5:],
                        original[:2] + [Path("/other/kubeconfig")] + original[3:]):
            self.kube = altered
            with self.assertRaises(RuntimeError):
                self.exercise()
        self.output.assert_not_called()

    def test_pr_read_installation_only_and_private_config(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="tatarus-kind-read-")))
        for child in ("read", "denial"):
            private = root / child
            (private / "fixture").mkdir(mode=0o700, parents=True)
            private.chmod(0o700)
            config = private / "kubeconfig"
            config.touch(mode=0o600)
            kube = failover.diagnostic.cluster_kube(config, self.kube[4])
            if child == "read":
                self.assertEqual(failover._nodes(kube, private / "fixture"), self.nodes)
                config.chmod(0o644)
            with self.assertRaises(ValueError):
                failover._nodes(kube, private / "fixture")

    def test_cri_must_confirm_the_pod_uid(self):
        def replaced(command, *args):
            code, raw = self.command(command, *args)
            if "crictl" in command:
                raw = raw.replace(b"private-", b"changed-")
            return code, raw
        self.output.side_effect = replaced
        with self.assertRaises(RuntimeError):
            self.exercise()
        self.assertEqual(self.changes, [])

    def test_no_read_on_inconclusive_outage_and_resume_even_if_pause_timed_out(self):
        for mode in ("pause timeout", "still serving", "bad probe"):
            def inconclusive(command, *args):
                result = self.command(command, *args)
                if self.paused:
                    if "pause" in command and mode == "pause timeout":
                        raise subprocess.TimeoutExpired("private", 15)
                    if "reader" in command:
                        return (0, b"handshake\n") if mode == "still serving" else (1, b"timeout\n")
                return result
            self.output.side_effect = inconclusive
            with self.subTest(mode=mode), self.assertRaises(RuntimeError) as caught:
                self.exercise()
            self.assertIsNone(caught.exception.__context__)
            self.assertFalse(self.paused)
            self.assertEqual(self.changes[-1][0], "resume")
        self.client.assert_not_called()

    def test_ambiguous_restore_fails_closed_without_exposing_a_subprocess_error(self):
        def broken(command, *args):
            result = self.command(command, *args)
            if "pause" in command:
                raise subprocess.TimeoutExpired("private", 15)
            if "resume" in command:
                return 1, b"secret"
            return result
        self.output.side_effect = broken
        with self.assertRaises(RuntimeError) as caught:
            self.exercise()
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(len(self.changes), 2)
        self.client.assert_not_called()

    def test_synchronous_pause_failure_on_running_task_preserves_pause_stage(self):
        def unpaused(command, *args):
            if "pause" in command:
                return 1, b"private"
            if "resume" in command:
                return 1, b"cannot resume running task"
            return self.command(command, *args)
        self.output.side_effect = unpaused
        with self.assertRaisesRegex(RuntimeError, "during pause$") as caught:
            self.exercise()
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(self.changes, [])
        self.client.assert_not_called()

    def test_unconfirmed_recovery_stops_before_another_pause(self):
        def broken(command, *args):
            result = self.command(command, *args)
            if len(self.changes) == 2 and "reader" in command:
                return 0, b"timeout\n"
            return result
        self.output.side_effect = broken
        with self.assertRaises(RuntimeError):
            self.exercise()
        self.assertEqual(len(self.changes), 2)
        self.assertEqual(self.client.call_count, 1)

    def test_tls_probe_requires_a_connected_socket_before_counting_a_timeout(self):
        with patch.object(sys, "argv", ["-", "r1a-wal-0"]), patch.object(socket, "create_connection") as connect:
            conn = connect.return_value.__enter__.return_value
            for first, expected in ((bytes([22]), "handshake"), (TimeoutError(), "timeout")):
                conn.recv.side_effect = [first]
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    exec(failover.TLS_PROBE, {})
                self.assertEqual(output.getvalue().strip(), expected)
                self.assertTrue(conn.sendall.call_args.args[0].startswith(bytes([22])))
            for fault, marker in ((TimeoutError("private"), "connect-timeout"),
                                  (OSError("secret"), "connect-error")):
                connect.side_effect = fault
                output = io.StringIO()
                with self.subTest(marker=marker), contextlib.redirect_stdout(output):
                    with self.assertRaises(SystemExit) as caught:
                        exec(failover.TLS_PROBE, {})
                self.assertEqual(caught.exception.code, 1)
                self.assertEqual(output.getvalue(), marker + "\n")
