"""Offline checks for the loopback read exercise and its failure paths."""

import base64
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "deploy/rehearsal/commission"))
import local_read as rig


class LocalRead(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ports = {name: i for i, name in enumerate(rig.kind_read.ROLES, 12000)}

    def test_root_authority_observed_at_the_token_service(self):
        claims = {"iss": "https://tokens.dev.example", "aud": "https://refund-agent.internal/a2a",
                  "scope": "a2a:invoke", "txn": "t1", "hops_left": 2, "pod_uid": "agent",
                  "sub": "spiffe://drill.example/ns/finance/sa/scheduler",
                  "cnf": {"x5t#S256": "binding"}, "exp": 160, "iat": 100}

        def observe(**edits):
            payload = base64.urlsafe_b64encode(json.dumps(claims | edits).encode()).decode().rstrip("=")
            return rig.observe_root(f"Bearer header.{payload}.signature", "agent", "binding")

        self.assertEqual(observe(), "t1")
        for change in ({"aud": "other"}, {"hops_left": 3}, {"txn": ""}, {"cnf": {}}, {"scope": "records:read"},
                       {"exp": 161}, {"exp": 100}, {"iat": 100.0}, {"sub": "other"}, {"act": {}}, {"pod_uid": "x"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                observe(**change)

    def test_quorum_loss_and_connector_outage_only_count_for_the_expected_reason(self):
        data = {"reason": "dependency_unavailable", "stage": "gate4"}
        result = json.dumps({"error": {"data": data}})
        self.assertEqual(rig.refusal(result, "dependency_unavailable", "gate4"), data)
        for reason, stage in (("record_unavailable", "gate4"), ("dependency_unavailable", "gate7")):
            with self.subTest(reason=reason, stage=stage), self.assertRaises(ValueError):
                rig.refusal(result, reason, stage)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "requires the traceability PyYAML wheel")
    def test_buffered_loopback_route_keeps_distinct_peer_and_client_identities(self):
        identities = self.root / "test: keys #1"
        ids = rig.kind_read.values(None, None, "a" * 64, "b" * 64)["identities"]
        resources = rig.bootstrap(identities, self.ports, ids)["static_resources"]
        listener, = resources["listeners"]
        chain, = listener["filter_chains"]
        self.assertEqual(listener["address"]["socket_address"],
                         {"address": "127.0.0.1", "port_value": self.ports["gateway"]})
        self.assertIs(chain["transport_socket"]["typed_config"]["require_client_certificate"], True)
        manager, = chain["filters"]
        auth, processor, router = manager["typed_config"]["http_filters"]
        self.assertEqual([item["name"] for item in (auth, processor, router)],
                         ["envoy.filters.http." + name for name in ("ext_authz", "ext_proc", "router")])
        for item in (auth, processor):
            self.assertIs(item["typed_config"]["failure_mode_allow"], False)
        self.assertEqual(processor["typed_config"]["processing_mode"]["request_body_mode"], "BUFFERED")

        def check_tls(item, role, peer):
            tls = item["transport_socket"]["typed_config"]["common_tls_context"]
            cert, = tls["tls_certificates"]
            self.assertEqual(cert["private_key"]["filename"], str(identities / role / "tls.key"))
            self.assertEqual(cert["certificate_chain"]["filename"], str(identities / role / "tls.crt"))
            san, = tls["validation_context"]["match_typed_subject_alt_names"]
            self.assertEqual(san, {"san_type": "URI", "matcher": {"exact": ids[peer]}})

        check_tls(chain, "gateway", "agent")
        gate, records = resources["clusters"]
        for item, name, client, peer in ((gate, "gate", "gateway", "processor"),
                                         (records, "records", "envoy-client", "connector")):
            self.assertEqual((item["name"], item["type"]), (name, "STATIC"))
            endpoint, = item["load_assignment"]["endpoints"]
            upstream, = endpoint["lb_endpoints"]
            self.assertEqual(upstream["endpoint"]["address"]["socket_address"],
                             {"address": "127.0.0.1", "port_value": self.ports[peer]})
            check_tls(item, client, peer)

    def configure(self, data):
        path = self.root / "inputs/configs/tokend/tokend.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data))
        return json.loads(rig.configure(self.root, self.ports, "tokend", path.name).read_text())

    def test_remap_paths_even_inside_service_references(self):
        config = self.configure({
            "bind": "127.0.0.1:8443",
            "state_dir": "/var/lib/tatarus/private",
            "receipt_wal": {"node_key": "/run/tatarus/identity/node.key",
                            "replicas": [{"host": "r1a-wal-1", "port": 8443}]},
            "revocation": {"host": "r1a-revocation", "port": 8443,
                           "entry_key": "/run/tatarus/config/entry.pub"},
        })
        self.assertEqual(config["bind"], f"127.0.0.1:{self.ports['tokend']}")
        self.assertEqual(config["state_dir"], str(self.root / "private/tokend"))
        self.assertEqual(config["receipt_wal"], {
            "node_key": str(self.root / "inputs/secrets/tokend/node.key"),
            "replicas": [{"host": "127.0.0.1", "port": self.ports["wal-1"]}],
        })
        self.assertEqual(config["revocation"], {
            "host": "127.0.0.1", "port": self.ports["revocation"],
            "entry_key": str(self.root / "inputs/configs/tokend/entry.pub"),
        })

    def test_refuse_unexpected_runtime_paths_and_hosts(self):
        for item in ({"host": "other", "port": 8443}, {"entry_key": "/other/key"},
                     {"entry_key": "/run/tatarus/config/../secrets/key"}):
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.configure({"revocation": item})

    def test_startup_failure_reaps_all_started_processes_and_removes_private_inputs(self):
        def generate(args, *, env, **kwargs):
            if args[1] == "generate-local":
                root = Path(env["FIXTURE_OUTPUT"])
                (root / "private").mkdir()
                for pin in ("trust-root-sha256.txt", "wal-access-sha256.txt"):
                    (root / pin).write_text("a" * 64)

        (self.root / "tatarus-connector").write_bytes(b"test")
        first, second = mock.Mock(), mock.Mock()
        first.poll.return_value = second.poll.return_value = None
        second.wait.side_effect = [subprocess.TimeoutExpired("wal", 5), 0]
        with (mock.patch.object(rig.socket, "socket"),
              mock.patch.object(rig.subprocess, "run", side_effect=generate),
              mock.patch.object(rig.subprocess, "Popen", side_effect=[first, second]) as start,
              mock.patch.object(rig, "configure", return_value="config.json"),
              mock.patch.object(rig, "wait_for", side_effect=[None, ValueError("startup failure")]),
              self.assertRaisesRegex(ValueError, "startup failure")):
            rig.capture(self.root, self.root / "fixture", self.root / "envoy")
        self.assertFalse(start.call_args.kwargs["cwd"].exists())
        first.terminate.assert_called_once()
        first.wait.assert_called_once()
        second.terminate.assert_called_once()
        second.kill.assert_called_once()
        self.assertEqual(second.wait.call_count, 2)

    def test_startup_rejects_dead_process_even_with_a_ready_socket(self):
        process = mock.Mock(returncode=1)
        process.poll.return_value = 1
        with mock.patch.object(rig.socket, "create_connection") as connect:
            with self.assertRaisesRegex(ValueError, "stopped during startup"):
                rig.wait_for(process, "gateway", self.ports["gateway"], self.root / "records.sock")
            connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
