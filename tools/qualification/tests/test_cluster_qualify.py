"""Unit and adversarial tests for tools/qualification/cluster_qualify.py."""

from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for folder in (ROOT / "tools" / "qualification", ROOT / "tools" / "traceability", ROOT / "tools" / "ci"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import cluster_qualify as cq  # noqa: E402
import qualify_1a  # noqa: E402
import revocation_capture  # noqa: E402


def _make_nodes(count: int = 3, *, kind: bool = False, share_boot: bool = False) -> bytes:
    items = []
    for i in range(count):
        items.append({
            "kind": "Node",
            "metadata": {"name": f"worker-{i}"},
            "spec": {"providerID": f"kind://docker/r1a/worker-{i}" if kind else f"gce://proj/zone/worker-{i}"},
            "status": {
                "conditions": [{"type": "Ready", "status": "True"}],
                "nodeInfo": {
                    "kubeletVersion": "v1.31.2",
                    "containerRuntimeVersion": "containerd://1.7.23",
                    "kernelVersion": "6.8.0-49-generic",
                    "bootID": "shared-boot" if share_boot else f"boot-{i}",
                    "machineID": f"machine-{i}",
                    "systemUUID": f"uuid-{i}",
                },
            },
        })
    return json.dumps({"kind": "List", "items": items}).encode("utf-8")


def _make_pods(nodes: tuple[str, ...] = ("worker-0", "worker-1", "worker-2")) -> bytes:
    items = []
    for i, node in enumerate(nodes):
        items.append({
            "kind": "Pod",
            "metadata": {
                "name": f"r1a-wal-{i}-0",
                "namespace": "tatarusgate",
                "labels": {"app.kubernetes.io/component": "wal"},
            },
            "spec": {"nodeName": node},
            "status": {"phase": "Running"},
        })
    return json.dumps({"kind": "List", "items": items}).encode("utf-8")


class ClusterQualifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.commit = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True
        ).strip()

    def test_command_requires_production_profile_before_accessing_cluster(self):
        args = ["preflight", "--commit", self.commit, "--deployment", "manifest",
                "--environment", "prod", "--proofs", "proofs"]
        with patch.object(cq, "_run_kubectl") as kubectl, patch.object(sys, "stderr"):
            for profile in ([], ["--profile", "test-environment"]):
                with self.assertRaises(SystemExit):
                    cq.main(args + profile)
            kubectl.assert_not_called()

    def test_preflight_accepts_three_distinct_nodes_and_refuses_kind_or_shared_kernel(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "deployment.yaml"
            manifest.write_text("apiVersion: v1\nkind: ConfigMap\n", encoding="utf-8")
            proofs = root / "proofs"

            # Refuses kind://
            with self.assertRaisesRegex(ValueError, "kind"):
                cq.preflight_cluster(
                    commit=self.commit,
                    deployment=manifest,
                    environment="prod-eval",
                    proofs=proofs,
                    namespace="tatarusgate",
                    nodes_bytes=_make_nodes(3, kind=True),
                    pods_bytes=_make_pods(),
                )

            # Refuses shared bootID (containers on one host)
            with self.assertRaisesRegex(ValueError, "bootID"):
                cq.preflight_cluster(
                    commit=self.commit,
                    deployment=manifest,
                    environment="prod-eval",
                    proofs=proofs,
                    namespace="tatarusgate",
                    nodes_bytes=_make_nodes(3, share_boot=True),
                    pods_bytes=_make_pods(),
                )

            # Refuses co-located WAL replicas
            with self.assertRaisesRegex(ValueError, "node"):
                cq.preflight_cluster(
                    commit=self.commit,
                    deployment=manifest,
                    environment="prod-eval",
                    proofs=proofs,
                    namespace="tatarusgate",
                    nodes_bytes=_make_nodes(3),
                    pods_bytes=_make_pods(("worker-0", "worker-0", "worker-1")),
                )

            # Accepts genuine 3 distinct machines with 3 WAL pods on distinct nodes
            res = cq.preflight_cluster(
                commit=self.commit,
                deployment=manifest,
                environment="prod-eval",
                proofs=proofs,
                namespace="tatarusgate",
                nodes_bytes=_make_nodes(3),
                pods_bytes=_make_pods(),
            )
            self.assertFalse(res["release_authorized"])
            self.assertEqual(res["cluster"]["nodes"], 3)
            self.assertEqual(res["cluster"]["log_replica_nodes"], 3)
            self.assertEqual(json.loads((proofs / "cluster").read_text())["profile"], "production")

    def test_preflight_rejects_wrong_namespace_and_symlink_without_chmod(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            deployment = root / "deployment"
            deployment.write_bytes(b"manifest")
            target = root / "target"
            target.mkdir(mode=0o755)
            mode = target.stat().st_mode
            linked = root / "link"
            linked.symlink_to(target)
            kwargs = dict(commit=self.commit, deployment=deployment, environment="production",
                          nodes_bytes=_make_nodes(), pods_bytes=_make_pods())
            with self.assertRaisesRegex(ValueError, "namespace"):
                cq.preflight_cluster(**kwargs, proofs=root / "proofs", namespace="wrong")
            with self.assertRaisesRegex(ValueError, "private"):
                cq.preflight_cluster(**kwargs, proofs=linked, namespace="tatarusgate")
            self.assertEqual(target.stat().st_mode, mode)
            self.assertFalse(list(target.iterdir()))

    def test_stage_capture_validates_rc1_and_rc2_through_qualify_1a(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = root / "deployment.yaml"
            manifest.write_text("kind: Deployment\n", encoding="utf-8")
            proofs = root / "proofs"
            cq.preflight_cluster(
                commit=self.commit,
                deployment=manifest,
                environment="staging-3node",
                proofs=proofs,
                namespace="tatarusgate",
                nodes_bytes=_make_nodes(3),
                pods_bytes=_make_pods(),
            )
            # Unauthorized workload arrival > 0 MUST be refused and not left on disk.
            bad_rc1 = {
                "connector_read": {"attempts": 5, "accepted": 5},
                "connector_annotation": {"attempts": 2, "accepted": 2},
                "workload": {"attempts": 5, "accepted": 1},
                "proxy": {"attempts": 5, "accepted": 0},
                "workload_with_credential": {"attempts": 5, "accepted": 0},
                "proxy_with_credential": {"attempts": 5, "accepted": 0},
            }
            with self.assertRaises(ValueError):
                cq.stage_claim_capture(
                    claim="RC-1",
                    commit=self.commit,
                    deployment=manifest,
                    environment="staging-3node",
                    proofs=proofs,
                    observations=bad_rc1,
                )
            self.assertFalse((proofs / "RC-1.capture").exists())

            good_rc1 = {**bad_rc1, "workload": {"attempts": 5, "accepted": 0}}
            res1 = cq.stage_claim_capture(
                claim="RC-1",
                commit=self.commit,
                deployment=manifest,
                environment="staging-3node",
                proofs=proofs,
                observations=good_rc1,
                evidence_url="https://evidence.example/runs/r1a#rc1",
                conditions="3-node Calico cluster",
                write_index=True,
            )
            self.assertEqual(json.loads((proofs / "RC-1.capture").read_text())["profile"], "production")
            self.assertIsNotNone(res1["index_sha256"])
            self.assertFalse(res1["release_authorized"])

            # Reject reruns before publishing and never replace existing evidence.
            prior = (proofs / "RC-1.capture").read_bytes()
            for replacement in (bad_rc1, {**good_rc1, "workload": {"attempts": 6, "accepted": 0}}):
                with self.assertRaises(ValueError):
                    cq.stage_claim_capture(
                        claim="RC-1", commit=self.commit, deployment=manifest, environment="staging-3node",
                        proofs=proofs, observations=replacement,
                    )
                self.assertEqual((proofs / "RC-1.capture").read_bytes(), prior)

            # RC-2 binds exact release-1a.cedar SHA-256 at HEAD.
            floor_sha = qualify_1a.floor_sha256_for_commit(self.commit, repo=ROOT)
            res2 = cq.stage_claim_capture(
                claim="RC-2",
                commit=self.commit,
                deployment=manifest,
                environment="staging-3node",
                proofs=proofs,
                observations={
                    "floor_sha256": floor_sha,
                    "checks": {
                        "permitted": {"attempts": 3, "accepted": 3},
                        "floor_denial": {"attempts": 3, "accepted": 0},
                        "evaluation_error": {"attempts": 2, "accepted": 0},
                    },
                },
                evidence_url="https://evidence.example/runs/r1a#rc2",
                conditions="Installed floor digest verified",
                write_index=True,
            )
            self.assertIsNotNone(res2["index_sha256"])

            # Verify through qualify_1a --claim RC-2
            checked = cq.verify_proofs(
                commit=self.commit,
                deployment=manifest,
                environment="staging-3node",
                proofs=proofs,
                claim="RC-2",
            )
            self.assertFalse(checked["release_authorized"])
            self.assertIn("RC-2", checked["reports_sha256"])
            self.assertEqual(checked["profile"], "production")
            cluster = json.loads((proofs / "cluster").read_text())
            (proofs / "cluster").write_text(json.dumps({**cluster, "profile": "test-environment"}))
            with self.assertRaisesRegex(ValueError, "cluster"):
                cq.verify_proofs(commit=self.commit, deployment=manifest, environment="staging-3node",
                                 proofs=proofs, claim="RC-2")

    def test_rc6_minute_refuses_missing_telemetry_translation_and_ingests_valid_minute(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            store_dir = root / "store"
            store_dir.mkdir(mode=0o700)
            store = store_dir / "drills.sqlite3"
            manifest = root / "deployment.yaml"
            manifest.write_text("kind: Deployment\n", encoding="utf-8")
            cand = cq._candidate(self.commit, manifest, "prod-eval")

            self.assertEqual(
                revocation_capture.main([
                    str(store),
                    "init", "--profile", "production",
                    "--commit",
                    self.commit,
                    "--environment",
                    "prod-eval",
                    "--deployment",
                    str(manifest),
                    "--deadline-ns",
                    "5000000000",
                ]),
                0,
            )
            slot_ms = 1_700_000_040_000  # closed historical minute
            roster_file = root / "roster.json"
            roster_file.write_text(
                json.dumps({
                    "schema": "tatarus.drill-roster.v1", "profile": "production",
                    "scope": "measured",
                    "candidate": cand,
                    "effective_ms": slot_ms - 60_000,
                    "roster": "r-initial",
                    "gateways": ["gw-1"],
                }),
                encoding="utf-8",
            )
            self.assertEqual(revocation_capture.main([str(store), "roster", str(roster_file)]), 0)

            # Missing telemetry MUST NOT be translated to null.
            with self.assertRaisesRegex(ValueError, "inconclusive"):
                cq.record_rc6_minute(
                    store=store,
                    commit_ms=slot_ms + 500,
                    roster="r-initial",
                    deadline_ns=5_000_000_000,
                    last_mint_ns=-1000,
                    gateways={"gw-1": {"state": "connected", "first_deny_ns": 1000, "last_dispatch_ns": None, "last_arrival_ns": None}},
                    telemetry_complete=False,
                    commit=self.commit,
                    deployment=manifest,
                    environment="prod-eval",
                )

            # Missing gateway key MUST be refused.
            with self.assertRaisesRegex(ValueError, "last_arrival_ns"):
                cq.record_rc6_minute(
                    store=store,
                    commit_ms=slot_ms + 500,
                    roster="r-initial",
                    deadline_ns=5_000_000_000,
                    last_mint_ns=-1000,
                    gateways={"gw-1": {"state": "connected", "first_deny_ns": 1000, "last_dispatch_ns": 500}},
                    telemetry_complete=True,
                    commit=self.commit,
                    deployment=manifest,
                    environment="prod-eval",
                )

            # Complete telemetry succeeds.
            out = cq.record_rc6_minute(
                store=store,
                commit_ms=slot_ms + 500,
                roster="r-initial",
                deadline_ns=5_000_000_000,
                last_mint_ns=-1000,
                gateways={
                    "gw-1": {
                        "state": "connected",
                        "first_deny_ns": 200_000_000,
                        "last_dispatch_ns": 100_000_000,
                        "last_arrival_ns": 150_000_000,
                    }
                },
                telemetry_complete=True,
                commit=self.commit,
                deployment=manifest,
                environment="prod-eval",
            )
            self.assertTrue(out["recorded"])
            self.assertEqual(out["profile"], "production")

    def test_rc10_records_only_reviewed_bytes_with_the_pinned_collector(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"reviewed synthetic case"
            case_hash = hashlib.sha256(payload).hexdigest()
            schedule = [(n, 0, case_hash) for n in range(1, 101)]
            workload = "".join(f"{n} {offset} {pin}\n" for n, offset, pin in schedule)
            limits = {
                "min_paired_successes": 100, "max_baseline_errors": 0, "max_gateway_errors": 0,
                "max_gateway_p99_ns": 10**9, "max_p99_difference_ns": 10**9,
                "max_paired_delta_p99_ns": 10**9,
            }
            plan = {
                "profile": "production",
                "schema": "tatarus.route-plan.v2", "scope": "measured", "attempts": 100,
                "candidate": {"commit": self.commit, "deployment_sha256": "a" * 64, "environment": "prod"},
                "baseline_sha256": "b" * 64, "workload_sha256": hashlib.sha256(workload.encode()).hexdigest(),
                "collector_sha256": hashlib.sha256(Path(cq.__file__).read_bytes()).hexdigest(),
                "concurrency": 2, "warmup_ms": 0, "window_ms": 1, "dependencies": ["wal"],
                "budgets": {"normal": limits, "wal": limits}, "request_mix": "read",
                "rig": "cpu", "versions": {"service": "1"}, "bundles": {"c" * 64: 1}, "caches_warm": True,
            }
            plan_path = root / "RC-10.plan"
            trace = root / "run.trace"
            plan_pin = cq.route_capture.save(plan_path, plan)
            calls = []

            def invoke(index, data):
                calls.append((index, data))
                return "ok"

            args = dict(plan_path=plan_path, plan_sha256=plan_pin, arm="gateway", condition="normal",
                        case_payloads={case_hash: payload}, schedule=schedule, invoke=invoke,
                        output_trace=trace, deployment_sha256="a" * 64, run_id="run")
            for patch_args in ({"case_payloads": {case_hash: b"substituted"}}, {"plan_sha256": "f" * 64},
                               {"schedule": [(1, 1, case_hash), *schedule[1:]]}):
                with self.assertRaises(ValueError):
                    cq.run_paired_latency_arm(**{**args, **patch_args})
            for profile in (None, "test-environment"):
                wrong = plan.copy()
                if profile is None:
                    wrong.pop("profile")
                else:
                    wrong["profile"] = profile
                path = root / f"{profile}.plan"
                wrong_pin = cq.route_capture.save(path, wrong)
                with self.assertRaisesRegex(ValueError, "production route plan"):
                    cq.run_paired_latency_arm(**{**args, "plan_path": path, "plan_sha256": wrong_pin})
            self.assertEqual(calls, [])
            report = cq.run_paired_latency_arm(**args)
            self.assertEqual(sorted(calls), [(n, payload) for n in range(1, 101)])
            self.assertEqual(report["trace_sha256"], hashlib.sha256(trace.read_bytes()).hexdigest())
            self.assertEqual(len(json.loads(trace.read_bytes())["samples"]), 100)
            self.assertNotIn(payload, trace.read_bytes())
            with self.assertRaises(ValueError):
                cq.run_paired_latency_arm(**args)

    def test_stateless_case_mirrors_headers_and_checks_exact_json_rpc_result(self):
        client = object.__new__(cq.McpHttpsClient)
        client.protocol_version = "2026-07-28"
        meta = {"io.modelcontextprotocol/protocolVersion": client.protocol_version,
                "io.modelcontextprotocol/clientCapabilities": {}}
        case = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "get_record", "_meta": meta}}).encode()
        result = {"content": [], "resultType": "complete"}
        good = {"jsonrpc": "2.0", "id": 1, "result": result}
        with patch.object(client, "_post", return_value=(200, {}, json.dumps(good).encode())) as send:
            self.assertEqual(client.invoke_case(1, case), "ok")
            send.assert_called_once_with(case, {"MCP-Method": "tools/call", "MCP-Name": "get_record"})
            for change in ({"id": True}, {"id": 2}, {"jsonrpc": "1.0"}, {"error": {"code": -32080}},
                           {"result": {**result, "isError": True}}, {"result": {"content": []}}):
                send.return_value = 200, {}, json.dumps({**good, **change}).encode()
                self.assertEqual(client.invoke_case(1, case), "error")

    def test_failed_notification_does_not_publish_a_session(self):
        client = object.__new__(cq.McpHttpsClient)
        client.protocol_version = "2025-11-25"
        client.session = threading.local()
        reply = {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": client.protocol_version}}
        init = (200, {"mcp-session-id": "session-1"}, json.dumps(reply).encode())
        with patch.object(client, "_post", side_effect=[init, (500, {}, b""), init, (202, {}, b"")]):
            with self.assertRaises(ValueError):
                client.ensure_session()
            self.assertFalse(hasattr(client.session, "sid"))
            client.ensure_session()
            self.assertEqual(client.session.sid, "session-1")

    def test_mcp_session_client_handles_2025_11_25_handshake_and_denials(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "server.crt"
            key = root / "server.key"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-keyout",
                    str(key),
                    "-out",
                    str(cert),
                    "-days",
                    "1",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-addext",
                    "subjectAltName=IP:127.0.0.1",
                ],
                check=True,
                capture_output=True,
            )
            der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
            leaf_pin = hashlib.sha256(der).hexdigest()
            seen_methods: list[str] = []

            class Handler(BaseHTTPRequestHandler):
                def handle(self):
                    try:
                        super().handle()
                    except (BrokenPipeError, ConnectionResetError):
                        # The negative leaf-pin check closes TLS before sending HTTP.
                        if getattr(self, "requestline", ""):
                            raise

                def log_message(self, format, *args):  # noqa: A002
                    return

                def do_POST(self):
                    length = int(self.headers.get("Content-Length", "0"))
                    req = json.loads(self.rfile.read(length).decode("utf-8"))
                    method = req.get("method")
                    seen_methods.append(method)
                    if method == "initialize":
                        body = json.dumps({"jsonrpc": "2.0", "id": req["id"],
                                           "result": {"protocolVersion": "2025-11-25"}}).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("mcp-session-id", "sess-test-1")
                        self.end_headers()
                        self.wfile.write(body)
                    elif method == "notifications/initialized":
                        self.send_response(202)
                        self.end_headers()
                    elif method == "tools/call":
                        assert self.headers.get("mcp-session-id") == "sess-test-1"
                        tool = req["params"]["name"]
                        if tool == "denied_tool":
                            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32080}}).encode()
                        else:
                            body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"content": []}}).encode()
                        self.send_response(403 if tool == "denied_tool" else 200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)

            server = HTTPServer(("127.0.0.1", 0), Handler)
            sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            sctx.minimum_version = ssl.TLSVersion.TLSv1_3
            sctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
            sctx.load_verify_locations(cafile=str(cert))
            sctx.verify_mode = ssl.CERT_REQUIRED
            server.socket = sctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = cq.McpHttpsClient(
                    endpoint=f"https://127.0.0.1:{port}/mcp",
                    ca_file=cert, cert_file=cert, key_file=key,
                    server_leaf_sha256=leaf_pin,
                    protocol_version="2025-11-25",
                )
                ok_body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_record"}}).encode()
                deny_body = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "denied_tool"}}).encode()
                self.assertEqual(client.invoke_case(1, ok_body), "ok")
                self.assertEqual(client.invoke_case(2, deny_body), "denied")
                self.assertEqual(seen_methods, ["initialize", "notifications/initialized", "tools/call", "tools/call"])

                # Wrong leaf pin fails closed as error.
                bad_pin_client = cq.McpHttpsClient(
                    endpoint=f"https://127.0.0.1:{port}/mcp",
                    ca_file=cert, cert_file=cert, key_file=key,
                    server_leaf_sha256="0" * 64,
                    protocol_version="2025-11-25",
                )
                self.assertEqual(bad_pin_client.invoke_case(1, ok_body), "error")
                self.assertEqual(len(seen_methods), 4)
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
