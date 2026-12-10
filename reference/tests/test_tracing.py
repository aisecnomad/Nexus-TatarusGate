"""Correlate the two mTLS listeners and their signed receipts over real HTTP."""

import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from opentelemetry import trace
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from tatarusgate import evidence, lab
from tatarusgate.backend import CatalogHandler, CatalogServer
from tatarusgate.gateway import Server
from tatarusgate.protocol import TOOL, digest, parse
from tatarusgate.tracing import Tracing, traceparent
from tests.test_discovery import tls_request

TRACE_ID = "0af7651916cd43dd8448eb211c80319c"
PARENT_ID = "b7ad6b7169203331"
PARENT = f"00-{TRACE_ID}-{PARENT_ID}-00"
CALL = json.dumps({"jsonrpc": "2.0", "id": "private-rpc-id", "method": "tools/call",
                   "params": {"name": TOOL["name"], "arguments": {"protocol": "MCP"}}}).encode()


class TraceRoute(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        root = Path(directory.name) / "rig"
        lab.init(root)
        cls.client = root / "client"
        cls.public_key = serialization.load_pem_public_key((root / "audit.pub").read_bytes())
        cls.gateway_export = InMemorySpanExporter()
        cls.catalog_export = InMemorySpanExporter()
        cls.gateway_trace = Tracing("tatarusgate.gateway", cls.gateway_export)
        cls.catalog_trace = Tracing("tatarusgate.catalog", cls.catalog_export)
        cls.addClassCleanup(cls.gateway_trace.provider.shutdown)
        cls.addClassCleanup(cls.catalog_trace.provider.shutdown)
        catalog = CatalogServer(root / "backend", 0, tracing=cls.catalog_trace)
        cls.addClassCleanup(catalog.server_close)
        cls.catalog_port = catalog.server_port
        cls.gateway = Server(root / "node", 0, catalog.server_port, tracing=cls.gateway_trace)
        cls.addClassCleanup(cls.gateway.server_close)
        for listener in (catalog, cls.gateway):
            thread = threading.Thread(target=listener.serve_forever)
            thread.start()
            cls.addClassCleanup(thread.join)
            cls.addClassCleanup(listener.shutdown)

    def setUp(self):
        self.assertTrue(self.gateway_trace.provider.force_flush())
        self.assertTrue(self.catalog_trace.provider.force_flush())
        self.gateway_export.clear()
        self.catalog_export.clear()
        self.txn = lab.new_txn()

    def spans(self):
        self.assertTrue(self.gateway_trace.provider.force_flush())
        self.assertTrue(self.catalog_trace.provider.force_flush())
        return self.gateway_export.get_finished_spans(), self.catalog_export.get_finished_spans()

    def post(self, headers, txn=None):
        txn = self.txn if txn is None else txn
        return lab.post(self.client, self.gateway.server_port, lab.issue(self.client, txn), CALL, headers)

    def records(self):
        db = self.gateway.node.db
        evidence.verify(db, self.public_key)
        with evidence.transaction(db) as conn:
            return [parse(body) for body, in conn.execute("SELECT body FROM receipt ORDER BY seq")]

    def test_wire_parentage_and_signed_receipts(self):
        incoming = {"TraceParent": PARENT, "baggage": "txn=private-baggage",
                    "tracestate": "vendor=private-state", "X-User": "private-header"}
        # The catalog speaks HTTP/1.1 and keeps the TLS connection, so both
        # requests are one handler instance. Snapshot the headers before the
        # next request replaces them (`TG-AUD-085`).
        snapshots = []
        original = CatalogHandler.do_POST

        def observe(handler):
            snapshots.append({
                "method": handler.headers["Mcp-Method"],
                "traceparent": handler.headers.get_all("traceparent"),
                "keys": {name.lower() for name in handler.headers.keys()},
            })
            return original(handler)

        with patch.object(CatalogHandler, "do_POST", autospec=True, side_effect=observe) as received:
            status, _, receipt = self.post(incoming)
        self.assertEqual(status, 200)
        gateway, catalog = self.spans()
        server, = [span for span in gateway if span.kind == trace.SpanKind.SERVER]
        clients = {s.attributes["mcp.method.name"]: s for s in gateway if s.kind == trace.SpanKind.CLIENT}
        downstream = {s.attributes["mcp.method.name"]: s for s in catalog}
        self.assertEqual((len(gateway), len(catalog), received.call_count), (3, 2, 2))
        self.assertEqual(set(clients), {"tools/list", "tools/call"})
        self.assertEqual(set(downstream), set(clients))
        self.assertEqual(server.parent.span_id, int(PARENT_ID, 16))
        self.assertEqual(server.attributes["tatarus.receipt_hash"], receipt)
        self.assertEqual(server.attributes["tatarus.policy_bundle_version"], self.gateway.node.bundle)
        self.assertEqual(len({s.context.span_id for s in (*gateway, *catalog)}), 5)
        records = [event for event in self.records() if event.get("txn") == self.txn]
        self.assertEqual([event["reason"] for event in records], ["token_mint", "token_mint", "allow"])
        decision_ids = {event["decision_id"] for event in records}
        self.assertEqual(len(decision_ids), 1)
        decision_id, = decision_ids
        self.assertEqual(len(decision_id), 32)
        self.assertNotIn(decision_id, ("0" * 32, TRACE_ID))
        self.assertEqual({event["trace"] for event in records}, {decision_id})
        self.assertEqual([event["caller_trace"] for event in records], [{"id": TRACE_ID, "trusted": False}] * 3)
        self.assertEqual(digest(records[-1]), receipt)

        for headers, event in zip(snapshots, records[:2], strict=True):
            method = headers["method"]
            client, backend = clients[method], downstream[method]
            self.assertEqual(client.parent.span_id, server.context.span_id)
            self.assertEqual(backend.parent.span_id, client.context.span_id)
            self.assertEqual(headers["traceparent"],
                             [f"00-{TRACE_ID}-{client.context.span_id:016x}-01"])
            for name in ("baggage", "tracestate", "x-user"):
                self.assertNotIn(name, headers["keys"])
            self.assertEqual(event["method"], method)
            self.assertEqual(client.attributes["tatarus.receipt_hash"], digest(event))
            self.assertEqual(backend.kind, trace.SpanKind.SERVER)

        for span in (*gateway, *catalog):
            self.assertEqual(span.context.trace_id, int(TRACE_ID, 16))
            self.assertEqual(span.attributes["http.response.status_code"], 200)
            self.assertEqual(set(span.resource.attributes), {"service.name"})
            self.assertNotIn("user.id", span.attributes)
            allowed = {"http.request.method", "http.response.status_code", "mcp.method.name"}
            if span in gateway:
                allowed.add("tatarus.receipt_hash")
            if span is server:
                allowed.update(("tatarus.enforcement_mode", "tatarus.policy_bundle_version"))
            self.assertEqual(set(span.attributes), allowed)
            self.assertFalse(span.events)
            for private in ("private-", self.txn, "usr_0123456789abcdef", "Model Context Protocol", "Bearer "):
                self.assertNotIn(private, span.to_json())

    def test_replayed_caller_traceparent_cannot_collide_signed_decision_ids(self):
        txn_a, txn_b = lab.new_txn(), lab.new_txn()
        status_a, _, receipt_a = self.post({"traceparent": PARENT}, txn=txn_a)
        status_b, _, receipt_b = self.post({"traceparent": PARENT}, txn=txn_b)
        self.assertEqual((status_a, status_b), (200, 200))
        gateway, catalog = self.spans()
        self.assertEqual((len(gateway), len(catalog)), (6, 4))
        for span in (*gateway, *catalog):
            self.assertNotIn("user.id", span.attributes)
        by_digest = {digest(e): e for e in self.records()}
        rec_a, rec_b = by_digest[receipt_a], by_digest[receipt_b]
        self.assertNotEqual(rec_a["decision_id"], rec_b["decision_id"])
        self.assertNotEqual(rec_a["trace"], TRACE_ID)
        self.assertNotEqual(rec_b["trace"], TRACE_ID)
        self.assertEqual(rec_a["caller_trace"], {"id": TRACE_ID, "trusted": False})
        self.assertEqual(rec_b["caller_trace"], {"id": TRACE_ID, "trusted": False})

    def test_denials_with_absent_ambiguous_or_invalid_context_start_fresh_traces(self):
        cases = ({}, {"traceparent": PARENT, "TraceParent": PARENT},
                 {"traceparent": PARENT + "," + PARENT}, {"traceparent": PARENT.upper()},
                 {"traceparent": PARENT.replace(TRACE_ID, "0" * 32)},
                 {"traceparent": PARENT.replace(PARENT_ID, "0" * 16)},
                 {"traceparent": "01" + PARENT[2:]}, {"traceparent": PARENT[:-2] + "zz"})
        receipts = set()
        token = lab.issue(self.client, self.txn, scope="other")
        for headers in cases:
            status, body, receipt = lab.post(self.client, self.gateway.server_port, token, CALL, headers)
            self.assertEqual((status, body), (403, {"error": "insufficient_scope"}))
            receipts.add(receipt)
        gateway, catalog = self.spans()
        self.assertFalse(catalog)
        self.assertEqual(len(gateway), len(cases))
        self.assertEqual(len({s.context.trace_id for s in gateway}), len(cases))
        signed = {digest(e): e for e in self.records() if e.get("txn") == self.txn}
        self.assertEqual({s.attributes["tatarus.receipt_hash"] for s in gateway}, receipts)
        for span in gateway:
            record = signed[span.attributes["tatarus.receipt_hash"]]
            self.assertEqual(record["decision_id"], trace.format_trace_id(span.context.trace_id))
            self.assertEqual(record["trace"], record["decision_id"])
            self.assertNotIn("caller_trace", record)
            self.assertNotIn(record["trace"], ("0" * 32, TRACE_ID))
            self.assertIsNone(span.parent)
            self.assertEqual(span.attributes["http.response.status_code"], 403)
            self.assertNotIn("user.id", span.attributes)
            self.assertNotIn(record["sub"], span.to_json())

    def test_pre_authentication_refusals_use_local_roots_at_both_listeners(self):
        receipts = {}
        for port in (self.gateway.server_port, self.catalog_port):
            for path, extra, expected in (("/unknown", {}, 404), ("/mcp/catalog", {}, 401),
                                         ("/mcp/catalog", {"Mcp-Method": "tools/list", "mcp-method": "tools/list"}, 400)):
                status, headers, _ = tls_request("https://127.0.0.1" + path, port, self.client / "ca.pem",
                                                 self.client / "client", "POST", headers={"traceparent": PARENT, **extra})
                self.assertEqual(status, expected)
                if port == self.gateway.server_port:
                    receipts[headers["Tatarus-Receipt"]] = expected
        gateway, catalog = self.spans()
        self.assertEqual((len(gateway), len(catalog)), (3, 3))
        self.assertEqual(len({s.context.trace_id for s in (*gateway, *catalog)}), 6)
        for span in (*gateway, *catalog):
            self.assertIsNone(span.parent)
            self.assertNotEqual(trace.format_trace_id(span.context.trace_id), TRACE_ID)
            self.assertNotIn("user.id", span.attributes)
        signed = {digest(e): e for e in self.records() if digest(e) in receipts}
        for span in gateway:
            receipt = span.attributes["tatarus.receipt_hash"]
            record = signed[receipt]
            self.assertEqual(record["decision_id"], trace.format_trace_id(span.context.trace_id))
            self.assertEqual(record["trace"], record["decision_id"])
            self.assertNotIn("caller_trace", record)
            self.assertEqual(record["status"], receipts[receipt])
            self.assertFalse({"txn", "sub", "actor"} & record.keys())

    def test_authenticated_denial_preserves_parent_and_signed_identity(self):
        token = lab.issue(self.client, self.txn, scope="other")
        status, body, receipt = lab.post(self.client, self.gateway.server_port, token, CALL, {
            "traceparent": PARENT, "baggage": "scope=catalog:read,txn=different",
        })
        self.assertEqual((status, body), (403, {"error": "insufficient_scope"}))
        gateway, catalog = self.spans()
        self.assertFalse(catalog)
        span, = gateway
        self.assertEqual(span.parent.span_id, int(PARENT_ID, 16))
        self.assertEqual(span.attributes["tatarus.receipt_hash"], receipt)
        self.assertNotIn("user.id", span.attributes)
        self.assertNotIn("usr_0123456789abcdef", span.to_json())
        record, = [e for e in self.records() if digest(e) == receipt]
        self.assertNotIn(record["decision_id"], ("0" * 32, TRACE_ID))
        self.assertEqual(record["trace"], record["decision_id"])
        self.assertEqual(record["caller_trace"], {"id": TRACE_ID, "trusted": False})
        self.assertEqual((record["txn"], record["status"]), (self.txn, 403))

    def test_concurrent_calls_keep_their_own_receipt_and_parent(self):
        def invoke(n):
            header = {"traceparent": f"00-{n:032x}-{PARENT_ID}-00"}
            txn = lab.new_txn()
            return txn, self.post(header, txn=txn)

        with ThreadPoolExecutor(4) as pool:
            replies = list(pool.map(invoke, range(1, 5)))
        gateway, catalog = self.spans()
        records = self.records()
        seen_decisions = set()
        for n, (txn, (status, _, receipt)) in enumerate(replies, 1):
            self.assertEqual(status, 200)
            spans = [s for s in (*gateway, *catalog) if s.context.trace_id == n]
            self.assertEqual(len(spans), 5)
            local = [e for e in records if e.get("txn") == txn]
            self.assertEqual(len(local), 3)
            decision_ids = {e["decision_id"] for e in local}
            self.assertEqual(len(decision_ids), 1)
            decision_id, = decision_ids
            self.assertNotEqual(decision_id, f"{n:032x}")
            seen_decisions.add(decision_id)
            self.assertEqual({e["trace"] for e in local}, {decision_id})
            self.assertEqual([e["caller_trace"] for e in local], [{"id": f"{n:032x}", "trusted": False}] * 3)
            self.assertEqual(digest(local[-1]), receipt)
        self.assertEqual(len(seen_decisions), 4)


class RecordingControls(unittest.TestCase):
    def test_disabled_recording_keeps_valid_correlation_and_local_sampling(self):
        for disabled in ("false", "true"):
            with self.subTest(disabled=disabled), patch.dict(os.environ, {"OTEL_SDK_DISABLED": disabled}):
                telemetry = Tracing("test")
                self.addCleanup(telemetry.provider.shutdown)
                for supplied in (False, True):
                    headers = Message()
                    if supplied:
                        headers["traceparent"] = PARENT[:-2] + "01"
                    with telemetry.http_span(trace.SpanKind.SERVER, headers) as server:
                        root = server.get_span_context()
                        self.assertTrue(root.is_valid)
                        self.assertFalse(server.is_recording())
                        self.assertFalse(root.trace_flags.sampled)
                        if supplied:
                            self.assertEqual(root.trace_id, int(TRACE_ID, 16))
                            self.assertNotEqual(root.span_id, int(PARENT_ID, 16))
                        with telemetry.http_span(trace.SpanKind.SERVER) as local:
                            self.assertTrue(local.get_span_context().is_valid)
                            self.assertNotEqual(local.get_span_context().trace_id, root.trace_id)
                        with telemetry.http_span(trace.SpanKind.CLIENT) as client:
                            child = client.get_span_context()
                            self.assertTrue(child.is_valid)
                            self.assertEqual(child.trace_id, root.trace_id)
                            self.assertNotEqual(child.span_id, root.span_id)
                            self.assertEqual(traceparent().split("-")[2], f"{child.span_id:016x}")
                    self.assertFalse(trace.get_current_span().get_span_context().is_valid)

    def test_exception_details_and_environment_resource_attributes_stay_private(self):
        exporter = InMemorySpanExporter()
        with patch.dict(os.environ, {"OTEL_RESOURCE_ATTRIBUTES": "private.key=private-value"}):
            telemetry = Tracing("test", exporter)
        self.addCleanup(telemetry.provider.shutdown)
        with self.assertRaises(RuntimeError), telemetry.http_span(trace.SpanKind.SERVER, Message()):
            raise RuntimeError("private-diagnostic")
        self.assertTrue(telemetry.provider.force_flush())
        span, = exporter.get_finished_spans()
        self.assertEqual(span.status.status_code, trace.StatusCode.ERROR)
        self.assertIsNone(span.status.description)
        self.assertFalse(span.events)
        self.assertNotIn("private", span.to_json())
