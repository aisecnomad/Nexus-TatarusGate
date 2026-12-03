"""Unit tests for the Nexus-TatarusGate Python Middleware SDK."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tatarusgate import DataZone, TatarusMiddleware, lower_zone


class _UnixHTTPServer(HTTPServer):
    address_family = socket.AF_UNIX


class TestTatarusMiddleware(unittest.TestCase):
    def test_lower_zone_only_lowers_trust(self) -> None:
        self.assertEqual(lower_zone(DataZone.ZONE_2, DataZone.ZONE_3), DataZone.ZONE_3)
        self.assertEqual(lower_zone(DataZone.ZONE_3, DataZone.ZONE_1), DataZone.ZONE_3)
        self.assertEqual(lower_zone(DataZone.ZONE_2, DataZone.ZONE_1), DataZone.ZONE_2)

    def test_engine_unavailable_fails_closed(self) -> None:
        mw = TatarusMiddleware(
            engine_socket="/tmp/nonexistent-tatarus-test.sock",
            tenant_namespace="finance",
            actor_spiffe="spiffe://prod/ns/finance/sa/agent",
        )
        self.assertFalse(mw.startup_handshake())
        dec = mw.evaluate_tool_call(
            trace_id="t1",
            sub="usr_1",
            txn="del-1",
            target_backend_id="erp",
            resource="finance/ledger",
            tool_name="read_ledger",
            arguments={"id": "1"},
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.http_status, 503)
        self.assertEqual(dec.assurance_level, "lower_assurance")

    def test_unix_socket_handshake_and_tool_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = os.path.join(tmp, "engine.sock")

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"status":"ok"}')

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                    allowed = body.get("tool_name") == "read_ledger"
                    status = 200 if allowed else 403
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "allowed": allowed,
                                "reason": "permitted" if allowed else "platform_floor_forbid",
                                "stage": "gate5_authorize",
                            }
                        ).encode("utf-8")
                    )

                def log_message(self, format: str, *args: object) -> None:
                    return

            srv = _UnixHTTPServer(sock_path, Handler)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                mw = TatarusMiddleware(
                    engine_socket=sock_path,
                    tenant_namespace="finance",
                    actor_spiffe="spiffe://prod/ns/finance/sa/agent",
                    timeout_seconds=1.0,
                )
                self.assertTrue(mw.startup_handshake())

                read_tool = mw.wrap_langgraph_tool(
                    lambda invoice_id: f"ledger:{invoice_id}",
                    tool_name="read_ledger",
                    target_backend_id="erp",
                    resource="finance/ledger",
                )
                self.assertEqual(read_tool(invoice_id="INV-1"), "ledger:INV-1")

                drop_tool = mw.wrap_langgraph_tool(
                    lambda table: f"dropped:{table}",
                    tool_name="drop_table",
                    target_backend_id="db",
                    resource="finance/db",
                    action_classes=["production_database"],
                    effect="destructive",
                )
                with self.assertRaises(PermissionError):
                    drop_tool(table="users")
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
