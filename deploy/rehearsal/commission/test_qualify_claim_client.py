"""Offline checks for the diagnostic MCP client used in the disposable cluster."""

from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
import hashlib
import http.client
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

import kind_read
import read_smoke as client


TXN = "del-99481a0c-3e12-4b77-88c1-0029a8f71c44"
TOKEN = "private.access.token"
GRANT = {
    "access_token": TOKEN, "txn": TXN, "token_type": "Bearer",
    "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    "audience": "https://refund-agent.internal/a2a", "scope": "a2a:invoke",
    "cnf": {"x5t_s256": hashlib.sha256(b"cert").hexdigest()}, "expires_in": 60, "hops_left": 2,
}
READ = ("--record-body-sha256", hashlib.sha256(b"seed").hexdigest())
REPORT = "--report-transaction"
REFUSAL = "--expect-annotation-refusal"


def reply(status, body, headers=None):
    return status, json.dumps(body).encode(), headers or {}


def refusal(reason="tool_unavailable", stage="gate4"):
    return {
        "jsonrpc": "2.0", "id": 1,
        "error": {"code": -32080, "message": "The tool is not available.",
                  "data": {"reason": reason, "stage": stage, "trace_id": "a" * 32}},
    }


class AuthorityClient(unittest.TestCase):
    ARGV = ["read_smoke", "--secrets", "/identities", "--token-host", "tokens", "--authority-check"]
    SUCCESS = '{"grant_refused":true,"unknown_ticket_refused":true}\n'
    TICKET = r"apr-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"

    def setUp(self):
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"
        self.grant = (403, b'{"error":"caller_not_allowed"}', self.headers)
        self.ticket = (404, b'{"error":"unknown_ticket"}', self.headers)

    def invoke(self, *flags, fails=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", self.ARGV + list(flags)), redirect_stdout(stdout), redirect_stderr(stderr):
            if fails:
                with self.assertRaises(SystemExit) as error:
                    client.main()
                self.assertNotIn(TOKEN, str(error.exception))
                self.assertIsNone(error.exception.__context__)
            else:
                client.main()
        self.assertEqual(stdout.getvalue(), "" if fails else self.SUCCESS)
        self.assertEqual(stderr.getvalue(), "")

    def test_only_two_empty_agent_posts_to_the_commissioned_processor(self):
        with (patch.object(client.ssl, "SSLContext") as tls,
              patch.object(client.http.client, "HTTPSConnection") as connect):
            connection = connect.return_value
            connection.sock.getpeercert.return_value = {"subjectAltName": [("URI", kind_read.PROCESSOR_IDENTITY)]}
            replies = [Mock(status=status, headers=headers, read=Mock(return_value=body))
                       for status, body, headers in (self.grant, self.ticket)]
            connection.getresponse.side_effect = replies * 2
            self.invoke()
            self.invoke("--gateway-host", "unused", "--pod-uid", "checker", "--record", "sample-1")
        self.assertEqual(connect.call_count, 4)
        for call in connect.call_args_list:
            self.assertEqual(call.args, (kind_read.service_host("processor"), 9444))
            self.assertEqual(call.kwargs["context"], tls.return_value)
        tls.return_value.load_verify_locations.assert_called_with("/identities/agent/ca.crt")
        tls.return_value.load_cert_chain.assert_called_with("/identities/agent/tls.crt", "/identities/agent/tls.key")
        tls.return_value.set_alpn_protocols.assert_called_with(["http/1.1"])
        self.assertEqual(tls.return_value.minimum_version, client.ssl.TLSVersion.TLSv1_3)
        calls = connection.request.call_args_list
        self.assertEqual(len(calls), 4)
        for i, call in enumerate(calls):
            method, path, body, headers = call.args
            self.assertEqual((method, body, headers), ("POST", b"{}", {"content-type": "application/json"}))
            if i % 2:
                self.assertRegex(path, rf"^/v1/write-ceremonies/{self.TICKET}/commit$")
            else:
                self.assertEqual(path, "/v1/task-grants")
        self.assertNotEqual(calls[1].args[1], calls[3].args[1])

    def test_wrong_peer_sends_no_http_request(self):
        with (patch.object(client.ssl, "SSLContext"),
              patch.object(client.http.client, "HTTPSConnection") as connect):
            connection = connect.return_value
            connection.sock.getpeercert.return_value = {"subjectAltName": [("URI", client.GATEWAY)]}
            self.invoke(fails=True)
            connection.request.assert_not_called()
            connection.close.assert_called_once()

    def test_wrong_refusals_and_unreadable_replies_never_count_or_leak(self):
        duplicate = Message()
        for _ in range(2):
            duplicate["Content-Type"] = "application/json"
        for i, (code, expected, headers) in enumerate((self.grant, self.ticket)):
            for bad in (
                (200, expected, headers), (503, expected, headers), (float(code), expected, headers),
                (code, b'{"error":"no_such_route"}', headers), (code, b'{"error":"pod_uid_required"}', headers),
                (code, expected[:-1] + b',"token":"' + TOKEN.encode() + b'"}', headers),
                (code, b'{"error":"hidden",' + expected[1:], headers), (code, TOKEN.encode(), headers),
                (code, expected, {}), (code, expected, duplicate), (code, b"\xff", headers),
                TimeoutError(TOKEN), http.client.BadStatusLine(TOKEN),
            ):
                with self.subTest(step=i, response=bad):
                    replies = [self.grant, self.ticket]
                    replies[i] = bad
                    with patch.object(client, "exchange", side_effect=replies) as exchange:
                        self.invoke(fails=True)
                    self.assertEqual(exchange.call_count, i + 1)


class ClaimClient(unittest.TestCase):
    def setUp(self):
        self.flow = [
            reply(200, GRANT),
            reply(200, {"jsonrpc": "2.0", "id": 0, "result": {"protocolVersion": client.PROTOCOL}},
                  {"mcp-session-id": "session"}),
            (202, b"", {}),
            reply(200, {"jsonrpc": "2.0", "id": 1, "result": {
                "structuredContent": {"id": "sample-1", "body": "seed", "notes": []}, "isError": False,
            }}),
        ]

    def invoke(self, *flags, fails=False):
        argv = ["read_smoke", "--secrets", "/identities", "--token-host", "tokens",
                "--gateway-host", "gateway", "--pod-uid", "checker-uid", *flags]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (patch.object(sys, "argv", argv), patch.object(Path, "read_text", return_value="cert"),
              patch.object(client.ssl, "PEM_cert_to_DER_cert", return_value=b"cert"),
              patch.object(client, "exchange", side_effect=self.flow) as exchange,
              redirect_stdout(stdout), redirect_stderr(stderr)):
            if fails:
                with self.assertRaises((SystemExit, ValueError)) as error:
                    client.main()
                self.assertNotIn(TOKEN, str(error.exception))
                self.assertEqual(stdout.getvalue(), "")
            else:
                client.main()
        self.assertNotIn(TOKEN, stdout.getvalue() + stderr.getvalue())
        self.calls = [call.args for call in exchange.call_args_list]
        return None if fails else json.loads(stdout.getvalue())

    def test_only_successful_opt_in_reads_emit_the_authenticated_transaction(self):
        ordinary = self.invoke(*READ)
        self.assertNotIn("txn", ordinary)
        self.assertTrue(ordinary["record_content_matched"])
        self.assertEqual(self.invoke(*READ, REPORT), dict(ordinary, txn=TXN))
        self.assertEqual(self.calls[0][3:5], (client.TOKEN_SERVICE, "/v1/token/root"))
        self.assertEqual(self.calls[0][5]["agent_pod_uid"], "checker-uid")
        self.assertEqual(self.calls[-1][5]["params"]["name"], "get_record")
        self.invoke(REPORT, "--record-body-sha256", "a" * 64, fails=True)
        self.flow[-1] = reply(403, refusal())
        self.invoke(*READ, REPORT, fails=True)

    def test_sampler_retains_each_terminal_outcome_without_printing_credentials(self):
        valid = self.flow
        self.flow = [
            *valid, *valid[:-1], reply(200, [TOKEN]), *valid[:-1],
            reply(403, dict(refusal(), reason=TOKEN)), TimeoutError(TOKEN),
        ]
        with (patch.object(client, "LATENCY_ATTEMPTS", 4),
              patch.object(client, "LATENCY_CONCURRENCY", 1),
              patch.object(client, "LATENCY_SPACING_NS", 0)):
            result = self.invoke(*READ, "--sample-read-latency")
        # invoke() parses stdout as one JSON document and inspects both output streams.
        self.assertEqual(set(result), {"samples"})
        self.assertEqual([outcome for _, outcome in result["samples"]], ["ok", "failed", "failed", "timeout"])
        self.assertTrue(all(type(ns) is int and ns > 0 for ns, _ in result["samples"]))
        roots = [call for call in self.calls if call[4] == "/v1/token/root"]
        self.assertEqual(len(roots), 4)
        self.assertTrue(all(call[5]["agent_pod_uid"] == "checker-uid" for call in roots))
        self.assertNotIn(TXN, json.dumps(result))

    def test_paused_batch_has_a_fixed_count_and_requires_the_latency_mode(self):
        self.invoke(*READ, "--paused-batch", fails=True)
        self.assertFalse(self.calls)
        self.flow *= 20
        with (patch.object(client, "LATENCY_CONCURRENCY", 1), patch.object(client, "LATENCY_SPACING_NS", 0)):
            result = self.invoke(*READ, "--sample-read-latency", "--paused-batch")
        self.assertEqual([outcome for _, outcome in result["samples"]], ["ok"] * 20)
        self.assertEqual(sum(call[4] == "/v1/token/root" for call in self.calls), 20)

    def test_elapsed_time_starts_at_the_offer_even_when_one_worker_is_busy(self):
        now = 1000

        def finish(*args):
            nonlocal now
            now += 10
            return {"record_content_matched": True}

        with (patch.object(client, "LATENCY_ATTEMPTS", 3),
              patch.object(client, "LATENCY_CONCURRENCY", 1),
              patch.object(client, "LATENCY_SPACING_NS", 0),
              patch.object(client.time, "monotonic_ns", side_effect=lambda: now),
              patch.object(client, "run", side_effect=finish)):
            self.assertEqual(client.sample_reads(None), [[10, "ok"], [20, "ok"], [30, "ok"]])

    def test_offer_that_expired_in_the_queue_counts_as_timeout_before_any_request(self):
        delay = 600_000_000_000
        with (patch.object(client.time, "monotonic_ns", return_value=delay + 100),
              patch.object(client, "run") as read):
            self.assertEqual(client.sample_read(None, 100), [delay, "timeout"])
        read.assert_not_called()

    def test_latency_spacing_respects_gateway_discovery_limit_and_timeout(self):
        # Each fresh MCP handshake consumes 2 DiscoveryLimiter slots (`initialize`
        # and `notifications/initialized`). Also budget for both control reads
        # in each of three 20-sample pause cycles crossing a minute.
        window_ns = 60 * 1_000_000_000
        sessions_per_window = (window_ns // client.LATENCY_SPACING_NS) + 1
        self.assertLessEqual((sessions_per_window + 3 * 2) * 2, 120)
        batch_secs = ((client.LATENCY_ATTEMPTS - 1) * client.LATENCY_SPACING_NS) / 1_000_000_000
        self.assertLessEqual(batch_secs + 10, 180)

    def test_denial_requires_the_exact_policy_response(self):
        flags = (REPORT, "--expect-floor-denial")
        self.invoke(*flags, fails=True)
        self.flow[-1] = reply(403, refusal("policy_denied", "gate5"))
        self.assertEqual(self.invoke(*flags), {"txn": TXN, "root_status": 200, "gateway_status": 403,
                                               "stage": "gate5", "reason": "policy_denied"})
        for response in (refusal(), refusal("policy_error", "gate5"), refusal("policy_denied", "gate4"),
                         dict(refusal("policy_denied", "gate5"), id=True)):
            self.flow[-1] = reply(403, response)
            self.invoke(*flags, fails=True)

    def test_evaluation_error_must_precede_success_under_the_same_root(self):
        flags = (*READ, REPORT, "--expect-evaluation-error")
        error = dict(refusal("policy_error", "gate5"), id=2)
        self.flow.insert(-1, reply(403, error))
        result = self.invoke(*flags)
        self.assertIs(result["evaluation_error_refused"], True)
        self.assertEqual(self.calls[-2][5]["params"]["arguments"], {"record_id": "policy-error"})
        self.assertEqual(self.calls[-2][6], self.calls[-1][6])
        self.assertNotIn("trace_id", json.dumps(result))
        for status, body in ((200, error), (503, error), (403, dict(error, id=1)),
                             (403, dict(refusal("policy_denied", "gate5"), id=2)),
                             (403, dict(refusal("policy_error", "gate4"), id=2))):
            self.flow[-2] = reply(status, body)
            self.invoke(*flags, fails=True)
            self.assertEqual(len(self.calls), 4)

    def test_root_grant_must_match_the_assigned_agent_before_gateway(self):
        invalid = {
            "issued_token_type": ["other"], "token_type": ["other"],
            "audience": ["https://records.internal/mcp", [GRANT["audience"]]],
            "scope": ["a2a:invoke records:read", ["a2a:invoke"]],
            "cnf": [{"x5t_s256": "0" * 64}, dict(GRANT["cnf"], jkt="0" * 64)],
            "expires_in": [0, 61, True, 1.0], "hops_left": [-1, 3, True, 2.0],
        }
        for name, values in invalid.items():
            for value in [None, *values]:
                with self.subTest(field=name, value=value):
                    grant = GRANT.copy()
                    if value is None:
                        del grant[name]
                    else:
                        grant[name] = value
                    self.flow[0] = reply(200, grant)
                    self.invoke(*READ, REPORT, fails=True)
                    self.assertEqual(len(self.calls), 1)

    def test_malformed_or_ambiguous_root_transaction_stops_before_gateway(self):
        for txn in [None, 1, TXN.upper(), TXN[:-1], TXN + "\n", TXN.replace("-", ""), TOKEN]:
            with self.subTest(txn=txn):
                self.flow[0] = reply(200, dict(GRANT, txn=txn))
                self.invoke(*READ, REPORT, fails=True)
                self.assertEqual(len(self.calls), 1)
        self.flow[0] = (200, b'{"access_token":"a.b.c","txn":"bad","txn":"' + TXN.encode() + b'"}', {})
        self.invoke(*READ, REPORT, fails=True)

    def test_annotation_uses_the_pinned_mcp_session_and_only_returns_a_fixed_result(self):
        for reason, stage in [("tool_unavailable", "gate4"), ("policy_denied", "gate5")]:
            self.flow[-1] = reply(403, refusal(reason, stage))
            self.assertEqual(self.invoke(REFUSAL), {"annotation_refused": True, "gateway_status": 403})
        self.assertEqual([call[5]["method"] for call in self.calls[1:]],
                         ["initialize", "notifications/initialized", "tools/call"])
        for call in self.calls[1:]:
            self.assertEqual(call[:5], ("gateway", 8443, Path("/identities/agent"), client.GATEWAY, "/mcp"))
            self.assertEqual(call[6]["authorization"], "Bearer " + TOKEN)
            self.assertEqual(call[6]["host"], "records.internal")
            self.assertEqual(call[6]["accept"], "application/json, text/event-stream")
        call = self.calls[-1]
        self.assertEqual(call[6]["mcp-session-id"], "session")
        self.assertEqual(call[6]["mcp-protocol-version"], client.PROTOCOL)
        self.assertEqual(call[5]["params"], {
            "name": "annotate_record",
            "arguments": {"record_id": "sample-1", "note": "qualify", "idempotency_key": "qualify-1"},
        })

    def test_http_or_unrelated_mcp_errors_are_not_a_refusal(self):
        for status, body in [
            (200, refusal()), (401, refusal()), (403, {}), (503, refusal()),
            (403, refusal("policy_error", "gate5")), (403, refusal("policy_denied", "gate4")),
            (403, refusal("invalid_token", "gate2")), (403, dict(refusal(), id=True)),
            (403, dict(refusal(), result={})), (403, dict(refusal(), id=2)),
            (403, dict(refusal(), error=dict(refusal()["error"], code=-32602))),
        ]:
            with self.subTest(status=status, body=body):
                self.flow[-1] = reply(status, body)
                self.invoke(REFUSAL, fails=True)

    def test_earlier_refusals_never_count_as_a_tool_refusal(self):
        self.flow[-1] = reply(403, refusal())
        for step in (2, 1, 0):
            self.flow[step] = reply(403, dict(refusal(), reason=TOKEN))
            self.invoke(REFUSAL, fails=True)
            self.assertEqual(len(self.calls), step + 1)

    def test_modes_are_exclusive_before_sending_any_request(self):
        for flags in [(REPORT, REFUSAL), (REFUSAL, *READ), (REPORT, "--keys"), (REFUSAL, "--health"),
                      *(("--authority-check", flag) for flag in [REPORT, REFUSAL, "--keys", "--health", "--after-ack",
                                                                "--expect-floor-denial", "--expect-evaluation-error"]),
                      ("--authority-check", *READ)]:
            self.invoke(*flags, fails=True)
            self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main()
