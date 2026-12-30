"""Offline checks for the diagnostic MCP client used in the disposable cluster."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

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
        for flags in [(REPORT, REFUSAL), (REFUSAL, *READ), (REPORT, "--keys"), (REFUSAL, "--health")]:
            self.invoke(*flags, fails=True)
            self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main()
