"""Translate host JSON through the normal local Engine client."""

import json
import unittest

from test_middleware_client import Daemon
from tatarusgate_middleware import ApprovalRequired, MiddlewareDenied, ProtocolError
from tatarusgate_middleware.hooks import CodingHooks


class HookTests(unittest.IsolatedAsyncioTestCase):
    async def test_correlates_and_withholds_on_all_hosts(self):
        for host in ("claude_code", "codex_cli", "gemini_cli"):
            async with Daemon() as daemon:
                hooks = await CodingHooks.register(
                    daemon.client, dialect=host, txn="tree", session_id="managed"
                )
                self.assertEqual(daemon.messages[0]["framework"], host)
                before, after = ("BeforeTool", "AfterTool") if host == "gemini_cli" else (
                    "PreToolUse", "PostToolUse"
                )
                event = dict(session_id="managed", tool_name="notes", tool_input={"id": 2})
                if host != "gemini_cli":
                    event["tool_use_id"] = "id-one"
                start = json.dumps(dict(event, hook_event_name=before)).encode()
                end = json.dumps(dict(event, hook_event_name=after, tool_response="result")).encode()
                self.assertEqual(await hooks.handle(start), {})
                with self.assertRaises(ProtocolError):
                    await hooks.handle(start)
                daemon.decision = "deny"
                with self.assertRaises(MiddlewareDenied):
                    await hooks.handle(end)
                with self.assertRaises(ProtocolError):
                    await hooks.handle(end)
                self.assertEqual(daemon.messages[1]["call_id"], daemon.messages[2]["call_id"])
                self.assertEqual(len(daemon.messages), 3)

    async def test_wrong_session_ask_and_substituted_arguments_cannot_release(self):
        async with Daemon() as daemon:
            hooks = await CodingHooks.register(
                daemon.client, dialect="gemini_cli", txn="tree", session_id="managed"
            )
            event = dict(session_id="managed", tool_name="notes", tool_input={"id": 1},
                         hook_event_name="BeforeTool")
            with self.assertRaises(ProtocolError):
                await hooks.handle(json.dumps(dict(event, session_id="other")).encode())
            daemon.decision = "require_approval"
            with self.assertRaises(ApprovalRequired):
                await hooks.handle(json.dumps(event).encode())
            daemon.decision = "allow"
            await hooks.handle(json.dumps(event).encode())
            event.update(tool_input={"id": 3}, hook_event_name="AfterTool", tool_response="no")
            with self.assertRaises(ProtocolError):
                await hooks.handle(json.dumps(event).encode())
            self.assertEqual(len(daemon.messages), 3)

    async def test_gemini_correlates_reordered_keys_and_enforces_200_call_cap(self):
        async with Daemon() as daemon:
            hooks = await CodingHooks.register(
                daemon.client, dialect="gemini_cli", txn="tree", session_id="managed"
            )
            # Reordered keys in AfterTool must still correlate via canonical sort_keys=True.
            start = b'{"session_id":"managed","hook_event_name":"BeforeTool","tool_name":"notes","tool_input":{"b":2,"a":{"y":1,"x":0}}}'
            end = b'{"session_id":"managed","hook_event_name":"AfterTool","tool_name":"notes","tool_input":{"a":{"x":0,"y":1},"b":2},"tool_response":"ok"}'
            self.assertEqual(await hooks.handle(start), {})
            self.assertEqual(await hooks.handle(end), {})

            # Remaining 199 calls succeed; the 201st BeforeTool must be refused.
            for idx in range(199):
                b_ev = json.dumps({
                    "session_id": "managed",
                    "hook_event_name": "BeforeTool",
                    "tool_name": "notes",
                    "tool_input": {"i": idx},
                }).encode()
                a_ev = json.dumps({
                    "session_id": "managed",
                    "hook_event_name": "AfterTool",
                    "tool_name": "notes",
                    "tool_input": {"i": idx},
                    "tool_response": "ok",
                }).encode()
                await hooks.handle(b_ev)
                await hooks.handle(a_ev)

            over = json.dumps({
                "session_id": "managed",
                "hook_event_name": "BeforeTool",
                "tool_name": "notes",
                "tool_input": {"i": 200},
            }).encode()
            with self.assertRaisesRegex(ProtocolError, "session_call_limit"):
                await hooks.handle(over)
