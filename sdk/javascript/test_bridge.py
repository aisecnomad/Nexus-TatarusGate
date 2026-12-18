"""Exercise the actual Node process, isolated bridge and named Unix socket."""

import asyncio
import os
from pathlib import Path
import sys
import unittest

from test_middleware_client import Daemon


class BridgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_registration_refusal_and_withholding(self):
        async with Daemon(named=True) as daemon:
            def decide(request, response):
                if request.get("name") == "blocked" or (
                    request.get("name") == "private" and request["phase"] == "after"
                ):
                    response["decision"] = "deny"
                return response

            daemon.reply = decide
            script = """
                import assert from 'node:assert/strict';
                import { registerVercel } from './vercel.mjs';
                import { z } from 'zod';
                const setup = { python: process.env.PYTHON, socketPath: process.env.SOCKET,
                  daemonUid: process.getuid(), txn: 'del-01010101-0101-4101-8101-010101010101' };
                await assert.rejects(registerVercel({...setup, daemonUid: setup.daemonUid + 1}));
                const register = await registerVercel(setup);
                let calls = 0;
                const notes = {inputSchema: z.object({}), execute: async () => ++calls};
                const tools = register({notes, blocked: notes, private: notes});
                await assert.rejects(tools.blocked.execute({}), /tool_denied/);
                assert.equal(calls, 0);
                await assert.rejects(tools.private.execute({}), /tool_denied/);
                assert.equal(calls, 1);
                assert.equal(await tools.notes.execute({}), 2);
            """
            child = await asyncio.create_subprocess_exec(
                "node", "--input-type=module", "-e", script,
                cwd=Path(__file__).resolve().parent,
                env={**os.environ, "PYTHON": sys.executable, "SOCKET": daemon.path},
            )
            self.assertEqual(await asyncio.wait_for(child.wait(), 20), 0)
            self.assertEqual(daemon.messages[0]["framework"], "vercel_ai")
            self.assertEqual([item["phase"] for item in daemon.messages[1:]],
                             ["before", "before", "after", "before", "after"])
            self.assertEqual(daemon.messages[-1]["call_id"], daemon.messages[-2]["call_id"])

    async def test_bridge_rejects_smuggled_keys_and_invalid_shapes(self):
        import json

        bridge = Path(__file__).resolve().parent / "bridge.py"
        for payload in (
            b"[]",
            json.dumps({
                "op": "register",
                "socketPath": "/tmp/s",
                "daemonUid": os.getuid(),
                "txn": "t",
                "extra": "smuggled",
            }).encode(),
            json.dumps({
                "op": "before",
                "socketPath": "/tmp/s",
                "daemonUid": os.getuid(),
                "session": "s" * 32,
                "expires": 9999999999.0,
                "callId": "abc",
                "name": "tool",
                "value": {},
                "extra": 1,
            }).encode(),
            json.dumps({
                "op": "unknown",
                "socketPath": "/tmp/s",
                "daemonUid": os.getuid(),
            }).encode(),
        ):
            with self.subTest(payload=payload):
                proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(bridge),
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, _ = await asyncio.wait_for(proc.communicate(payload), 10)
                self.assertEqual(proc.returncode, 1)
                self.assertEqual(stdout, b"")
