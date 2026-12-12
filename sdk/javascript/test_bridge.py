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
