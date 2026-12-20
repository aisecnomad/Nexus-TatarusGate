"""Transport tests use real kernel-checked Unix sockets and adversarial replies."""

import asyncio
import json
import os
import socket
import struct
import tempfile
import time
import unittest
from dataclasses import replace
from unittest.mock import patch

from tatarusgate_middleware.client import (
    MAX_FRAME,
    ApprovalRequired,
    EngineClient,
    MiddlewareDenied,
    MiddlewareUnavailable,
    ProtocolError,
    decode,
    snapshot,
)


class Daemon:
    def __init__(self, *, named=False):
        self.messages = []
        self.before_reply = None
        self.reply = None
        self.wire = None
        self.decision = "allow"
        self.tasks = set()
        self.named = named
        self.closing = False

    async def __aenter__(self):
        self.directory = tempfile.TemporaryDirectory(prefix="tg-")
        self.path = self.directory.name + "/s"
        if self.named:
            self.server = await asyncio.start_unix_server(self.accept, path=self.path)
        else:
            self.real_open = asyncio.open_unix_connection
            self.connector = patch("asyncio.open_unix_connection", self.open_pair)
            self.connector.start()
        self.client = EngineClient(self.path, os.getuid(), 0.5)
        return self

    async def __aexit__(self, *_):
        self.closing = True
        if self.named:
            self.server.close()
        else:
            self.connector.stop()
        for task in tuple(self.tasks):
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        if self.named:
            # Python 3.12 waits for active clients here. Cancel handlers first:
            # a test deliberately parks one forever to exercise cancellation.
            async with asyncio.timeout(2):
                await self.server.wait_closed()
        self.directory.cleanup()

    def accept(self, reader, writer):
        if self.closing:
            writer.close()
            return
        task = asyncio.create_task(self.serve(reader, writer))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def open_pair(self, path, **kwargs):
        # Local component tests use real kernel sockets without a filesystem
        # listener. The hosted named-transport suite runs these same cases
        # against start_unix_server, without patching the connector.
        if path != self.path:
            raise FileNotFoundError(path)
        client, server = socket.socketpair()
        client.setblocking(False)
        server.setblocking(False)
        reader, writer = await self.real_open(sock=server)
        self.accept(reader, writer)
        return await self.real_open(sock=client, **kwargs)

    async def serve(self, reader, writer):
        try:
            size = struct.unpack("!I", await reader.readexactly(4))[0]
            if size > MAX_FRAME:
                return
            request = decode(await reader.readexactly(size))
            self.messages.append(request)
            if self.before_reply:
                await self.before_reply(request)
            common = {
                "v": 1,
                "request_id": request["request_id"],
                "assurance": "cooperative",
            }
            if request["op"] == "register":
                response = {
                    **common,
                    "outcome": "registered",
                    "session": "s" * 32,
                    "expires_in_ms": 900000,
                }
            else:
                response = {**common, "decision": self.decision, "reason": "policy"}
            if self.reply:
                response = self.reply(request, response)
            if type(response) is bytes:
                payload = response
            else:
                payload = json.dumps(response).encode()
            writer.write(
                self.wire
                if self.wire is not None
                else struct.pack("!I", len(payload)) + payload
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass


class TransportTests(unittest.IsolatedAsyncioTestCase):
    named = False

    async def asyncSetUp(self):
        self.daemon = await Daemon(named=self.named).__aenter__()

    async def asyncTearDown(self):
        await self.daemon.__aexit__()

    async def session(self):
        return await self.daemon.client.register(
            framework="langgraph", txn="txn-existing"
        )

    async def invoke(self, session, calls, arguments=None):
        async def run(captured):
            calls.append(captured)
            return {"result": "hello"}

        return await session.invoke(
            kind="tool", name="echo", arguments=arguments or {}, execute=run
        )

    async def test_register_check_execute_check_order_and_correlation(self):
        session = await self.session()
        calls = []
        self.assertEqual(
            await self.invoke(session, calls, {"x": 1}), {"result": "hello"}
        )
        self.assertEqual(calls, [{"x": 1}])
        register, before, after = self.daemon.messages
        self.assertEqual(register["op"], "register")
        self.assertEqual(before["phase"], "before")
        self.assertEqual(after["phase"], "after")
        self.assertEqual(before["call_id"], after["call_id"])
        self.assertNotEqual(before["request_id"], after["request_id"])
        self.assertNotIn(session.token, repr(session))

    async def test_denial_approval_and_outage_never_execute(self):
        session = await self.session()
        for verdict, exception in (
            ("deny", MiddlewareDenied),
            ("require_approval", ApprovalRequired),
            ("outage", MiddlewareUnavailable),
            ("modify", ProtocolError),
        ):
            with self.subTest(verdict=verdict):
                self.daemon.decision = verdict
                calls = []
                with self.assertRaises(exception):
                    await self.invoke(session, calls)
                self.assertEqual(calls, [])

    async def test_response_denial_withholds_result_after_execution(self):
        session = await self.session()
        self.daemon.reply = lambda req, res: (
            {**res, "decision": "deny"} if req.get("phase") == "after" else res
        )
        calls = []
        with self.assertRaises(MiddlewareDenied):
            await self.invoke(session, calls)
        self.assertEqual(len(calls), 1)

    async def test_peer_mismatch_sends_no_content(self):
        self.daemon.client = replace(self.daemon.client, daemon_uid=os.getuid() + 1)
        with self.assertRaisesRegex(ProtocolError, "wrong_engine_peer"):
            await self.session()
        self.assertEqual(self.daemon.messages, [])

    async def test_deadline_covers_a_slow_complete_exchange(self):
        session = await self.session()
        self.daemon.client = replace(self.daemon.client, timeout_seconds=0.03)
        session = replace(session, client=self.daemon.client)
        self.daemon.before_reply = lambda _: asyncio.sleep(0.2)
        started = time.monotonic()
        with self.assertRaises(MiddlewareUnavailable):
            await self.invoke(session, [])
        self.assertLess(time.monotonic() - started, 0.18)

    async def test_request_mutation_during_check_cannot_change_execution(self):
        session = await self.session()
        original = {"path": ["safe"]}

        async def mutate(_):
            original["path"][0] = "dangerous"

        self.daemon.before_reply = mutate
        calls = []
        await self.invoke(session, calls, original)
        self.assertEqual(calls, [{"path": ["safe"]}])

    async def test_malformed_boundaries_never_execute(self):
        session = await self.session()
        mutations = (
            lambda r: {**r, "request_id": "other"},
            lambda r: {**r, "assurance": "boundary"},
            lambda r: {**r, "v": True},
            lambda r: {**r, "extra": "smuggled"},
            lambda r: {**r, "decision": True},
            lambda r: {**r, "reason": "untrusted text\nsecret"},
            lambda r: b'{"v":1,"v":1}',
            lambda r: b"\xff",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                self.daemon.reply = lambda _, response, mutation=mutation: mutation(
                    response
                )
                calls = []
                with self.assertRaises(ProtocolError):
                    await self.invoke(session, calls)
                self.assertFalse(calls)

    async def test_bad_registration_lifetime_or_handle_is_refused(self):
        for field, value in (
            ("expires_in_ms", True),
            ("expires_in_ms", 900001),
            ("expires_in_ms", 0),
            ("session", "short"),
            ("outcome", "allow"),
        ):
            self.daemon.reply = lambda _, response, field=field, value=value: {
                **response,
                field: value,
            }
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(ProtocolError),
            ):
                await self.session()

    async def test_expired_registration_does_not_contact_daemon(self):
        session = replace(await self.session(), expires_at=time.monotonic() - 1)
        with self.assertRaisesRegex(MiddlewareUnavailable, "registration_expired"):
            await self.invoke(session, [])
        self.assertEqual(len(self.daemon.messages), 1)

    async def test_trailing_response_data_is_refused(self):
        session = await self.session()

        def extra_frame(_, response):
            raw = json.dumps(response).encode()
            self.daemon.wire = struct.pack("!I", len(raw)) + raw + b"extra"
            return response

        self.daemon.reply = extra_frame
        calls = []
        with self.assertRaisesRegex(ProtocolError, "trailing_response_data"):
            await self.invoke(session, calls)
        self.assertEqual(calls, [])

    async def test_oversized_or_truncated_frames_never_execute(self):
        session = await self.session()
        for wire, error in (
            (struct.pack("!I", MAX_FRAME + 1), ProtocolError),
            (struct.pack("!I", 0), ProtocolError),
            (b"\x00\x00", MiddlewareUnavailable),
            (struct.pack("!I", 10) + b"{}", MiddlewareUnavailable),
        ):
            with self.subTest(wire=wire):
                self.daemon.wire = wire
                calls = []
                with self.assertRaises(error):
                    await self.invoke(session, calls)
                self.assertEqual(calls, [])

    async def test_registration_expiring_while_waiting_does_not_execute(self):
        session = replace(await self.session(), expires_at=time.monotonic() + 0.02)
        self.daemon.before_reply = lambda _: asyncio.sleep(0.04)
        calls = []
        with self.assertRaises(MiddlewareUnavailable):
            await self.invoke(session, calls)
        self.assertEqual(calls, [])

    async def test_cancellation_before_decision_does_not_execute(self):
        session = await self.session()
        reached = asyncio.Event()

        async def wait(_):
            reached.set()
            await asyncio.Event().wait()

        self.daemon.before_reply = wait
        calls = []
        task = asyncio.create_task(self.invoke(session, calls))
        await reached.wait()
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(calls, [])

    async def test_each_concurrent_call_has_its_own_correlation(self):
        session = await self.session()
        calls = []
        await asyncio.gather(
            *(self.invoke(session, calls, {"i": i}) for i in range(20))
        )
        before = [r for r in self.daemon.messages if r.get("phase") == "before"]
        after = [r for r in self.daemon.messages if r.get("phase") == "after"]
        self.assertEqual(len({r["call_id"] for r in before}), 20)
        self.assertEqual({r["call_id"] for r in before}, {r["call_id"] for r in after})


class JsonTests(unittest.TestCase):
    def test_ambiguous_oversized_or_unserializable_values_are_rejected(self):
        cycle = []
        cycle.append(cycle)

        class CustomString(str):
            pass

        for value in (
            float("nan"),
            float("inf"),
            2**53,
            float(2**53),
            -float(2**53),
            1e20,
            {"$serde_json::private::Number": "1"},
            {"\ud800": "surrogate_key"},
            {1: "x"},
            object(),
            CustomString("x"),
            cycle,
            [None] * 20001,
            {f"k{i}": i for i in range(10000)},  # 1 + 10000 keys + 10000 values = 20001 > MAX_NODES
            "x" * (MAX_FRAME + 1),
        ):
            with self.subTest(kind=type(value)), self.assertRaises(ProtocolError):
                snapshot(value)
        for raw in (
            '{"x": 1, "x": 2}',
            '{"$serde_json::private::Number":"1"}',
            "NaN",
            "1e999",
            "1e20",
            '"\\ud800"',
            '{"\\ud800":1}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ProtocolError):
                snapshot(decode(raw))
        # Positive boundary: floats outside the V9 band and dicts within MAX_NODES succeed.
        self.assertEqual(snapshot(1e21), 1e21)
        self.assertEqual(snapshot({"k": 1.5}), {"k": 1.5})

    def test_invoke_depth_headroom_rejects_depth_32_before_execution(self):
        async def run_case():
            async with Daemon() as daemon:
                session = await daemon.client.register(framework="langgraph", txn="txn-depth")
                calls = []

                async def exec_fn(captured):
                    calls.append(captured)
                    return {"ok": True}

                # Depth 31 fits inside the check envelope (depth 32) and succeeds.
                ok_nested: object = 1
                for _ in range(31):
                    ok_nested = [ok_nested]
                res = await session.invoke(kind="tool", name="deep", arguments=ok_nested, execute=exec_fn)
                self.assertEqual(res, {"ok": True})
                self.assertEqual(len(calls), 1)

                # Depth 32 would overflow MAX_DEPTH once wrapped in the check envelope
                # and must fail before execution.
                too_deep: object = 1
                for _ in range(32):
                    too_deep = [too_deep]
                with self.assertRaisesRegex(ProtocolError, "json_structure_limit"):
                    await session.invoke(kind="tool", name="deep", arguments=too_deep, execute=exec_fn)
                self.assertEqual(len(calls), 1)

        asyncio.run(run_case())

    def test_configuration_validation(self):
        for path, uid, timeout in (
            ("relative", 0, 1),
            ("/tmp/x", -1, 1),
            ("/tmp/x", True, 1),
            ("/tmp/x", 0, float("nan")),
            ("/tmp/x", 0, 0),
            ("/tmp/x", 0, 31),
        ):
            with self.assertRaises(ValueError):
                EngineClient(path, uid, timeout)

    def test_decode_rejects_noncanonical_and_oversized_numbers(self):
        for raw_num in (
            b"-0",
            b"-0.0",
            b"1e-400",
            b"-1e-400",
            b"1e400",
            b"9007199254740993",
            b"1" + b"0" * 25,
            b"1e20",
            b"1.23456789012345678e30",
            b"1" + b"0" * 21 + b".0",
            b"1." + b"0" * 62 + b"e+21",
            b"1." + b"0" * 4096 + b"e+21",
        ):
            with self.subTest(raw_num=raw_num):
                with self.assertRaises(ProtocolError):
                    decode(b'{"v":' + raw_num + b"}")
        self.assertEqual(decode(b'{"v":1e+21}'), {"v": 1e21})


if __name__ == "__main__":
    unittest.main()
