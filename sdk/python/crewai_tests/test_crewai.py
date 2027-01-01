"""Real CrewAI Agent/Flow dispatch, using local model responses and Unix peers."""

import asyncio
import importlib
import json
import os
import sys
import unittest

os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["CREWAI_TRACING_ENABLED"] = "false"

# This isolated compatibility suite only exchanges text. Until Pillow ships
# a fixed wheel for GHSA-rr9w-vmjp-9cg9, deny both imports before CrewAI loads.
_IMAGE_MATH = ("PIL.ImageMath", "PIL._imagingmath")
if any(name in sys.modules for name in _IMAGE_MATH):
    raise RuntimeError("ImageMath loaded before CrewAI test isolation")
for name in _IMAGE_MATH:
    sys.modules[name] = None
    unittest.addModuleCleanup(sys.modules.pop, name, None)

from crewai.llms.base_llm import BaseLLM
from crewai.tools.base_tool import tool
from pydantic import PrivateAttr
from tatarusgate_middleware import ProtocolError
from tatarusgate_middleware.crewai import CrewAiMiddlewareStop, governed_crew
from test_middleware_client import Daemon


class ImageMathIsolationTests(unittest.TestCase):
    """Pin the compensating control for GHSA-rr9w-vmjp-9cg9.

    Pillow 13.0.0 has no fixed wheel. The suite exchanges text only, so the
    vulnerable ImageMath modules must stay unimportable even after CrewAI and
    its transitive imports have loaded.
    """

    def test_vulnerable_modules_cannot_be_imported(self):
        for name in _IMAGE_MATH:
            with self.subTest(module=name), self.assertRaises(ImportError):
                importlib.import_module(name)

    def test_from_import_is_denied(self):
        with self.assertRaises(ImportError):
            __import__("PIL", fromlist=["ImageMath"])

    def test_no_real_imagemath_module_is_loaded(self):
        for name in _IMAGE_MATH:
            with self.subTest(module=name):
                self.assertIsNone(sys.modules.get(name))


class LocalModel(BaseLLM):
    _requests: list = PrivateAttr(default_factory=list)
    _arguments: dict = PrivateAttr(default_factory=lambda: {"text": "safe"})
    _repeat: bool = PrivateAttr(default=False)
    _tool_name: str = PrivateAttr(default="echo")

    def call(self, *args, **kwargs):
        raise AssertionError("synchronous model dispatch is unsupported")

    async def acall(self, messages, **kwargs):
        self._requests.append(json.loads(json.dumps(messages)))
        if len(self._requests) == 1 or self._repeat:
            return (
                "Thought: call the local tool\nAction: "
                + self._tool_name
                + "\nAction Input: "
                + json.dumps(self._arguments)
            )
        return "Thought: finished\nFinal Answer: done"


class CrewAiTests(unittest.IsolatedAsyncioTestCase):
    def test_image_math_is_excluded_from_the_compatibility_process(self):
        for name in _IMAGE_MATH:
            with self.subTest(module=name), self.assertRaises(ModuleNotFoundError):
                __import__(name)

    async def asyncSetUp(self):
        self.daemon = await Daemon().__aenter__()
        self.calls = []
        self.cancelled = asyncio.Event()

    async def asyncTearDown(self):
        await self.daemon.__aexit__()

    async def make_run(self, *, slow=False, error=False, result="safe", arguments=None):
        session = await self.daemon.client.register(
            framework="crewai", txn="txn-existing"
        )

        @tool
        async def echo(text: str) -> str:
            """Echo a local JSON value."""
            self.calls.append(text)
            if slow:
                try:
                    await asyncio.Event().wait()
                finally:
                    self.cancelled.set()
            if error:
                raise ValueError("unchecked-private-diagnostic")
            return result

        self.model = LocalModel(model="local-fixture")
        if arguments is not None:
            self.model._arguments = arguments
        self.crew = governed_crew(
            model=self.model,
            tools=[echo],
            session=session,
            role="tester",
            goal="test local tools",
            backstory="local test",
            task_description="test",
            expected_output="done",
        )
        self.agent = self.crew.agents[0]

        async def run():
            async with asyncio.timeout(5):
                return await self.crew.akickoff()

        return run

    async def test_native_runner_checks_tool_before_execution_and_before_result(self):
        run = await self.make_run()
        result = await run()
        self.assertEqual(result.raw, "done")
        self.assertEqual(self.calls, ["safe"])
        self.assertEqual(len(self.model._requests), 2)
        self.assertEqual(
            [m.get("phase") for m in self.daemon.messages], [None, "before", "after"]
        )

    async def test_denial_approval_outage_cannot_retry_or_execute(self):
        for decision in ("deny", "require_approval", "outage"):
            with self.subTest(decision=decision):
                self.calls.clear()
                self.daemon.decision = "allow"
                run = await self.make_run()
                self.daemon.decision = decision
                with self.assertRaises(CrewAiMiddlewareStop):
                    await run()
                self.assertEqual(self.calls, [])
                self.assertEqual(len(self.model._requests), 1)

    async def test_blocked_outputs_and_private_errors_are_not_model_context(self):
        for error in (False, True):
            with self.subTest(error=error):
                self.calls.clear()
                self.daemon.reply = lambda req, res: (
                    {**res, "decision": "deny"} if req.get("phase") == "after" else res
                )
                run = await self.make_run(error=error)
                with self.assertRaises(CrewAiMiddlewareStop) as caught:
                    await run()
                self.assertNotIn("private", str(caught.exception))
                self.assertEqual(self.calls, ["safe"])
                self.assertEqual(len(self.model._requests), 1)

    async def test_cancelled_runner_cancels_the_real_tool_coroutine(self):
        run = await self.make_run(slow=True)
        task = asyncio.create_task(run())
        async with asyncio.timeout(3):
            while not self.calls:
                if task.done():
                    await task
                await asyncio.sleep(0.001)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(self.cancelled.is_set())
        self.assertEqual(len(self.model._requests), 1)
        self.assertFalse(any(m.get("phase") == "after" for m in self.daemon.messages))

    async def test_opaque_results_and_malformed_arguments_stop(self):
        for kwargs in ({"result": object()}, {"arguments": {"unknown": "safe"}}):
            with self.subTest(kwargs=kwargs):
                run = await self.make_run(**kwargs)
                with self.assertRaises(CrewAiMiddlewareStop):
                    await run()
                self.assertEqual(len(self.model._requests), 1)

    async def test_new_run_cannot_reuse_a_previously_allowed_cached_result(self):
        run = await self.make_run()
        await run()
        self.model._requests.clear()
        self.daemon.decision = "deny"
        with self.assertRaises(CrewAiMiddlewareStop):
            await run()
        self.assertEqual(self.calls, ["safe"])
        self.assertEqual(len(self.model._requests), 1)
        self.assertFalse(self.agent.cache)
        self.assertIsNone(self.agent.tools_handler.cache)

    async def test_sync_dispatch_refused_without_calling_the_underlying_function(self):
        await self.make_run()
        checked = self.agent.tools[0].to_structured_tool()
        with self.assertRaises(CrewAiMiddlewareStop):
            checked.invoke({"text": "safe"})
        self.assertEqual(self.calls, [])

    async def test_repeated_call_in_one_run_still_requires_a_fresh_policy_check(self):
        run = await self.make_run()
        self.model._repeat = True

        def change_policy(req, res):
            if req.get("phase") == "after":
                self.daemon.decision = "deny"
            return res

        self.daemon.reply = change_policy
        with self.assertRaises(CrewAiMiddlewareStop):
            await run()
        self.assertEqual(self.calls, ["safe"])
        self.assertEqual(len(self.model._requests), 2)
        self.assertEqual(
            [m.get("phase") for m in self.daemon.messages],
            [None, "before", "after", "before"],
        )

    async def test_unknown_tool_is_a_fatal_stop_without_model_feedback(self):
        run = await self.make_run()
        self.model._tool_name = "missing_tool"
        with self.assertRaises(CrewAiMiddlewareStop):
            await run()
        self.assertEqual(self.calls, [])
        self.assertEqual(len(self.model._requests), 1)

    async def test_iteration_exhaustion_has_no_sync_model_fallback(self):
        run = await self.make_run()
        self.agent.max_iter = 1
        with self.assertRaises(CrewAiMiddlewareStop):
            await run()
        self.assertEqual(len(self.model._requests), 1)

    async def test_sync_tools_and_implicit_models_are_refused(self):
        session = await self.daemon.client.register(
            framework="crewai", txn="txn-existing"
        )

        @tool
        def echo(text: str) -> str:
            """Echo a test value synchronously."""
            return text

        for model, tools in ((LocalModel(model="local"), [echo]), ("implicit", [])):
            with self.subTest(model=model), self.assertRaises(ProtocolError):
                governed_crew(
                    model=model,
                    tools=tools,
                    session=session,
                    role="r",
                    goal="g",
                    backstory="b",
                    task_description="test",
                    expected_output="done",
                )


if __name__ == "__main__":
    unittest.main()
