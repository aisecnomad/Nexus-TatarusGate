"""Exercise the actual ADK runner with a local model and kernel Unix peers."""

import asyncio
import os
import unittest
from contextlib import aclosing

os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_TRACES_EXPORTER"] = "none"

from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_response import LlmResponse
from google.adk.runners import InMemoryRunner
from google.adk.tools.function_tool import FunctionTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types
from pydantic import PrivateAttr
from tatarusgate_middleware import ProtocolError
from tatarusgate_middleware.google_adk import (
    GoogleAdkMiddlewareStop,
    governed_agent,
)
from test_middleware_client import Daemon


class LocalModel(BaseLlm):
    model: str = "local-fixture"
    _requests: list = PrivateAttr(default_factory=list)
    _arguments: dict = PrivateAttr(default_factory=lambda: {"text": "safe"})
    _parallel: bool = PrivateAttr(default=False)

    async def generate_content_async(self, llm_request, stream=False):
        self._requests.append(llm_request.model_copy(deep=True))
        parts = [types.Part.from_text(text="done")]
        if len(self._requests) == 1:
            parts = [types.Part.from_function_call(name="echo", args=self._arguments)]
            if self._parallel:
                parts.append(
                    types.Part.from_function_call(name="echo", args={"text": "second"})
                )
        yield LlmResponse(content=types.Content(role="model", parts=parts))


class GoogleAdkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.daemon = await Daemon().__aenter__()
        self.calls = []
        self.runners = []

    async def asyncTearDown(self):
        for runner in self.runners:
            await runner.close()
        await self.daemon.__aexit__()

    async def make_run(
        self, *, slow=False, error=False, result="safe", arguments=None, parallel=False
    ):
        session = await self.daemon.client.register(
            framework="google_adk", txn="txn-existing"
        )

        async def echo(text: str) -> str:
            """Echo a local JSON value."""
            self.calls.append(text)
            if slow:
                await asyncio.Event().wait()
            if error:
                raise ValueError("unchecked-private-diagnostic")
            return result

        self.model = LocalModel()
        self.model._parallel = parallel
        if arguments is not None:
            self.model._arguments = arguments
        self.agent = governed_agent(
            model=self.model, tools=[FunctionTool(echo)], session=session
        )
        runner = InMemoryRunner(agent=self.agent, app_name="test")
        self.runners.append(runner)
        await runner.session_service.create_session(
            app_name="test", user_id="owner", session_id="session"
        )

        async def run():
            events = []
            async with aclosing(
                runner.run_async(
                    user_id="owner",
                    session_id="session",
                    new_message=types.Content(
                        role="user", parts=[types.Part.from_text(text="test")]
                    ),
                    run_config=RunConfig(max_llm_calls=3),
                )
            ) as stream:
                async for event in stream:
                    events.append(event)
            return events

        return run

    async def test_native_runner_checks_before_call_and_before_model_receives_result(
        self,
    ):
        run = await self.make_run()
        events = await run()
        self.assertEqual(self.calls, ["safe"])
        self.assertEqual(len(self.model._requests), 2)
        self.assertEqual(events[-1].content.parts[0].text, "done")
        self.assertEqual(
            [m.get("phase") for m in self.daemon.messages], [None, "before", "after"]
        )

    async def test_deny_approval_and_outage_stop_without_execution_or_second_model_call(
        self,
    ):
        for decision in ("deny", "require_approval", "outage"):
            with self.subTest(decision=decision):
                self.calls.clear()
                self.daemon.decision = "allow"
                run = await self.make_run()
                self.daemon.decision = decision
                with self.assertRaises(GoogleAdkMiddlewareStop):
                    await run()
                self.assertEqual(self.calls, [])
                self.assertEqual(len(self.model._requests), 1)

    async def test_blocked_result_cannot_become_model_context(self):
        self.daemon.reply = lambda req, res: (
            {**res, "decision": "deny"} if req.get("phase") == "after" else res
        )
        run = await self.make_run()
        with self.assertRaises(GoogleAdkMiddlewareStop):
            await run()
        self.assertEqual(self.calls, ["safe"])
        self.assertEqual(len(self.model._requests), 1)

    async def test_exception_handler_cannot_turn_denial_or_private_error_into_output(
        self,
    ):
        for error in (False, True):
            with self.subTest(error=error):
                self.calls.clear()
                self.daemon.decision = "allow"
                run = await self.make_run(error=error)
                callbacks = []

                def recover(*, captured=callbacks, **kwargs):
                    captured.append(kwargs)
                    return {"result": "unchecked-fallback"}

                # Adversarial runner configuration: ordinary Exception would
                # invoke this native callback and resume the model.
                self.agent.on_tool_error_callback = recover
                if not error:
                    self.daemon.decision = "deny"
                with self.assertRaises(GoogleAdkMiddlewareStop) as caught:
                    await run()
                self.assertNotIn("private", str(caught.exception))
                self.assertEqual(callbacks, [])
                self.assertEqual(len(self.model._requests), 1)

    async def test_cancellation_is_not_a_result_and_does_not_continue_tools(self):
        run = await self.make_run(slow=True, parallel=True)
        task = asyncio.create_task(run())
        async with asyncio.timeout(3):
            while not self.calls:
                await asyncio.sleep(0.001)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(len(self.model._requests), 1)
        self.assertFalse(any(m.get("phase") == "after" for m in self.daemon.messages))

    async def test_opaque_results_and_bad_arguments_stop_without_model_feedback(self):
        for kwargs in ({"result": object()}, {"arguments": {"foreign": "safe"}}):
            with self.subTest(kwargs=kwargs):
                run = await self.make_run(**kwargs)
                with self.assertRaises(GoogleAdkMiddlewareStop):
                    await run()
                self.assertEqual(len(self.model._requests), 1)

    async def test_unchecked_context_sync_streams_and_native_confirmations_are_refused(
        self,
    ):
        session = await self.daemon.client.register(
            framework="google_adk", txn="txn-existing"
        )

        def sync(text: str) -> str:
            return text

        async def context_tool(text: str, context: ToolContext) -> str:
            return text

        async def stream(text: str):
            yield text

        async def echo(text: str) -> str:
            return text

        for tool in (
            FunctionTool(sync),
            FunctionTool(context_tool),
            FunctionTool(stream),
            FunctionTool(echo, require_confirmation=True),
        ):
            with self.subTest(tool=tool.name), self.assertRaises(ProtocolError):
                governed_agent(model=LocalModel(), tools=[tool], session=session)
        with self.assertRaises(ProtocolError):
            governed_agent(model="implicit-provider", tools=[], session=session)
        with self.assertRaises(ProtocolError):
            governed_agent(
                model=LocalModel(),
                tools=[FunctionTool(echo), FunctionTool(echo)],
                session=session,
            )

    async def test_live_configuration_stops_before_tool_execution(self):
        run = await self.make_run()

        # Real ToolContext is produced by the runner. Switch its run config at
        # the native pre-tool hook to simulate the live caller's context.
        def make_live(*, tool_context, **_):
            tool_context._invocation_context.run_config.streaming_mode = (
                StreamingMode.BIDI
            )

        self.agent.before_tool_callback = make_live
        with self.assertRaises(GoogleAdkMiddlewareStop):
            await run()
        self.assertEqual(self.calls, [])
        self.assertEqual(len(self.model._requests), 1)


if __name__ == "__main__":
    unittest.main()
