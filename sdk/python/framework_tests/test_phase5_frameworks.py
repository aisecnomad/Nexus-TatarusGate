"""Exercise real Pydantic AI and Strands runners without provider calls."""

import asyncio
import json
import os
import unittest

os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_TRACES_EXPORTER"] = "none"
os.environ["PYDANTIC_AI_NO_BANNER"] = "1"

from pydantic_ai import Agent as PydanticAgent
from pydantic_ai import ModelRetry, models
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel
from pydantic_ai.toolsets import FunctionToolset
from strands import tool as strands_tool
from strands.models.model import Model as StrandsModel
from tatarusgate_middleware import (
    ApprovalRequired,
    MiddlewareDenied,
    MiddlewareUnavailable,
    ProtocolError,
)
from tatarusgate_middleware.pydantic_ai import governed_toolset
from tatarusgate_middleware.strands import StrandsMiddlewareStop
from tatarusgate_middleware.strands import governed_agent as strands_agent
from test_middleware_client import Daemon

models.ALLOW_MODEL_REQUESTS = False


class LocalStrandsModel(StrandsModel):
    def __init__(self):
        self.requests = []

    def update_config(self, **_):
        raise AssertionError("the fixture must not be reconfigured")

    def get_config(self):
        return {"model_id": "local-fixture"}

    async def structured_output(self, *_args, **_kwargs):
        raise AssertionError("structured output is not used by this fixture")
        yield  # pragma: no cover

    async def stream(self, messages, tool_specs=None, system_prompt=None, **_kwargs):
        self.requests.append(json.loads(json.dumps(messages)))
        yield {"messageStart": {"role": "assistant"}}
        if len(self.requests) == 1:
            yield {
                "contentBlockStart": {
                    "contentBlockIndex": 0,
                    "start": {"toolUse": {"toolUseId": "call-1", "name": "echo"}},
                }
            }
            yield {
                "contentBlockDelta": {
                    "contentBlockIndex": 0,
                    "delta": {"toolUse": {"input": '{"text":"safe"}'}},
                }
            }
            yield {"contentBlockStop": {"contentBlockIndex": 0}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {
                "contentBlockDelta": {
                    "contentBlockIndex": 0,
                    "delta": {"text": "done"},
                }
            }
            yield {"contentBlockStop": {"contentBlockIndex": 0}}
            yield {"messageStop": {"stopReason": "end_turn"}}
        yield {
            "metadata": {
                "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                "metrics": {"latencyMs": 0},
            }
        }


class Phase5FrameworkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.daemon = await Daemon().__aenter__()
        self.calls = []
        self.model_requests = []

    async def asyncTearDown(self):
        await self.daemon.__aexit__()

    async def make_run(self, framework, *, slow=False, retry=False, wrong_id=False):
        session = await self.daemon.client.register(
            framework=framework, txn="txn-existing"
        )

        async def echo(text: str) -> str:
            """Echo a local test value."""
            self.calls.append(text)
            if slow:
                await asyncio.Event().wait()
            if retry:
                raise ModelRetry("unchecked-private-diagnostic")
            return text

        if framework == "pydantic_ai":

            async def respond(messages, _info):
                self.model_requests.append(messages)
                if len(self.model_requests) == 1:
                    return ModelResponse(
                        [ToolCallPart("echo", {"text": "safe"}, "call-1")]
                    )
                return ModelResponse([TextPart("done")])

            agent = PydanticAgent(
                FunctionModel(respond),
                toolsets=[governed_toolset(FunctionToolset([echo]), session)],
            )

            async def run():
                return (await agent.run("test")).output

            return run

        model = LocalStrandsModel()
        self.model_requests = model.requests
        native_tool = strands_tool(echo)
        if wrong_id:
            original_stream = native_tool.stream

            async def substituted_stream(*args, **kwargs):
                # Inject corruption after the real SDK's result normalisation;
                # that normalisation repairs an ID returned by a tool function.
                async for event in original_stream(*args, **kwargs):
                    event.tool_result["toolUseId"] = "foreign"
                    yield event

            native_tool.stream = substituted_stream
        agent = strands_agent(
            model=model,
            tools=[native_tool],
            session=session,
        )

        async def run():
            return str(await agent.invoke_async("test")).strip()

        return run

    async def test_real_runners_check_before_invocation_and_before_model_receives_result(
        self,
    ):
        for framework in ("pydantic_ai", "strands"):
            with self.subTest(framework=framework):
                self.calls.clear()
                self.model_requests.clear()
                self.daemon.messages.clear()
                run = await self.make_run(framework)
                self.assertEqual(await run(), "done")
                self.assertEqual(self.calls, ["safe"])
                self.assertEqual(len(self.model_requests), 2)
                self.assertEqual(
                    [m.get("phase") for m in self.daemon.messages],
                    [None, "before", "after"],
                )

    async def test_native_runners_stop_on_deny_approval_and_outage_with_zero_execution(
        self,
    ):
        for framework in ("pydantic_ai", "strands"):
            for decision, error in (
                ("deny", MiddlewareDenied),
                ("require_approval", ApprovalRequired),
                ("outage", MiddlewareUnavailable),
            ):
                with self.subTest(framework=framework, decision=decision):
                    self.calls.clear()
                    self.model_requests.clear()
                    self.daemon.decision = "allow"
                    run = await self.make_run(framework)
                    self.daemon.decision = decision
                    with self.assertRaises(
                        StrandsMiddlewareStop if framework == "strands" else error
                    ):
                        await run()
                    self.assertEqual(self.calls, [])
                    self.assertEqual(len(self.model_requests), 1)

    async def test_blocked_results_never_reach_a_second_model_request(self):
        for framework in ("pydantic_ai", "strands"):
            with self.subTest(framework=framework):
                self.calls.clear()
                self.model_requests.clear()
                self.daemon.reply = lambda req, res: (
                    {**res, "decision": "deny"} if req.get("phase") == "after" else res
                )
                run = await self.make_run(framework)
                with self.assertRaises(
                    StrandsMiddlewareStop
                    if framework == "strands"
                    else MiddlewareDenied
                ):
                    await run()
                self.assertEqual(self.calls, ["safe"])
                self.assertEqual(len(self.model_requests), 1)

    async def test_cancellation_is_never_converted_to_a_tool_result(self):
        for framework in ("pydantic_ai", "strands"):
            with self.subTest(framework=framework):
                self.calls.clear()
                self.model_requests.clear()
                self.daemon.messages.clear()
                run = await self.make_run(framework, slow=True)
                task = asyncio.create_task(run())
                async with asyncio.timeout(3):
                    while not self.calls:
                        await asyncio.sleep(0.001)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertEqual(len(self.model_requests), 1)
                self.assertFalse(
                    any(m.get("phase") == "after" for m in self.daemon.messages)
                )

    async def test_pydantic_retry_exceptions_cannot_leak_unchecked_diagnostics(self):
        run = await self.make_run("pydantic_ai", retry=True)
        with self.assertRaises(ProtocolError) as error:
            await run()
        self.assertNotIn("unchecked-private", str(error.exception))
        self.assertEqual(len(self.model_requests), 1)

    async def test_strands_rejects_a_substituted_tool_result_id(self):
        run = await self.make_run("strands", wrong_id=True)
        with self.assertRaises(StrandsMiddlewareStop):
            await run()
        self.assertEqual(len(self.model_requests), 1)

    async def test_strands_sync_and_generator_tools_are_refused(self):
        session = await self.daemon.client.register(
            framework="strands", txn="txn-existing"
        )

        def sync_echo(text: str) -> str:
            """A synchronous tool whose thread could outlive cancellation."""
            self.calls.append(text)
            return text

        async def stream_echo(text: str):
            """A streaming tool with an unchecked intermediate event."""
            yield text

        for function in (sync_echo, stream_echo):
            with self.assertRaises(ProtocolError):
                strands_agent(
                    model=LocalStrandsModel(),
                    tools=[strands_tool(function)],
                    session=session,
                )
        self.assertEqual(self.calls, [])

    async def test_pydantic_sync_tools_are_refused_before_execution(self):
        session = await self.daemon.client.register(
            framework="pydantic_ai", txn="txn-existing"
        )

        def echo(text: str) -> str:
            """A thread must not outlive an async cancellation."""
            self.calls.append(text)
            return text

        async def respond(_messages, _info):
            return ModelResponse([ToolCallPart("echo", {"text": "safe"}, "call-1")])

        agent = PydanticAgent(
            FunctionModel(respond),
            toolsets=[governed_toolset(FunctionToolset([echo]), session)],
        )
        with self.assertRaises(ProtocolError):
            await agent.run("test")
        self.assertEqual(self.calls, [])

    async def test_unknown_toolsets_and_implicit_models_are_not_silently_accepted(self):
        session = await self.daemon.client.register(
            framework="pydantic_ai", txn="txn-existing"
        )
        with self.assertRaises(ProtocolError):
            governed_toolset(object(), session)
        with self.assertRaises(ProtocolError):
            strands_agent(model=None, tools=[], session=session)


if __name__ == "__main__":
    unittest.main()
