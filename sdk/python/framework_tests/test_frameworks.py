"""Run the real pinned frameworks with deterministic local tools and models."""

import asyncio
import unittest

from agents import Agent, RunConfig, Runner, WebSearchTool, function_tool
from agents.exceptions import UserError
from agents.testing.model import ScriptedModel
from agents.tracing import set_trace_provider
from agents.tracing.provider import DefaultTraceProvider
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.types import Command
from openai.types.responses import ResponseFunctionToolCall
from tatarusgate_middleware import (
    ApprovalRequired,
    MiddlewareDenied,
    MiddlewareUnavailable,
    ProtocolError,
)
from tatarusgate_middleware.langgraph import governed_tool_node
from tatarusgate_middleware.openai_agents import governed_function_tool
from test_middleware_client import Daemon


class FrameworkTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # No external model, tracing exporter or credentials are used by tests.
        provider = DefaultTraceProvider()
        provider.set_disabled(True)
        set_trace_provider(provider)
        self.daemon = await Daemon().__aenter__()
        self.calls = []

    async def asyncTearDown(self):
        await self.daemon.__aexit__()

    async def make_run(self, framework, *, slow=False, command=False):
        session = await self.daemon.client.register(
            framework=framework, txn="txn-existing"
        )
        calls = self.calls

        async def echo(text: str) -> str:
            """Echo a local value."""
            calls.append(text)
            if slow:
                await asyncio.Event().wait()
            if command:
                return Command(
                    update={
                        "messages": [
                            ToolMessage(content="unchecked", tool_call_id="call-1")
                        ]
                    }
                )
            return text

        if framework == "langgraph":
            node = governed_tool_node([tool(echo)], session)
            graph = StateGraph(MessagesState)
            graph.add_node("tools", node)
            graph.add_edge(START, "tools")
            graph.add_edge("tools", END)
            compiled = graph.compile()
            state = {
                "messages": [
                    AIMessage(
                        content="",
                        tool_calls=[
                            {
                                "name": "echo",
                                "args": {"text": "safe"},
                                "id": "call-1",
                                "type": "tool_call",
                            }
                        ],
                    )
                ]
            }

            async def run():
                result = await compiled.ainvoke(state)
                return result["messages"][-1].content

            return run

        original = function_tool(echo, failure_error_function=None)
        wrapped = governed_function_tool(original, session)
        self.assertIsNot(original, wrapped)
        self.assertIsNot(original.on_invoke_tool, wrapped.on_invoke_tool)
        model = ScriptedModel(
            [
                [
                    ResponseFunctionToolCall(
                        id="fc_1",
                        call_id="call-1",
                        name="echo",
                        arguments='{"text":"safe"}',
                        type="function_call",
                        status="completed",
                    )
                ]
            ]
        )
        agent = Agent(
            name="local-test",
            model=model,
            tools=[wrapped],
            tool_use_behavior="stop_on_first_tool",
        )

        async def run():
            result = await Runner.run(
                agent, "test", run_config=RunConfig(tracing_disabled=True)
            )
            return result.final_output

        return run

    async def test_both_real_runners_check_before_execution_and_before_return(self):
        for framework in ("langgraph", "openai_agents"):
            with self.subTest(framework=framework):
                self.daemon.messages.clear()
                self.calls.clear()
                run = await self.make_run(framework)
                self.assertEqual(await run(), "safe")
                self.assertEqual(self.calls, ["safe"])
                self.assertEqual(
                    [r.get("phase") for r in self.daemon.messages],
                    [None, "before", "after"],
                )

    async def test_real_runners_stop_on_precheck_denial_approval_or_outage(self):
        for framework in ("langgraph", "openai_agents"):
            for decision, error in (
                ("deny", MiddlewareDenied),
                ("require_approval", ApprovalRequired),
                ("outage", MiddlewareUnavailable),
            ):
                with self.subTest(framework=framework, decision=decision):
                    self.calls.clear()
                    run = await self.make_run(framework)
                    self.daemon.decision = decision
                    with self.assertRaises(
                        UserError if framework == "openai_agents" else error
                    ) as raised:
                        await run()
                    if framework == "openai_agents":
                        self.assertIsInstance(raised.exception.__cause__, error)
                    self.assertEqual(self.calls, [])

    async def test_real_runners_withhold_blocked_results(self):
        for framework in ("langgraph", "openai_agents"):
            with self.subTest(framework=framework):
                self.calls.clear()
                self.daemon.reply = lambda req, res: (
                    {**res, "decision": "deny"} if req.get("phase") == "after" else res
                )
                run = await self.make_run(framework)
                with self.assertRaises(
                    UserError if framework == "openai_agents" else MiddlewareDenied
                ) as raised:
                    await run()
                if framework == "openai_agents":
                    self.assertIsInstance(raised.exception.__cause__, MiddlewareDenied)
                self.assertEqual(self.calls, ["safe"])

    async def test_real_runners_do_not_turn_cancellation_into_tool_output(self):
        for framework in ("langgraph", "openai_agents"):
            with self.subTest(framework=framework):
                self.calls.clear()
                run = await self.make_run(framework, slow=True)
                task = asyncio.create_task(run())
                async with asyncio.timeout(2):
                    while not self.calls:
                        await asyncio.sleep(0.001)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertFalse(
                    any(r.get("phase") == "after" for r in self.daemon.messages)
                )

    async def test_langgraph_graph_updates_cannot_escape_response_inspection(self):
        run = await self.make_run("langgraph", command=True)
        with self.assertRaises(ProtocolError):
            await run()

    async def test_hosted_openai_tools_are_explicitly_unsupported(self):
        session = await self.daemon.client.register(
            framework="openai_agents", txn="txn-existing"
        )
        with self.assertRaises(TypeError):
            governed_function_tool(WebSearchTool(), session)


if __name__ == "__main__":
    unittest.main()
