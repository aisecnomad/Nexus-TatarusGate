"""Native model, memory and tool boundaries without provider credentials."""

import unittest

from agents import Agent, Runner, RunConfig, SQLiteSession, function_tool
from agents.testing.model import ScriptedModel
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.store.memory import InMemoryStore
from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

from tatarusgate_middleware import MiddlewareDenied, ProtocolError
from tatarusgate_middleware import langgraph, openai_agents
from test_middleware_client import Daemon


class NativeModelMemoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.daemon = await Daemon().__aenter__()
        self.addAsyncCleanup(self.daemon.__aexit__)
        self.effects = []

    def block(self, kind, phase, operation=None):
        def verdict(req, res):
            if req.get("kind") == kind and req.get("phase") == phase and (
                operation is None or req["input"]["operation"] == operation
            ):
                return {**res, "decision": "deny"}
            return res

        self.daemon.reply = verdict

    async def make_run(self, framework):
        session = await self.daemon.client.register(
            framework=framework, txn="txn-existing"
        )

        async def echo(text: str) -> str:
            """Return the selected note."""
            self.effects.append(text)
            return text

        if framework == "openai_agents":
            delegate = ScriptedModel([[
                ResponseFunctionToolCall(
                    id="fc_1", call_id="call-1", name="echo",
                    arguments='{"text":"safe"}', type="function_call",
                    status="completed",
                )
            ]])
            history = SQLiteSession("bound-history")
            self.addCleanup(history.close)
            checked = openai_agents.GovernedHistory(history, session, route="notes")
            agent = Agent(
                name="worker",
                model=openai_agents.governed_model(delegate, session, route="chat"),
                tools=[openai_agents.governed_function_tool(
                    function_tool(echo, failure_error_function=None), session
                )],
                tool_use_behavior="stop_on_first_tool",
            )

            async def run():
                result = await Runner.run(
                    agent, "test", session=checked,
                    run_config=RunConfig(tracing_disabled=True),
                )
                return result.final_output

            return run, lambda: len(delegate.calls), history.get_items

        calls = []
        store = InMemoryStore()
        namespace = ("tenant", "user")
        checked = langgraph.GovernedStore(
            store, session, route="notes", namespace=namespace
        )
        answer = AIMessage(content="", tool_calls=[
            {"name": "echo", "args": {"text": "safe"}, "id": "call-1", "type": "tool_call"}
        ])

        class Chat(FakeMessagesListChatModel):
            async def ainvoke(self, *args, **kwargs):
                if not self.disable_streaming:
                    raise RuntimeError("a callback could activate streaming")
                calls.append("model")
                return await super().ainvoke(*args, **kwargs)

        async def read(state):
            previous = await checked.read("note")
            return {"messages": [HumanMessage(content=previous["text"] if previous else "test")]}

        async def save(state):
            await checked.write("note", {"text": state["messages"][-1].content})
            return {}

        graph = StateGraph(MessagesState)
        graph.add_node("load", read)
        graph.add_node("model", langgraph.governed_model_node(
            Chat(responses=[answer]), session, route="chat"
        ))
        graph.add_node("tools", langgraph.governed_tool_node([tool(echo)], session))
        graph.add_node("save", save)
        graph.add_edge(START, "load")
        graph.add_edge("load", "model")
        graph.add_edge("model", "tools")
        graph.add_edge("tools", "save")
        graph.add_edge("save", END)
        compiled = graph.compile()

        async def run():
            result = await compiled.ainvoke({"messages": []})
            return result["messages"][-1].content

        return run, lambda: len(calls), lambda: store.aget(namespace, "note")

    async def test_native_runners_require_approved_memory_model_tool_and_write(self):
        for framework in ("langgraph", "openai_agents"):
            with self.subTest(framework=framework):
                self.daemon.messages.clear()
                self.effects.clear()
                run, calls, stored = await self.make_run(framework)
                self.assertEqual(await run(), "safe")
                self.assertEqual(calls(), 1)
                self.assertEqual(self.effects, ["safe"])
                self.assertTrue(await stored())
                checks = [m for m in self.daemon.messages if m["op"] == "check"]
                steps = ["memory", "model", "tool", "memory"]
                if framework == "openai_agents":
                    # Runner separately commits the authorized user message
                    # before asking the model, then appends the tool result.
                    steps.insert(1, "memory")
                    self.assertEqual(checks[2]["input"]["operation"], "append")
                    self.assertEqual(checks[2]["input"]["items"], [{"content": "test", "role": "user"}])
                self.assertEqual(
                    [(m["kind"], m["phase"]) for m in checks],
                    [(kind, phase) for kind in steps
                     for phase in ("before", "after")],
                )
                for before, after in zip(checks[::2], checks[1::2], strict=True):
                    self.assertEqual(before["call_id"], after["call_id"])
                self.assertEqual(len({m["call_id"] for m in checks}), len(steps))

    async def test_native_runners_stop_at_denied_step_without_retries(self):
        for framework in ("langgraph", "openai_agents"):
            for kind, phase, op, expected in (
                ("memory", "before", "read", 0),
                ("memory", "after", None, 0),
                ("model", "before", None, 0),
                ("model", "after", None, 1),
                ("memory", "before", "write" if framework == "langgraph" else "append", None),
            ):
                with self.subTest(framework=framework, kind=kind, phase=phase, op=op):
                    self.effects.clear()
                    self.daemon.messages.clear()
                    self.block(kind, phase, op)
                    run, calls, stored = await self.make_run(framework)
                    with self.assertRaises(MiddlewareDenied):
                        await run()
                    if framework == "openai_agents" and kind == "model":
                        self.assertEqual(await stored(), [{"content": "test", "role": "user"}])
                    else:
                        self.assertFalse(await stored())
                    denied = [m for m in self.daemon.messages
                              if m.get("kind") == kind and m["phase"] == phase
                              and (op is None or m["input"]["operation"] == op)]
                    self.assertEqual(len(denied), 1)
                    if expected is None:
                        expected = int(framework == "langgraph")
                        self.assertEqual(self.effects, ["safe"] if expected else [])
                    else:
                        self.assertEqual(self.effects, [])
                    self.assertEqual(calls(), expected)
                    self.assertEqual(self.daemon.messages[-1]["kind"], kind)
                    self.assertEqual(self.daemon.messages[-1]["phase"], phase)

    async def test_langgraph_persists_only_the_checked_snapshot_and_withholds_reads(self):
        session = await self.daemon.client.register(framework="langgraph", txn="txn-existing")
        store = InMemoryStore()
        memory = langgraph.GovernedStore(
            store, session, route="notes", namespace=("tenant", "user")
        )
        data = {"text": ["safe"]}

        async def change_while_waiting(request):
            if request.get("phase") == "before":
                data["text"].append("late")

        self.daemon.before_reply = change_while_waiting
        await memory.write("note", data)
        self.daemon.before_reply = None
        self.assertEqual(data["text"], ["safe", "late"])
        self.assertEqual(await memory.read("note"), {"text": ["safe"]})
        self.block("memory", "after")
        with self.assertRaises(MiddlewareDenied):
            await memory.read("note")

    async def test_openai_rebinding_history_during_authorization_stops_before_append(self):
        session = await self.daemon.client.register(framework="openai_agents", txn="txn-existing")
        store = SQLiteSession("original")
        self.addCleanup(store.close)
        history = openai_agents.GovernedHistory(store, session, route="notes")

        async def rebind(request):
            store.session_id = "other"

        self.daemon.before_reply = rebind
        with self.assertRaises(ProtocolError):
            await history.add_items([{"role": "user", "content": "text"}])
        self.assertEqual(await store.get_items(), [])
        store.session_id = "original"
        self.assertEqual(await store.get_items(), [])
        self.assertEqual([r.get("phase") for r in self.daemon.messages], [None, "before"])
        with self.assertRaises(ProtocolError):
            await history.clear_session()
        with self.assertRaises(ProtocolError):
            await history.pop_item()

    async def test_openai_changed_history_during_append_cannot_report_success(self):
        class ReboundSession(SQLiteSession):
            async def add_items(self, items):
                await super().add_items(items)
                self.session_id = "other"

        session = await self.daemon.client.register(framework="openai_agents", txn="txn-existing")
        store = ReboundSession("original")
        self.addCleanup(store.close)
        history = openai_agents.GovernedHistory(store, session, route="notes")
        items = [{"role": "user", "content": "text"}]
        with self.assertRaises(ProtocolError):
            await history.add_items(items)
        self.assertEqual([r.get("phase") for r in self.daemon.messages], [None, "before"])
        self.assertEqual(await store.get_items(), [])
        store.session_id = "original"
        self.assertEqual(await store.get_items(), items)

    async def test_openai_requires_local_input_before_model_or_history_dispatch(self):
        session = await self.daemon.client.register(framework="openai_agents", txn="txn-existing")
        store = SQLiteSession("local")
        self.addCleanup(store.close)
        history = openai_agents.GovernedHistory(store, session, route="notes")
        answer = ResponseOutputMessage(
            id="msg_answer", role="assistant", status="completed", type="message",
            content=[ResponseOutputText(type="output_text", text="done", annotations=[])],
        )
        model = ScriptedModel([[answer]])
        agent = Agent(name="worker", model=openai_agents.governed_model(model, session, route="chat"))
        config = RunConfig(tracing_disabled=True)
        local = {"id": "msg_local", "role": "user", "content": "test"}
        for reference in (
            {"id": "msg_remote", "type": "item_reference"},
            {"id": "msg_remote"},
            {"id": "msg_remote", "type": None},
        ):
            for target in (None, history):
                with self.subTest(reference=reference, history=target is not None):
                    with self.assertRaisesRegex(ProtocolError, "unsupported_history_reference"):
                        await Runner.run(agent, [local, reference], session=target, run_config=config)
                    self.assertEqual(len(model.calls), 0)
                    self.assertEqual(await store.get_items(), [])
        self.assertFalse(any(r.get("kind") == "model" for r in self.daemon.messages))
        result = await Runner.run(agent, [local], session=history, run_config=config)
        self.assertEqual(result.final_output, "done")
        self.assertEqual(len(model.calls), 1)
        self.assertEqual(model.calls[0].input, [local])

    async def test_openai_rejects_a_reference_in_existing_history_before_appending(self):
        session = await self.daemon.client.register(framework="openai_agents", txn="txn-existing")
        store = SQLiteSession("existing")
        self.addCleanup(store.close)
        initial = [{"id": "msg_remote", "type": "item_reference"}]
        await store.add_items(initial)
        history = openai_agents.GovernedHistory(store, session, route="notes")
        model = ScriptedModel([])
        agent = Agent(name="worker", model=openai_agents.governed_model(model, session, route="chat"))
        with self.assertRaisesRegex(ProtocolError, "unsupported_history_reference"):
            await Runner.run(agent, "test", session=history, run_config=RunConfig(tracing_disabled=True))
        self.assertEqual(len(model.calls), 0)
        self.assertEqual(await store.get_items(), initial)

    async def test_openai_unsupported_transport_and_provider_errors_stop_at_model(self):
        from agents import ModelSettings

        session = await self.daemon.client.register(framework="openai_agents", txn="txn-existing")
        model = ScriptedModel([RuntimeError("private provider diagnostic")])
        wrapped = openai_agents.governed_model(model, session, route="chat")
        with self.assertRaises(ProtocolError):
            wrapped.stream_response()
        config = RunConfig(tracing_disabled=True)
        agent = Agent(
            name="worker", model=wrapped, model_settings=ModelSettings(extra_body={"x": "y"})
        )
        with self.assertRaises(ProtocolError):
            await Runner.run(agent, "test", run_config=config)
        self.assertEqual(len(model.calls), 0)
        with self.assertRaises(ProtocolError) as exception:
            await Runner.run(Agent(name="worker", model=wrapped), "test", run_config=config)
        self.assertEqual(len(model.calls), 1)
        self.assertIsNone(exception.exception.__context__)
        self.assertNotIn("private", str(exception.exception))
        self.assertEqual([r.get("phase") for r in self.daemon.messages], [None, "before"])
