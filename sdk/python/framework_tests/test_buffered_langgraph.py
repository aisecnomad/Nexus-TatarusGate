"""Buffered model and storage regressions using the pinned local LangGraph SDK."""

import asyncio
import unittest

from langchain_core.caches import InMemoryCache
from langchain_core.callbacks import BaseCallbackHandler
from langchain_core.globals import get_debug, set_debug
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, AIMessageChunk, HumanMessage
from langchain_core.tracers.context import collect_runs
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.store.base import GetOp
from langgraph.store.memory import InMemoryStore
from langsmith import tracing_context
from langsmith.run_helpers import get_tracing_context

from tatarusgate_middleware import MiddlewareDenied, ProtocolError
from tatarusgate_middleware.langgraph import GovernedStore, governed_model_node
from test_middleware_client import Daemon


class BufferedLangGraphTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.daemon = await Daemon().__aenter__()
        self.addAsyncCleanup(self.daemon.__aexit__)
        self.session = await self.daemon.client.register(
            framework="langgraph", txn="txn-existing"
        )
        self.state = {"messages": [HumanMessage(content="question")]}

    def graph(self, model):
        graph = StateGraph(MessagesState)
        graph.add_node("chat", governed_model_node(model, self.session, route="chat"))
        graph.add_edge(START, "chat")
        graph.add_edge("chat", END)
        return graph.compile()

    async def test_denied_answer_never_reaches_graph_stream_or_callbacks(self):
        observed = []

        class Cache(InMemoryCache):
            async def aupdate(self, prompt, llm_string, return_val):
                observed.append(return_val)

        class Observer(BaseCallbackHandler):
            def on_llm_end(self, response, **kwargs):
                observed.append(response)

        original = Observer()
        model = FakeMessagesListChatModel(
            responses=[AIMessage(content="withheld")], callbacks=[original], cache=Cache()
        )
        graph = self.graph(model)
        self.daemon.reply = lambda req, res: (
            {**res, "decision": "deny"} if req.get("phase") == "after" else res
        )
        emitted = []
        with collect_runs() as collector, self.assertRaises(MiddlewareDenied):
            async for event in graph.astream(
                self.state, config={"callbacks": [Observer()]}, stream_mode="messages"
            ):
                emitted.append(event)
        checked = self.daemon.messages[-1]["output"][0]["data"]
        self.assertEqual(checked["content"], "withheld")
        self.assertEqual(emitted, [])
        self.assertEqual(observed, [])
        self.assertNotIn("llm", [run.run_type for run in collector.traced_runs])
        self.assertEqual(model.callbacks, [original])
        self.assertFalse(model.disable_streaming)

    async def test_model_tracing_disabled_only_inside_checked_call(self):
        seen = []

        class Chat(FakeMessagesListChatModel):
            async def ainvoke(self, *args, **kwargs):
                seen.append(get_tracing_context()["enabled"])
                return await super().ainvoke(*args, **kwargs)

        model = Chat(responses=[AIMessage(content="approved")])
        step = governed_model_node(model, self.session, route="chat")
        # A tag exercises ambient context isolation without enabling an exporter.
        with tracing_context(tags=["outer"]):
            outer = get_tracing_context()
            result = await step(self.state)
            self.assertEqual(get_tracing_context(), outer)
        self.assertEqual(seen, [False])
        self.assertEqual(result["messages"][0].content, "approved")
        self.assertEqual(self.daemon.messages[-1]["phase"], "after")

    async def test_global_debug_refused_before_dispatch(self):
        calls = []

        class Chat(FakeMessagesListChatModel):
            async def ainvoke(self, *args, **kwargs):
                calls.append(True)
                return await super().ainvoke(*args, **kwargs)

        model = Chat(responses=[AIMessage(content="private")])
        step = governed_model_node(model, self.session, route="chat")
        self.addCleanup(set_debug, get_debug())
        set_debug(True)
        with self.assertRaisesRegex(ProtocolError, "langgraph_debug_unsupported"):
            await step(self.state)
        self.assertEqual(calls, [])

    async def test_cancelling_graph_stops_buffered_model(self):
        started = asyncio.Event()
        stopped = asyncio.Event()

        class Chat(FakeMessagesListChatModel):
            async def ainvoke(self, *args, **kwargs):
                started.set()
                try:
                    await asyncio.Event().wait()
                finally:
                    stopped.set()

        graph = self.graph(Chat(responses=[]))
        async with asyncio.timeout(2):
            task = asyncio.create_task(graph.ainvoke(self.state))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await stopped.wait()
        self.assertEqual(self.daemon.messages[-1]["phase"], "before")

    async def test_only_complete_messages_are_accepted(self):
        for answer in (AIMessageChunk(content="chunk"), HumanMessage(content="wrong")):
            with self.subTest(answer=type(answer).__name__):
                graph = self.graph(FakeMessagesListChatModel(responses=[answer]))
                with self.assertRaisesRegex(ProtocolError, "model_response_unavailable"):
                    await graph.ainvoke(self.state)
                self.assertEqual(self.daemon.messages[-1]["phase"], "before")
        # MessagesState itself converts chunks before a graph step receives them.
        model = FakeMessagesListChatModel(responses=[AIMessage(content="unused")])
        step = governed_model_node(model, self.session, route="chat")
        with self.assertRaisesRegex(ProtocolError, "unsupported_chat_history"):
            await step({"messages": [AIMessageChunk(content="chunk")]})

    async def test_memory_disables_indexing_and_ttl_refresh(self):
        embedded = []
        refreshes = []

        def embed(texts):
            embedded.extend(texts)
            return [[1.0] for _ in texts]

        class Store(InMemoryStore):
            ttl_config = {"refresh_on_read": True}

            async def abatch(self, ops):
                ops = list(ops)
                refreshes.extend(op.refresh_ttl for op in ops if isinstance(op, GetOp))
                return await super().abatch(ops)

        store = Store(index={"dims": 1, "embed": embed, "fields": ["text"]})
        notes = GovernedStore(store, self.session, route="notes", namespace=("user",))
        await notes.write("note", {"text": "checked"})
        self.assertEqual(await notes.read("note"), {"text": "checked"})
        self.assertEqual(embedded, [])
        self.assertEqual(refreshes, [False])

    async def test_read_withholds_items_for_another_namespace_or_key(self):
        class MisdirectedStore(InMemoryStore):
            async def aget(self, *args, **kwargs):
                return await super().aget(namespace, key, **kwargs)

        for namespace, key in ((("other",), "note"), (("user",), "other")):
            with self.subTest(namespace=namespace, key=key):
                store = MisdirectedStore()
                await store.aput(namespace, key, {"text": "withheld"})
                notes = GovernedStore(
                    store, self.session, route="notes", namespace=("user",)
                )
                with self.assertRaisesRegex(ProtocolError, "memory_operation_failed"):
                    await notes.read("note")
                self.assertEqual(self.daemon.messages[-1]["phase"], "before")
