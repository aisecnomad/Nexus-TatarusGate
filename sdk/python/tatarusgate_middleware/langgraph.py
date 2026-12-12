"""Native async LangGraph ToolNode integration (qualified against 1.3.1)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from contextvars import Context
from typing import Any

from .client import EngineSession, ProtocolError, snapshot


def governed_tool_node(tools: Sequence[Any], session: EngineSession) -> Any:
    """Build a ToolNode whose async calls and results are checked by the Engine.

    Invoke via a compiled graph's ``ainvoke``. Synchronous calls are refused.
    Command results are unsupported: returning graph updates would create an
    additional, uninspected output path. The framework's error-to-tool-result
    conversion is disabled so a failed security check halts the graph.
    """
    from langchain_core.messages import ToolMessage
    from langgraph.prebuilt import ToolNode

    async def intercept(request: Any, execute: Any) -> Any:
        call = snapshot(request.tool_call)
        if (
            type(call) is not dict
            or type(call.get("name")) is not str
            or type(call.get("args")) is not dict
            or request.tool is None
        ):
            raise ProtocolError("invalid_langgraph_tool_call")

        async def run(arguments: Any) -> Any:
            checked = {**call, "args": arguments}
            result = await execute(request.override(tool_call=checked))
            if not isinstance(result, ToolMessage):
                raise ProtocolError("unsupported_langgraph_result")
            return result.model_dump(mode="json")

        result = await session.invoke(
            kind="tool", name=call["name"], arguments=call["args"], execute=run
        )
        return ToolMessage.model_validate(result)

    def refuse_sync(*_: Any, **__: Any) -> Any:
        raise ProtocolError("async_langgraph_required")

    return ToolNode(
        tools,
        handle_tool_errors=False,
        wrap_tool_call=refuse_sync,
        awrap_tool_call=intercept,
    )


def governed_model_node(model: Any, session: EngineSession, *, route: str) -> Any:
    """A buffered MessagesState step for an administrator-bound chat model.

    Keep provider selection, tool configuration and credentials outside state.
    The step rehydrates the checked message data on both sides of the await.
    Bind provider credentials directly. The model runs without ambient graph
    context, callbacks, caching or LangSmith tracing.
    """
    from langchain_core.globals import get_debug
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.messages import (
        AIMessage,
        HumanMessage,
        SystemMessage,
        ToolMessage,
        messages_from_dict,
        messages_to_dict,
    )
    from langsmith import tracing_context

    if not isinstance(model, BaseChatModel):
        raise TypeError("buffered_chat_model_required")
    # Model-local callbacks and the shared cache see results before the graph
    # does. Disable both on a copy so other users of the model are unaffected.
    buffered = model.model_copy(
        update={
            "disable_streaming": True,
            "callbacks": None,
            "verbose": False,
            "cache": False,
        }
    )

    async def invoke_buffered(arguments: Any) -> Any:
        with tracing_context(enabled=False, parent=False):
            return await buffered.ainvoke(
                messages_from_dict(arguments["messages"]), config={"callbacks": []}
            )

    async def step(state: dict[str, Any]) -> dict[str, Any]:
        messages = state.get("messages")
        if type(messages) is not list or not messages or any(
            type(item) not in (AIMessage, HumanMessage, SystemMessage, ToolMessage)
            for item in messages
        ):
            raise ProtocolError("unsupported_chat_history")

        async def run(arguments: Any) -> Any:
            # Global debug installs a console handler even without callbacks.
            if get_debug():
                raise ProtocolError("langgraph_debug_unsupported")
            try:
                # Graph streams, child runnable configs and trace collectors
                # also travel in context variables, independently of config.
                answer = await asyncio.create_task(
                    invoke_buffered(arguments), context=Context()
                )
                if type(answer) is AIMessage:
                    return messages_to_dict([answer])
            except Exception:
                pass
            raise ProtocolError("model_response_unavailable")

        response = await session.invoke(
            kind="model",
            name=route,
            arguments={"messages": messages_to_dict(messages)},
            execute=run,
        )
        return {"messages": messages_from_dict(response)}

    return step


class GovernedStore:
    """Checked JSON reads and writes in one host-selected LangGraph namespace.

    The Engine must authorize the namespace and key for the registered tree.
    Do not also supply the underlying store to the graph.
    """

    def __init__(
        self,
        store: Any,
        session: EngineSession,
        *,
        route: str,
        namespace: tuple[str, ...],
    ) -> None:
        from langgraph.store.base import BaseStore

        if not isinstance(store, BaseStore):
            raise TypeError("langgraph_store_required")
        if type(namespace) is not tuple or not namespace or any(
            type(label) is not str or not label for label in namespace
        ):
            raise ValueError("invalid_memory_namespace")
        self._store = store
        self._session = session
        self._route = route
        self._namespace = namespace

    async def read(self, key: str) -> dict[str, Any] | None:
        return await self._check("read", key, None)

    async def write(self, key: str, value: dict[str, Any]) -> None:
        if type(value) is not dict:
            raise ProtocolError("memory_object_required")
        await self._check("write", key, value)

    async def _check(self, operation: str, key: str, value: Any) -> Any:
        if type(key) is not str or not key:
            raise ProtocolError("memory_key_required")

        async def run(args: Any) -> Any:
            namespace = tuple(args["namespace"])
            try:
                if args["operation"] == "write":
                    # No implicit embedding call to an unchecked model.
                    await self._store.aput(namespace, args["key"], args["value"], index=False)
                    return None
                item = await self._store.aget(namespace, args["key"], refresh_ttl=False)
                if item is None:
                    return None
                if (
                    item.namespace == namespace
                    and item.key == args["key"]
                    and type(item.value) is dict
                ):
                    return item.value
            except Exception:
                pass
            raise ProtocolError("memory_operation_failed")

        return await self._session.invoke(
            kind="memory",
            name=self._route,
            arguments={
                "operation": operation,
                "namespace": list(self._namespace),
                "key": key,
                "value": value,
            },
            execute=run,
        )
