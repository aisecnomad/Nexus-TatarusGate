"""Native async LangGraph ToolNode integration (qualified against 1.3.1)."""

from __future__ import annotations

from collections.abc import Sequence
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
