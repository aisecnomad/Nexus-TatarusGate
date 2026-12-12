"""Native AWS Strands async function-tool interception, tested with 1.69.0."""

from __future__ import annotations

import inspect
from contextlib import aclosing
from dataclasses import replace
from typing import Any, cast

from .client import (
    ApprovalRequired,
    EngineSession,
    MiddlewareDenied,
    MiddlewareUnavailable,
    ProtocolError,
    snapshot,
)


class StrandsMiddlewareStop(BaseException):
    """Stop the runner without letting its Exception handler create tool output.

    Deliberately inherits BaseException: Strands converts ordinary exceptions
    into model-visible tool results. Catch this only at the application boundary;
    do not translate it into a successful tool result or resume the same call.
    """


def governed_agent(
    *,
    model: Any,
    tools: list[Any],
    session: EngineSession,
    system_prompt: str | None = None,
) -> Any:
    """Construct the supported native runner with sequential, inspected tools.

    The default concurrent executor discards BaseException task failures. The
    native sequential executor propagates the middleware stop to the caller.
    Additional hooks/middleware, background tools and automatic retries are not
    enabled by this factory. Do not mutate that configuration after construction.
    Model requests and injected context remain separate cooperative surfaces.
    """
    from strands import Agent
    from strands.models.model import Model
    from strands.tools.executors import SequentialToolExecutor

    if not isinstance(model, Model):
        raise ProtocolError("explicit_strands_model_required")
    return Agent(
        model=model,
        tools=[_governed_function_tool(tool, session) for tool in tools],
        system_prompt=system_prompt,
        tool_executor=SequentialToolExecutor(),
        callback_handler=None,
        context_manager=False,
        retry_strategy=None,
        background_tasks=False,
        checkpointing=False,
    )


def _governed_function_tool(tool: Any, session: EngineSession) -> Any:
    """Internal tool wrapper; only supported within the configured runner above."""
    from strands.tools.decorator import DecoratedFunctionTool
    from strands.types._events import ToolResultEvent
    from strands.types.tools import AgentTool, ToolContext, ToolUse

    if type(tool) is not DecoratedFunctionTool or not inspect.iscoroutinefunction(
        tool._tool_func
    ):
        raise ProtocolError("strands_async_function_tool_required")
    spec = snapshot(tool.tool_spec)
    if type(spec) is not dict or type(spec.get("name")) is not str or not spec["name"]:
        raise ProtocolError("invalid_strands_tool_spec")
    name = cast(str, spec["name"])

    class GovernedTool(AgentTool):
        @property
        def tool_name(self) -> str:
            return name

        @property
        def tool_spec(self) -> Any:
            return snapshot(spec)

        @property
        def tool_type(self) -> str:
            return "function"

        async def stream(
            self, tool_use: Any, invocation_state: Any, **kwargs: Any
        ) -> Any:
            try:
                call = snapshot(tool_use)
                if (
                    type(call) is not dict
                    or call.get("name") != name
                    or type(call.get("input")) is not dict
                    or type(call.get("toolUseId")) is not str
                    or not call["toolUseId"]
                ):
                    raise ProtocolError("invalid_strands_tool_call")

                async def run(arguments: Any) -> Any:
                    checked = cast(ToolUse, {**call, "input": arguments})
                    options = dict(kwargs)
                    context = options.get("_tool_context")
                    if context is not None:
                        if not isinstance(context, ToolContext):
                            raise ProtocolError("invalid_strands_context")
                        options["_tool_context"] = replace(context, tool_use=checked)
                    result = None
                    try:
                        async with aclosing(
                            tool.stream(checked, invocation_state, **options)
                        ) as events:
                            async for event in events:
                                if (
                                    type(event) is not ToolResultEvent
                                    or result is not None
                                ):
                                    raise ProtocolError("unsupported_strands_event")
                                result = snapshot(event.tool_result)
                    except Exception:  # noqa: BLE001 -- do not expose unchecked tool diagnostics
                        raise ProtocolError("strands_tool_execution_failed") from None
                    if (
                        type(result) is not dict
                        or result.get("toolUseId") != call["toolUseId"]
                        or result.get("status") not in ("success", "error")
                    ):
                        raise ProtocolError("invalid_strands_result")
                    return result

                result = await session.invoke(
                    kind="tool", name=name, arguments=call["input"], execute=run
                )
            except (
                MiddlewareDenied,
                ApprovalRequired,
                MiddlewareUnavailable,
                ProtocolError,
            ):
                raise StrandsMiddlewareStop("strands_middleware_stopped") from None
            yield ToolResultEvent(result)

    return GovernedTool()
