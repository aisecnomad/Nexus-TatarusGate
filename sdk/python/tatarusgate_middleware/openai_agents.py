"""OpenAI Agents local function-tool adapter (qualified against 0.27.0)."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from .client import EngineSession, ProtocolError, decode


def governed_function_tool(tool: Any, session: EngineSession) -> Any:
    """Copy a FunctionTool with checks around its actual invocation.

    A separate tool instance avoids changing tools used by concurrent runs.
    Hosted tools and opaque output objects are refused. The SDK's own approval
    flag is preserved; it does not satisfy a TatarusGate signed approval.
    """
    from agents import FunctionTool

    if not isinstance(tool, FunctionTool):
        raise TypeError("local_function_tool_required")
    if tool.tool_input_guardrails or tool.tool_output_guardrails:
        raise ValueError("additional_tool_guardrails_unsupported")
    invoke = tool.on_invoke_tool
    name = tool.name

    async def checked(context: Any, raw_arguments: str) -> Any:
        arguments = decode(raw_arguments)
        if type(arguments) is not dict:
            raise ProtocolError("tool_arguments_must_be_object")

        async def run(captured: Any) -> Any:
            raw = json.dumps(
                captured, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            )
            # Keep ToolContext's raw arguments consistent with the executed
            # snapshot for functions that explicitly accept the context.
            return await invoke(replace(context, tool_arguments=raw), raw)

        return await session.invoke(
            kind="tool", name=name, arguments=arguments, execute=run
        )

    # 0.27.0 handles cancellation outside on_invoke_tool through these dataclass
    # fields. Suppress the error-as-result fallback too: otherwise cancellation
    # can become an uninspected tool result. Native runner tests pin this API.
    return replace(
        tool,
        on_invoke_tool=checked,
        timeout_behavior="raise_exception",
        _use_default_failure_error_function=False,
        _failure_error_function=None,
    )
