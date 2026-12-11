"""Native Pydantic AI async function-toolset interception, tested with 2.80.0."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .client import EngineSession, ProtocolError


def governed_toolset(toolset: Any, session: EngineSession) -> Any:
    """Wrap a FunctionToolset before passing it to ``Agent(toolsets=[...])``.

    Only async JSON tools are supported. Tool exceptions cannot become a model
    retry carrying unchecked diagnostics. Native output/hosted tools, model
    requests, custom argument validators and context dependencies are outside
    this adapter's tool-argument and result boundary.
    """
    from pydantic_ai.toolsets.function import FunctionToolset, FunctionToolsetTool
    from pydantic_ai.toolsets.wrapper import WrapperToolset

    if type(toolset) is not FunctionToolset:
        raise ProtocolError("pydantic_function_toolset_required")

    @dataclass
    class GovernedToolset(WrapperToolset):
        engine_session: EngineSession

        async def call_tool(
            self, name: str, tool_args: dict[str, Any], ctx: Any, tool: Any
        ) -> Any:
            if (
                not isinstance(tool, FunctionToolsetTool)
                or not tool.is_async
                or name != tool.tool_def.name
            ):
                raise ProtocolError("unsupported_pydantic_tool")

            async def run(arguments: Any) -> Any:
                try:
                    return await self.wrapped.call_tool(name, arguments, ctx, tool)
                except Exception:  # noqa: BLE001 -- all unchecked tool diagnostics fail closed
                    # ModelRetry/ToolFailed are model-visible result channels.
                    # A tool failure must not bypass the output inspection path.
                    raise ProtocolError("pydantic_tool_execution_failed") from None

            return await self.engine_session.invoke(
                kind="tool", name=name, arguments=tool_args, execute=run
            )

    return GovernedToolset(wrapped=toolset, engine_session=session)
