"""Native Google ADK async JSON function tools, tested with ADK 2.16.0."""

from __future__ import annotations

import inspect
from typing import Any

from .client import EngineSession, ProtocolError, snapshot


class GoogleAdkMiddlewareStop(BaseException):
    """Stop outside ADK's exception-to-tool-result and retry callbacks.

    Catch only at the application boundary. Do not resume the blocked call or
    convert this signal to a tool response. Cancellation remains cancellation.
    """


def governed_agent(
    *,
    model: Any,
    tools: list[Any],
    session: EngineSession,
    name: str = "governed_agent",
    instruction: str = "",
) -> Any:
    """Construct a non-live agent without callbacks, delegation or code tools.

    Only registered async JSON function tools are supported. Their arguments
    are passed unchanged after inspection, without ADK's implicit coercion.
    Model and memory traffic are separate cooperative interception surfaces.
    Do not add callbacks, plugins, tools or sub-agents to this configuration.
    """
    from google.adk.agents import LlmAgent
    from google.adk.models.base_llm import BaseLlm

    if not isinstance(model, BaseLlm):
        raise ProtocolError("explicit_google_adk_model_required")
    checked_tools = [_governed_function_tool(tool, session) for tool in tools]
    if len({tool.name for tool in checked_tools}) != len(checked_tools):
        raise ProtocolError("duplicate_google_adk_tool_name")
    return LlmAgent(
        name=name,
        model=model,
        instruction=instruction,
        tools=checked_tools,
        disallow_transfer_to_parent=True,
        disallow_transfer_to_peers=True,
    )


def _governed_function_tool(tool: Any, session: EngineSession) -> Any:
    from google.adk.agents._streaming_mode import StreamingMode
    from google.adk.tools.base_tool import BaseTool
    from google.adk.tools.function_tool import FunctionTool
    from google.adk.tools.tool_context import ToolContext
    from google.genai import types

    if type(tool) is not FunctionTool or not inspect.iscoroutinefunction(tool.func):
        raise ProtocolError("google_adk_async_function_tool_required")
    function = tool.func
    parameters = inspect.signature(function).parameters
    if (
        tool._context_param_name in parameters
        or "input_stream" in parameters
        or tool._require_confirmation is not False
        or tool.is_long_running
        or tool.behavior is not None
        or tool.response_scheduling is not None
    ):
        raise ProtocolError("unsupported_google_adk_tool_configuration")
    declaration = tool._get_declaration()
    if declaration is None or declaration.name != tool.name:
        raise ProtocolError("invalid_google_adk_tool_declaration")
    spec = snapshot(declaration.model_dump(mode="json", exclude_none=True))
    name, description = tool.name, tool.description

    class GovernedTool(BaseTool):
        def _get_declaration(self) -> Any:
            return types.FunctionDeclaration.model_validate(snapshot(spec))

        async def run_async(self, *, args: Any, tool_context: Any) -> Any:
            try:
                if not isinstance(tool_context, ToolContext) or type(args) is not dict:
                    raise ProtocolError("unsupported_google_adk_invocation")
                config = tool_context._invocation_context.run_config
                if config is None or config.streaming_mode == StreamingMode.BIDI:
                    raise ProtocolError("unsupported_google_adk_invocation")

                async def run(arguments: Any) -> Any:
                    return await function(**arguments)

                return await session.invoke(
                    kind="tool", name=name, arguments=args, execute=run
                )
            except Exception:  # noqa: BLE001 -- withhold all unchecked tool diagnostics
                raise GoogleAdkMiddlewareStop("google_adk_middleware_stopped") from None

    return GovernedTool(name=name, description=description)
