"""OpenAI Agents local tools, buffered models and history (qualified against 0.27.0)."""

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


def _local_text(content: Any) -> bool:
    if type(content) is str:
        return True
    return type(content) is list and bool(content) and all(
        type(part) is dict
        and part.get("type") in ("input_text", "output_text")
        and type(part.get("text")) is str
        and part.keys() <= {"type", "text", "annotations", "logprobs"}
        for part in content
    )


def _local_item(item: Any) -> bool:
    """Only self-contained text and local function turns can be replayed."""
    if type(item) is not dict:
        return False
    if any(item.get(key) is not None and type(item[key]) is not str
           for key in ("id", "status", "phase", "name")):
        return False
    kind = item.get("type", "message")
    if kind == "message":
        return (
            item.keys() <= {"type", "role", "content", "id", "status", "phase"}
            and item.get("role") in ("user", "assistant", "system", "developer")
            and _local_text(item.get("content"))
        )
    if type(item.get("call_id")) is not str or not item["call_id"]:
        return False
    # The SDK serializes optional provider fields even when unset.
    if item.get("caller") is not None or item.get("namespace") is not None:
        return False
    if kind == "function_call":
        return (
            item.keys() <= {"type", "id", "status", "call_id", "name", "arguments",
                            "caller", "namespace", "async_", "async"}
            and all(item.get(key) is None or item[key] is False for key in ("async_", "async"))
            and bool(item.get("name"))
            and type(item.get("arguments")) is str
        )
    return (
        kind == "function_call_output"
        and item.keys() <= {"type", "id", "status", "call_id", "output", "caller",
                            "name", "namespace"}
        and type(item.get("output")) is str
    )


def _require_local_items(items: Any) -> None:
    if type(items) is not list or not all(_local_item(item) for item in items):
        raise ProtocolError("unsupported_history_reference")


class GovernedHistory:
    """Runner session protocol for a host-bound conversation history.

    The store instance and opaque history identifier come from trusted setup.
    The Engine is responsible for validating ownership and use on each call.
    """

    def __init__(self, history: Any, session: EngineSession, *, route: str) -> None:
        self._history = history
        self._session = session
        self._route = route
        self._identifier = history.session_id
        if type(self._identifier) is not str or not self._identifier:
            raise ValueError("invalid_history_id")

    @property
    def session_id(self) -> str:
        return self._identifier

    async def get_items(self, limit: int | None = None) -> list[Any]:
        if limit is not None and (type(limit) is not int or limit < 0):
            raise ProtocolError("invalid_history_limit")
        items = await self._check("read", {"limit": limit})
        _require_local_items(items)
        return items

    async def add_items(self, items: list[Any]) -> None:
        if type(items) is not list or any(type(item) is not dict for item in items):
            raise ProtocolError("invalid_history_items")
        # Runner may append the new input before it asks the model.
        _require_local_items(items)
        await self._check("append", {"items": items})

    async def pop_item(self) -> None:
        raise ProtocolError("history_removal_unsupported")

    async def clear_session(self) -> None:
        raise ProtocolError("history_removal_unsupported")

    async def _check(self, operation: str, fields: dict[str, Any]) -> Any:
        async def run(args: Any) -> Any:
            if self._history.session_id != args["history_id"]:
                raise ProtocolError("changed_history")
            try:
                if args["operation"] == "append":
                    await self._history.add_items(args["items"])
                    if self._history.session_id == args["history_id"]:
                        return None
                else:
                    items = await self._history.get_items(limit=args["limit"])
                    if (
                        self._history.session_id == args["history_id"]
                        and type(items) is list
                        and all(type(item) is dict for item in items)
                    ):
                        return items
            except Exception:
                pass
            raise ProtocolError("history_unavailable")

        return await self._session.invoke(
            kind="memory",
            name=self._route,
            arguments={"operation": operation, "history_id": self.session_id, **fields},
            execute=run,
        )


def governed_model(model: Any, session: EngineSession, *, route: str) -> Any:
    """Buffer non-streaming model requests, text and function calls for Runner.

    The host configures a gateway-bound provider. Provider-side histories,
    handoffs and overrides that could add hidden inputs are excluded.
    """
    from copy import deepcopy
    from dataclasses import asdict

    from agents import FunctionTool, Model, ModelResponse, ModelTracing
    from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage

    if not isinstance(model, Model):
        raise TypeError("agents_model_required")

    class BufferedModel(Model):
        async def get_response(
            self, system_instructions, input, model_settings, tools, output_schema,
            handoffs, tracing, *, previous_response_id=None, conversation_id=None,
            prompt=None,
        ):
            if (
                any(x is not None for x in (
                    previous_response_id, conversation_id, prompt, output_schema,
                    model_settings.extra_body, model_settings.extra_query,
                    model_settings.extra_headers, model_settings.extra_args,
                    model_settings.retry,
                ))
                or handoffs
                or any(type(item) is not FunctionTool for item in tools)
            ):
                raise ProtocolError("unsupported_model_request")

            if type(input) is not str:
                _require_local_items(input)
            settings = deepcopy(model_settings)
            request = {
                "instructions": system_instructions,
                "input": input,
                "settings": asdict(settings),
                "tools": [
                    {
                        "name": t.name,
                        "description": t.description,
                        "params_json_schema": t.params_json_schema,
                        "strict_json_schema": t.strict_json_schema,
                    }
                    for t in tools
                ],
            }
            usage = None

            async def no_direct_execution(*args, **kwargs):
                raise ProtocolError("runner_tool_execution_required")

            async def run(args):
                nonlocal usage
                try:
                    result = await model.get_response(
                        system_instructions=args["instructions"],
                        input=args["input"],
                        model_settings=settings,
                        tools=[
                            FunctionTool(**spec, on_invoke_tool=no_direct_execution)
                            for spec in args["tools"]
                        ],
                        output_schema=None,
                        handoffs=[],
                        # Generation spans precede the Engine's output decision.
                        tracing=ModelTracing.DISABLED,
                        previous_response_id=None,
                        conversation_id=None,
                        prompt=None,
                    )
                    usage = deepcopy(result.usage)
                    if all(type(item) in (ResponseOutputMessage, ResponseFunctionToolCall)
                           for item in result.output):
                        return [item.model_dump(mode="json") for item in result.output]
                except Exception:
                    pass
                raise ProtocolError("model_response_unavailable")

            output = await session.invoke(
                kind="model", name=route, arguments=request, execute=run
            )
            constructors = {
                "message": ResponseOutputMessage,
                "function_call": ResponseFunctionToolCall,
            }
            return ModelResponse(
                output=[constructors[item["type"]].model_validate(item) for item in output],
                usage=usage,
                response_id=None,
            )

        async def close(self):
            await model.close()

        async def _cleanup_on_run_end(self, owner):
            await model._cleanup_on_run_end(owner)

        def stream_response(self, *args, **kwargs):
            raise ProtocolError("model_streaming_unsupported")

    return BufferedModel()
