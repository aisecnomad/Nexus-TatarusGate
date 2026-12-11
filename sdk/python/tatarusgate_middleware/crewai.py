"""Native CrewAI 1.15.51 async ReAct executor with governed JSON tools."""

from __future__ import annotations

import inspect
import json
import re
from importlib.metadata import version
from typing import Any, Literal

from .client import EngineSession, ProtocolError, decode


class CrewAiMiddlewareStop(BaseException):
    """Fatal application-boundary signal, outside CrewAI's tool-error recovery."""


def _never_cache(*args: Any) -> bool:
    return False


def governed_crew(
    *,
    model: Any,
    tools: list[Any],
    session: EngineSession,
    role: str,
    goal: str,
    backstory: str,
    task_description: str,
    expected_output: str,
) -> Any:
    """Use native Crew.akickoff with async ReAct nodes and uncached tool results.

    CrewAI 1.15.51's default flow uses synchronous model/tool nodes even in its
    async entry point. The supported executor below replaces those two nodes
    with the SDK's async helpers. Synchronous, native-function-call, planning,
    file, checkpoint and delegated execution paths are not supported. Do not
    mutate this configuration or register global hooks. Models and memory are
    separate cooperative surfaces; this adapter governs local function tools.
    """
    from crewai import Agent, Crew, Process, Task
    from crewai.agents.agent_executor import AgentExecutor
    from crewai.agents.parser import AgentAction, AgentFinish
    from crewai.flow.dsl._utils import build_flow_definition
    from crewai.flow.flow import router
    from crewai.llms.base_llm import BaseLLM
    from crewai.tools.tool_failure import ToolFailurePolicy
    from crewai.tools.tool_types import ToolResult
    from crewai.utilities.agent_utils import aget_llm_response, process_llm_response
    from crewai_core.printer import PRINTER

    if version("crewai") != "1.15.51":
        raise ProtocolError("unsupported_crewai_version")
    if not isinstance(model, BaseLLM) or type(model).acall is BaseLLM.acall:
        raise ProtocolError("explicit_crewai_async_model_required")
    checked_tools = [_governed_function_tool(tool, session) for tool in tools]
    if len({tool.name for tool in checked_tools}) != len(checked_tools):
        raise ProtocolError("duplicate_crewai_tool_name")

    class AsyncToolExecutor(AgentExecutor):
        @classmethod
        def flow_definition(cls) -> Any:
            # 1.15.51 projects only methods declared on the concrete class.
            # Keep the native graph and replace only our async routing nodes.
            definition = AgentExecutor.flow_definition().model_copy(deep=True)
            definition.methods.update(build_flow_definition(cls).methods)
            return definition

        def _check_native_tool_support(self) -> bool:
            return False

        @router("continue_reasoning")
        async def call_llm_and_parse(self) -> str:  # type: ignore[override]
            if self.state.is_finished:
                return "parsed"
            try:
                if self.llm is None:
                    raise ProtocolError("missing_crewai_model")
                answer = await aget_llm_response(
                    llm=self.llm,
                    messages=list(self.state.messages),
                    callbacks=[],
                    printer=PRINTER,
                    from_task=self.task,
                    from_agent=self.agent,
                    executor_context=self,
                    verbose=False,
                )
                if type(answer) is not str:
                    raise ProtocolError("unsupported_crewai_model_result")
                self.state.current_answer = process_llm_response(
                    answer, self.use_stop_words
                )
                return "parsed"
            except Exception:  # noqa: BLE001 -- no unchecked recovery diagnostic
                raise CrewAiMiddlewareStop("crewai_runner_stopped") from None

        @router("execute_tool")
        async def execute_tool_action(self) -> str:  # type: ignore[override]
            try:
                action = self.state.current_answer
                if not isinstance(action, AgentAction) or self.agent is None:
                    raise ProtocolError("invalid_crewai_tool_action")
                selected = [tool for tool in self.tools if tool.name == action.tool]
                if len(selected) != 1:
                    raise ProtocolError("unknown_crewai_tool")
                arguments = decode(action.tool_input.encode("utf-8"))
                # Native ToolUsage can return cached/repeated-call observations
                # without invoking a tool. Every dispatch here reaches ainvoke.
                value = await selected[0].ainvoke(arguments)
                result = ToolResult(
                    result=value
                    if type(value) is str
                    else json.dumps(value, ensure_ascii=False, allow_nan=False),
                    raw_result=value,
                )
                answer = self._handle_agent_action(action, result)
                self.state.current_answer = answer
                self._append_message_to_state(answer.text)
                if isinstance(answer, AgentFinish):
                    self.state.is_finished = True
                    return "tool_result_is_final"
                return "tool_completed"
            except Exception:  # noqa: BLE001 -- no retry or exception-to-result path
                raise CrewAiMiddlewareStop("crewai_middleware_stopped") from None

        @router("force_final_answer")
        def ensure_force_final_answer(self) -> Literal["agent_finished"]:
            # The native exhaustion fallback makes a synchronous model call.
            raise CrewAiMiddlewareStop("crewai_iteration_limit")

    agent = Agent(
        role=role,
        goal=goal,
        backstory=backstory,
        llm=model,
        tools=checked_tools,
        executor_class=AsyncToolExecutor,
        cache=False,
        max_retry_limit=0,
        allow_delegation=False,
        allow_code_execution=False,
        memory=False,
        planning=False,
        reasoning=False,
        respect_context_window=False,
        verbose=False,
        tool_failure_policy=ToolFailurePolicy.RAISE,
    )
    return Crew(
        agents=[agent],
        tasks=[
            Task(
                description=task_description,
                expected_output=expected_output,
                agent=agent,
            )
        ],
        process=Process.sequential,
        cache=False,
        memory=False,
        planning=False,
        stream=False,
        tracing=False,
        verbose=False,
    )


def _governed_function_tool(tool: Any, session: EngineSession) -> Any:
    from crewai.tools.base_tool import BaseTool, Tool
    from crewai.tools.structured_tool import CrewStructuredTool

    if (
        type(tool) is not Tool
        or not inspect.iscoroutinefunction(tool.func)
        or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", tool.name)
        or tool.max_usage_count is not None
        or tool.result_as_answer
    ):
        raise ProtocolError("crewai_async_json_function_tool_required")
    function, name, description, schema = (
        tool.func,
        tool.name,
        tool.description,
        tool.args_schema,
    )

    async def invoke(arguments: Any) -> Any:
        try:
            if type(arguments) is not dict:
                raise ProtocolError("invalid_crewai_arguments")

            async def run(captured: Any) -> Any:
                return await function(**captured)

            return await session.invoke(
                kind="tool", name=name, arguments=arguments, execute=run
            )
        except Exception:  # noqa: BLE001 -- never send private diagnostics to the model
            raise CrewAiMiddlewareStop("crewai_middleware_stopped") from None

    class AsyncStructuredTool(CrewStructuredTool):
        async def ainvoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
            if kwargs:
                raise CrewAiMiddlewareStop("unsupported_crewai_context")
            return await invoke(input)

        def invoke(self, input: Any, config: Any = None, **kwargs: Any) -> Any:
            raise CrewAiMiddlewareStop("crewai_sync_execution_refused")

    class GovernedTool(BaseTool):
        def _run(self, *args: Any, **kwargs: Any) -> Any:
            raise CrewAiMiddlewareStop("crewai_sync_execution_refused")

        async def _arun(self, *args: Any, **kwargs: Any) -> Any:
            if args:
                raise CrewAiMiddlewareStop("unsupported_crewai_positional_arguments")
            return await invoke(kwargs)

        def to_structured_tool(self) -> Any:
            return AsyncStructuredTool(
                name=name,
                description=description,
                args_schema=schema,
                func=self._arun,
                cache_function=_never_cache,
            )

    return GovernedTool(
        name=name,
        description=description,
        args_schema=schema,
        cache_function=_never_cache,
    )
