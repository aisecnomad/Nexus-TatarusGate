# Cooperative framework middleware

The Linux adapters support these integrations in the tested framework versions.

| Framework | Version | Native integration |
| --- | --- | --- |
| LangGraph | 1.3.1 | Async `ToolNode`, buffered chat node and single-key store operations |
| OpenAI Agents | 0.27.0 | Copied local `FunctionTool`, buffered model and conversation history |
| Pydantic AI | 2.80.0 | Wrapped async `FunctionToolset` |
| AWS Strands | 1.69.0 | Configured native `Agent` with inspected async tools |
| Google ADK | 2.16.0 | Non-live `LlmAgent` with inspected async JSON functions |
| CrewAI | 1.15.51 | Configured `Crew.akickoff` with async ReAct executor nodes |
| Vercel AI SDK | 6.0.346 | Node 24 local JSON tools with an isolated Python peer check |

Checks run before execution and before returning a result. The SDK
contains no policy evaluator, token minter or receipt signing key. A separate,
administrator-controlled Engine daemon must supply those decisions.

The [Linux daemon transport](../../crates/tatarus-middleware/README.md)
validates the peer, registration, invocation ID, route and phase. Supply its
administrator-owned Authority implementation with gateway registration,
live policy, revocation, taint and durable receipts. The fixtures exercise
the protocol. Model and memory checks require the explicit adapters described
below. Native model and memory paths and deployed coverage still need
independent evidence for MODE-100 through MODE-104 and MODE-106.

## Vercel AI SDK and managed hook hosts

Install both SDK directories read-only under an administrator-owned parent.
Provide an absolute trusted Python 3.12 interpreter, socket path and daemon UID.
Use `registerVercel` from [vercel.mjs](../../sdk/javascript/vercel.mjs) once
per gateway transaction. Pass the returned tool map directly to `generateText`.
Keep the tool names unchanged. Only ordinary local JSON tools using a description,
input schema and execute callback are supported. The callback receives the
checked arguments and optional abort signal. The isolated bridge checks the
daemon UID before sending any frame. Registration and each decision have
bounded lifetimes. A denied input never reaches execute. A denied output
is withheld. Suppression cannot undo an effect that already occurred.

```js
const bind = await registerVercel({ python, socketPath, daemonUid, txn });
const tools = bind({ notes: { description, inputSchema, execute } });
await generateText({ model, prompt, tools });
```

For a managed coding session, call `CodingHooks.register` from
[tatarusgate_middleware.hooks](../../sdk/python/tatarusgate_middleware/hooks.py)
with the configured dialect, session ID and gateway transaction. Keep this
object for the lifetime of the session. Pass original JSON bytes to
`await hooks.handle(payload)` before and after each local tool. Claude Code
and Codex CLI use `PreToolUse` and `PostToolUse` with the native tool ID.
Gemini CLI uses `BeforeTool` and `AfterTool` and permits one outstanding call.
The host must stop on any exception or lost session, withhold rejected output
and treat approval requests as denials in unattended runs. No prompt grants
signed approval. Only an empty success object permits normal handling.
Use the gateway and managed sandbox independently. These are translators
for an embedding host. Installing the SDK alone does not install native hooks.

## Use the adapters

Use Python 3.12+ on Linux. Put `sdk/python` on the Python import path. The client
uses only the standard library; each native adapter imports the framework the
application already uses. Pin and review that framework in the application's
own dependency lock. These exact framework versions are exercised by CI.

```python
from tatarusgate_middleware import EngineClient
from tatarusgate_middleware.langgraph import governed_tool_node

client = EngineClient("/run/tatarus/engine.sock", daemon_uid=991)
session = await client.register(framework="langgraph", txn=gateway_issued_txn)
tools_node = governed_tool_node([my_local_tool], session)
# Add tools_node to a StateGraph and execute the compiled graph with ainvoke.
```

For OpenAI Agents, supply a separate copied tool to the agent:

```python
from agents import Agent, function_tool
from tatarusgate_middleware.openai_agents import governed_function_tool

session = await client.register(framework="openai_agents", txn=gateway_issued_txn)
checked = governed_function_tool(function_tool(my_local_tool), session)
agent = Agent(name="worker", tools=[checked])
```

For Pydantic AI, wrap the function toolset before supplying it to the agent:

```python
from pydantic_ai import Agent
from pydantic_ai.toolsets import FunctionToolset
from tatarusgate_middleware.pydantic_ai import governed_toolset

session = await client.register(framework="pydantic_ai", txn=gateway_issued_txn)
checked = governed_toolset(FunctionToolset([my_async_tool]), session)
agent = Agent(configured_model, toolsets=[checked])
```

For Strands, use the configured agent factory. Its native sequential executor
is part of the supported integration:

```python
from strands import tool
from tatarusgate_middleware.strands import governed_agent, StrandsMiddlewareStop

session = await client.register(framework="strands", txn=gateway_issued_txn)
agent = governed_agent(
    model=configured_model, tools=[tool(my_async_tool)], session=session
)
try:
    result = await agent.invoke_async(user_input)
except StrandsMiddlewareStop:
    # Return a controlled denial to the application; never invoke the tool here.
    raise
```

Register once per delegation tree. Do not reuse a session across users. Obtain
the daemon UID, socket path and gateway-issued transaction through trusted host
configuration. The socket directory must be writable only by the administrator;
the daemon must validate the connecting UID before reading content and map that
peer to authenticated Registry state. A client-supplied transaction is a lookup
hint, never proof of identity or permission.

For Google ADK, register `framework="google_adk"` and use
`tatarusgate_middleware.google_adk.governed_agent` with an explicitly configured
`BaseLlm`, a list of native `FunctionTool` objects and the session. Run the returned
agent with `Runner.run_async`. Only async functions accepting and returning plain
JSON are supported. Arguments reach the function unchanged after inspection;
ADK's implicit argument coercion is not used. Tools accepting `ToolContext`,
streams, long-running tools and native confirmation flows are refused. Live/BIDI
invocation stops before tool execution. Use the gateway's signed approvals.

`GoogleAdkMiddlewareStop` derives from `BaseException` to bypass ADK's error
callbacks, which can otherwise turn a denial or private exception into model
input. Catch it only at the application boundary. Cancellation propagates.
Do not add callbacks, plugins, delegation, code execution or other tools to the
configured agent. Those are separate cooperative surfaces, outside this adapter.
The ADK compatibility suite has its own hash-locked CI environment because its
OpenTelemetry constraints differ from the other SDKs. The existing exact certifi
version and wheel hash are approved only for these isolated test environments;
neither the frameworks nor these CI dependencies ship in TatarusGate artifacts.

For CrewAI 1.15.51, use the configured crew factory and its native `akickoff`
entry point:

```python
from crewai.tools.base_tool import tool
from tatarusgate_middleware.crewai import governed_crew, CrewAiMiddlewareStop

session = await client.register(framework="crewai", txn=gateway_issued_txn)
crew = governed_crew(
    model=configured_async_model, tools=[tool(my_async_tool)], session=session,
    role="worker", goal="Complete the approved task", backstory="Local worker",
    task_description=approved_task, expected_output="A checked result",
)
try:
    result = await crew.akickoff()
except CrewAiMiddlewareStop:
    raise  # Handle at the application boundary, never as a tool response.
```

The default CrewAI 1.15.51 executor runs synchronous model/tool steps even in an
async kickoff. This factory supplies async ReAct nodes using the native async
helpers and preserves the native flow graph explicitly; subclasses otherwise
omit inherited flow steps in this version. Standalone `Agent.kickoff_async`
ignores its configured executor, so it is not a supported entry point. The adapter
refuses other CrewAI versions pending compatibility review. Do not switch the
executor, enable caching, use native function-call dispatch, add global hooks,
or enable planning, delegation, memory, code execution, streaming or checkpoint
restore. Synchronous tool invocation and iteration-exhaustion fallback stop.

Only async JSON `Tool` functions with stable lowercase names are accepted.
The executor decodes the native ReAct action and invokes the checked async tool
directly. It bypasses CrewAI's cached/repeated-call observations so every dispatch
gets a fresh policy check, including repeated arguments. The actual arguments
reach the function unchanged without implicit type coercion or field filtering. Tool
exceptions are withheld, denied calls are not retried, and cancellation reaches
the tool coroutine. Native runner tests verify zero execution on denial, no
second model request after blocked output, and no cached-result bypass on a
later run. The remaining model and memory surfaces are outside this increment.

On 2026-12-11 the maintainer approved the pinned `tqdm==4.70.1` wheel
(MPL-2.0 AND MIT) only in `sdk/python/crewai_tests/requirements.txt`.
The disposable CrewAI test environment also uses the reviewed `certifi`
wheel. Neither exception covers runtime distribution.

`MiddlewareDenied`, `ApprovalRequired` and `MiddlewareUnavailable` stop an
invocation. In OpenAI Agents 0.27.0, the runner wraps a tool exception in
`agents.exceptions.UserError`, preserving it as `__cause__`. An approval prompt
from the framework cannot satisfy `ApprovalRequired`. Resolve signed approvals
through the gateway and retry a freshly checked call. Do not catch these errors
and execute the underlying tool.

`StrandsMiddlewareStop` derives from `BaseException` because Strands turns
ordinary tool exceptions into model-visible results. Its concurrent executor
also collects and discards `BaseException` task failures; the factory therefore
uses the native sequential executor. The tests assert that denial, required
approval, outage and output blocking all prevent a second model request. Catch
the stop at the application's outer boundary. Keep the factory's executor and
callback configuration intact; additional hooks, middleware, background tools,
checkpoints or automatic retries are outside this supported path.

The adapters detach JSON arguments before awaiting the Engine, then execute that
snapshot. They check a detached result before returning it. They refuse unknown
decisions, non-JSON adapter output and oversized JSON; they do not silently
drop fields or infer an allow from a missing reply. A framework can normalise a
tool result before handing it to an adapter. In Strands, for example, the SDK
formats the result as a tool-result event; the complete JSON event is inspected.
The SDK does not implement redaction: a daemon response requesting modification
is refused until a byte-bound modification contract is implemented.

## Local protocol version 1

Each exchange uses a new Unix stream connection, authenticated with Linux
`SO_PEERCRED` before the first request byte is written. Other platforms fail
closed. The frame is a four-byte unsigned big-endian length followed by exactly
that many UTF-8 JSON bytes. The limit is 1 MiB, depth 32 and 20,000 JSON values.
Object names must be unique, numbers finite, and integers within the exact
53-bit JSON range. This encoding is transport JSON, not RFC 8785 or signed bytes.

One absolute deadline covers connection, peer checking, writes and the complete
reply, including the daemon closing its side after that single reply. Trailing
bytes or a second frame are refused. There is no TCP fallback or automatic retry. Cancellation closes the
connection and stops the invocation. The daemon must impose its own connection,
queue, parsing and execution limits. A disconnected caller does not authorize
repeating a completed action.

Every request has `v: 1` and a random `request_id`. Every response echoes those
fields and has `assurance: "cooperative"`. Unknown response fields are refused.

| Exchange | Additional request fields | Additional response fields |
| --- | --- | --- |
| Register | `op: "register"`, `framework`, `txn`, `adapter_version: "1"` | `outcome: "registered"`, opaque `session`, `expires_in_ms` |
| Check input | `op: "check"`, `session`, `call_id`, `kind`, `name`, `phase: "before"`, `input` | `decision`, `reason` |
| Check output | `op: "check"`, `session`, same `call_id`, `kind`, `name`, `phase: "after"`, `output` | `decision`, `reason` |

The registration handle contains 32–128 ASCII letters, digits, `_` or `-`. The
daemon must generate an unpredictable handle, bind it to the authenticated peer,
framework and transaction, and expire or revoke it. The client accepts lifetimes
of 1–900,000 ms and measures from the start of the registration request. It
checks expiration both before and after a decision exchange. Registration does
not relax revocation, freshness or policy checks on any call.

`decision` is exactly `allow`, `deny`, `require_approval` or `outage`. `reason`
is a lowercase identifier matching `[a-z][a-z0-9_]{0,63}`; neither tool content
nor secret-bearing diagnostic strings belong in it. `kind` is `tool`, `model`
or `memory`. The buffered adapters below opt into model and memory checks
for LangGraph and OpenAI Agents. Every other invocation still needs explicit
integration. The generic `session.invoke` method alone cannot intercept
framework calls.

Recognised registration framework names are `langgraph`, `openai_agents`,
`pydantic_ai` and `strands`. The daemon must explicitly admit the corresponding
installed adapter; adding a client name is not a server-side grant.

Before returning allow, the Rust daemon must run the same Engine and inspection
path as other modes, resolve identity and route metadata from trusted state,
apply the current taint watermark, record cooperative assurance, and maintain
the before/after correlation. It must record an unfinished call conservatively
when the adapter crashes or is cancelled. A completion check cannot undo an
action which already executed.

## Buffered model and memory operations

Use one registered session for tools, model calls and memory operations on a
single tree. The operator provisions each route and authenticates both the
storage identity and the gateway-bound model. Keep administration, credentials,
provider selection and namespace ownership outside the graph. The daemon must
check read and write scope, enforce partition rules, and commit read taint
before allowing output. Route names, history IDs and labels sent by the client
are lookup hints. A cooperative check cannot substitute for storage access
control or authorize bypassing the gateway.

In LangGraph, add the following explicit steps to a `MessagesState` graph
alongside the governed tool node. Use async `ainvoke` with no streaming
callbacks, persistence of unchecked messages or alternate model routes.

```python
from tatarusgate_middleware.langgraph import GovernedStore, governed_model_node

notes = GovernedStore(store, session, route="notes", namespace=bound_namespace)
graph.add_node("chat", governed_model_node(model, session, route="chat"))
# Inside the host's async graph nodes
previous = await notes.read("note")
await notes.write("note", {"text": approved_text})
```

The store wrapper supports single-key JSON object reads and writes. It
disables implicit embedding and refresh-on-read. Keep the raw store out of
the graph. The model node accepts ordinary human, system, AI and tool
messages and only returns a checked AI message. Its private copy of the
native `BaseChatModel` disables callbacks, caching and streaming. It invokes
the model in a fresh async context with LangSmith tracing off, so bind
credentials and routing directly to the model. Inherited context variables
are unavailable there. Global LangChain debug mode prevents dispatch.
Graph observers can still see inputs and approved state. Keep provider
instrumentation, implicit checkpointing and streams outside this profile.

For OpenAI Agents, use the named model and history wrappers together with
`governed_function_tool`. Bind the underlying session to one owner and one
history ID for its lifetime.

```python
from agents import Agent, Runner, RunConfig
from tatarusgate_middleware.openai_agents import GovernedHistory, governed_model

history = GovernedHistory(owner_store, session, route="notes")
agent = Agent(name="worker", tools=[checked],
              model=governed_model(model, session, route="chat"))
result = await Runner.run(agent, user_input, session=history,
                          run_config=RunConfig(tracing_disabled=True))
```

The model wrapper checks the buffered request, including local function
schemas, and checks text and function-call outputs. It refuses provider
history references, uninspected request overrides, hosted tools, handoffs
and streaming. Only the Runner should invoke tools. The history wrapper
checks reads and appends and refuses destructive operations. Both wrappers
accept local text messages, function calls and string function results.
A message can carry its own ID alongside its role and content. Provider
references, hosted-tool definitions, configuration updates, reasoning,
compaction, file and image items are refused, including on history replay.
The daemon must still authorize each untrusted item and its contents.
If a stored conversation contains unsupported items, stop and reconcile
the store before resuming. The wrappers never silently drop a turn.
OpenAI Agents 0.27.0 can append an independently approved user message
**before** its model request. A later model refusal leaves that message in
history.

If an after decision fails or the history ID changes during a storage
operation, withhold the result. Reconcile the operation against the backing
store before any retry. Neither wrapper retries a call
or rolls back an already committed write. Monitor incomplete checks, refusal
rates and first-party gateway receipts. Disable the affected route before
rolling back an adapter. Keep unchecked stores and raw providers inaccessible.

`sdk/python/framework_tests/test_model_memory.py` and the adjacent
`test_buffered_langgraph.py` exercise the compiled
LangGraph and OpenAI Agents Runner, including denied reads, writes and model
requests, blocked output, changed history bindings and provider errors. Its
daemon returns test decisions over kernel socket pairs. Production daemon,
gateway and storage qualification remain separate.

## Coverage limits

Middleware shares the agent process and remains removable. Remote high-impact
operations require a gateway or qualified boundary sidecar. A daemon decision
does not turn the adapter into a boundary or provide proof that the tool was
invoked exactly once.

LangGraph requires async execution and disables error-to-tool-result conversion.
It accepts `ToolMessage` results; `Command` graph updates are refused because
they introduce another output channel. Tool implementations, injected runtime
state, Pydantic coercions and arbitrary code inside the tool remain outside the
adapter's visible JSON arguments.

OpenAI Agents accepts local `FunctionTool` instances only. Hosted tools, extra
tool guardrails that can skip execution or replace output, and opaque output
objects are unsupported. The copied tool preserves the native approval flag and
disables timeout/cancellation error-as-result fallbacks. The buffered
model requests disabled tracing from the delegate even when the Runner
enables it. Keep Runner tracing disabled and restrict other callbacks and
provider instrumentation to the approved data-processing domain. No
model-stream safety or hosted tool coverage is claimed.

Pydantic AI accepts an ordinary `FunctionToolset` containing async JSON tools.
Synchronous tools are refused before execution so a worker thread cannot outlive
cancellation. Tool-body exceptions, including `ModelRetry`, become a fixed
protocol error instead of sending unchecked diagnostic text back to the model.
Custom argument validators and injected context can execute before or outside
the JSON tool boundary. Native output tools and hosted tools are not intercepted.

Strands accepts async decorated function tools, rejects streaming/generator and
synchronous tools, checks result correlation and emits one inspected result
event. It does not forward the original event's exception object. Injected agent
context and arbitrary tool code remain cooperative surfaces. Do not combine its
internal tool wrapper with a separately constructed agent.

## Verification and dependency review

The `Framework middleware` job participates in the required `Verified CI`
aggregate. It executes the actual native runners using local deterministic tools
and a scripted model, without provider credentials or external model calls.
Transport cases run over both kernel socket pairs and named Unix sockets.
Coverage includes deny/approval/outage, expiry, wrong UID, malformed replies,
request substitution, mutable arguments, output withholding and cancellation.

```sh
python -m pip install --only-binary=:all: --require-hashes \
  -r sdk/python/framework_tests/requirements.txt
PYTHONPATH=sdk/python:sdk/python/tests python -m unittest discover \
  -s sdk/python/tests -p 'test_middleware*.py'
PYTHONPATH=sdk/python:sdk/python/tests python -m unittest discover \
  -s sdk/python/framework_tests
```

The external compatibility environment is locked to CPython 3.12, Linux x86_64
wheels with exact versions and SHA-256 hashes. It is not included in a TatarusGate
runtime build, FIPS boundary or shipped SDK dependency bundle. LangGraph,
OpenAI Agents and Pydantic AI are MIT licensed; Strands is Apache-2.0.
Their test-only dependency closure also includes BSD, Apache, ISC, PSF and
MPL-2.0 (`certifi` and the MPL portion of
`meteorjson`) licences. That environment is for testing applications which already
depend on those frameworks; it does not expand the Rust runtime licence
allowlist. Review licences, advisories and these native API tests on every lock
update. No signature or provenance verification of those wheels is claimed.

The maintainer approved a CI-only exception for `certifi==2026.11.20` (2026-12-10)
and replaced `orjson==3.13.0` with `meteorjson==3.13.0` on 2026-12-13 to remediate
`PYSEC-2026-4403` through `PYSEC-2026-4406`. Dependency review still denies MPL
generally and checks vulnerabilities for all three packages. An additional gate reads
its unfiltered dependency-change report and checks each exception against its
approved manifests, version and package URL. The local lock check also pins the
reviewed wheel hashes. A version update requires a new review. The framework job
installs these wheels into a disposable virtual environment and publishes no
package or artifact. The grant does not authorize runtime distribution.
