# Cooperative framework middleware

The Python SDK checks local function tools in LangGraph 1.3.1 and OpenAI Agents
0.27.0. Checks run before execution and before returning a tool result. The SDK
contains no policy evaluator, token minter or receipt signing key. A separate,
administrator-controlled Engine daemon must supply those decisions.

This increment is the client and native tool adapters. A production daemon for
the protocol below, authenticated session registration at the gateway, native
model-call interception, native memory integration and the remaining Phase 5
frameworks are still required. The test daemon is a protocol fixture, not an
Engine or a deployment example. These tests do not close MODE-100..104 or
MODE-106 in full.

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

Register once per delegation tree. Do not reuse a session across users. Obtain
the daemon UID, socket path and gateway-issued transaction through trusted host
configuration. The socket directory must be writable only by the administrator;
the daemon must validate the connecting UID before reading content and map that
peer to authenticated Registry state. A client-supplied transaction is a lookup
hint, never proof of identity or permission.

`MiddlewareDenied`, `ApprovalRequired` and `MiddlewareUnavailable` stop an
invocation. In OpenAI Agents 0.27.0, the runner wraps a tool exception in
`agents.exceptions.UserError`, preserving it as `__cause__`. An approval prompt
from the framework cannot satisfy `ApprovalRequired`. Resolve signed approvals
through the gateway and retry a freshly checked call. Do not catch these errors
and execute the underlying tool.

The adapters detach JSON arguments before awaiting the Engine, then execute that
snapshot. They check a detached result before returning it. They refuse unknown
decisions, unsupported output types and oversized JSON; they do not silently
drop fields, stringify opaque objects or infer an allow from a missing reply.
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
or `memory`; the native adapters here use `tool`. The generic `session.invoke`
method is available to hosts with JSON model or memory operations, but does not
automatically intercept a framework's model or memory APIs.

Before returning allow, the Rust daemon must run the same Engine and inspection
path as other modes, resolve identity and route metadata from trusted state,
apply the current taint watermark, record cooperative assurance, and maintain
the before/after correlation. It must record an unfinished call conservatively
when the adapter crashes or is cancelled. A completion check cannot undo an
action which already executed.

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
disables timeout/cancellation error-as-result fallbacks. SDK tracing and other
callbacks may observe content before an output check; configure telemetry with
the required data-processing-domain controls. No model-stream safety or hosted
tool coverage is claimed.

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
runtime build, FIPS boundary or shipped SDK dependency bundle. The two directly
tested frameworks are MIT licensed. Their test-only dependency closure also
includes BSD, Apache, ISC, PSF and MPL-2.0 (`certifi` and the MPL portion of
`orjson`) licences. That environment is for testing applications which already
depend on those frameworks; it does not expand the Rust runtime licence
allowlist. Review licences, advisories and these native API tests on every lock
update. No signature or provenance verification of those wheels is claimed.

The maintainer approved a CI-only exception on 2026-12-10 for
`certifi==2026.11.20` and `orjson==3.13.0`. Dependency review still denies MPL
generally and checks vulnerabilities for both packages. An additional gate reads
its unfiltered dependency-change report and rejects either exception in any
other manifest, version or package URL; the local lock check also pins the
reviewed wheel hashes. A version update requires a new review. The framework job
installs these wheels into a disposable virtual environment and publishes no
package or artifact. The grant does not authorize runtime distribution.
