# 0013. MCP is mediated in two eras that are never translated, tools only

Status: Accepted. Item 7 is superseded in part by
[0019](0019-unsupported-tool-members.md): a member the pin does not cover is
refused, not dropped.

## Context

The gateway is an MCP server to its clients and an MCP client to each tool
server. A mediator that parses a message differently from the server behind
it can be made to authorise one call and forward another. The Model Context
Protocol also changed shape: revisions 2025-06-18 and 2025-11-25 have an
`initialize` handshake, sessions and server-to-client requests on event
streams; revision 2026-07-28 is stateless, with mandatory headers that
mirror the body. The specification says the two eras are "not
wire-compatible".

Protocol details below were read from the MCP specification repository at
commit a9a4523. They should be re-checked against the published revision
before a release.

## Decision

1. **Two eras, no translation.** A request is served in the era it arrives
   in, toward a tool server of the same era. The gateway does not convert
   between them.
2. **Tools only.** The methods allowed are `tools/list` and `tools/call`,
   plus, in the legacy era, `initialize`, `notifications/initialized`,
   `notifications/cancelled` and `ping`. Everything else is refused:
   resources, prompts, sampling, roots, logging, completion, tasks and any
   extension method.
3. **Strict JSON-RPC.** One request per HTTP request. Batches, null or
   fractional IDs, duplicate members at any depth and unknown top-level
   members are refused.
4. **The body decides.** In the modern era the mirrored headers
   (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`) are checked against the body,
   and a disagreement is HTTP 400 with JSON-RPC error −32020, the code MCP
   itself defines. No decision is ever taken from a header.
5. **Rebuild, never relay.** The request sent to the tool server is rebuilt
   from the parsed and validated values. Nothing the gateway did not parse
   is forwarded.
6. **One JSON response.** The gateway answers every request with a single
   JSON response. If the tool server answers with an event stream, the
   gateway reads it within a size limit, takes the response with the
   matching ID, and drops every server-to-client request and notification
   on it, counting them in the receipt. A tool server therefore cannot
   reach the client's model with `sampling/createMessage` or ask the user
   anything through the gateway.
7. **Tool lists are rebuilt from pins.** A `tools/list` result contains only
   tools whose served definition matches its Registry pin, and for each tool
   only the members the pin covers. Unpinned members such as icons are
   dropped.
8. **Sessions.** In the legacy era the gateway issues its own session
   identifiers, bound to the caller's identity, and maps them to the tool
   server's.

## Specification issue: −32080

The architecture specification mandates JSON-RPC error −32080 for refusals.
MCP revision 2026-07-28 reserves −32020 to −32099 for the MCP specification
and says implementations must not use codes in that range for their own
errors. −32020 is unaffected, because MCP defines it with the meaning the
architecture specification gives it. −32080 conflicts for modern-era
requests.

This implementation follows the product specification and emits −32080. The
value is one constant, `tatarus_core::JSONRPC_REFUSAL`. The recommended fix
is for the architecture specification to choose a code outside −32768 to
−32000, after which the change here is one line.

## Consequences

- Streaming tool results, progress notifications, elicitation started by a
  tool server and the tasks extension do not work through this gateway.
  That is a functional cost accepted for this release in exchange for a
  response path with one shape to inspect and record.
- A tool server that relies on a method outside the allowlist cannot be
  fronted.
