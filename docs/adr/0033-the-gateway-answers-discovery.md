# 0033. The gateway answers the MCP handshake and the tool list

Status: Proposed. Implements part of [ADR 0013](0013-mcp-mediation.md), items
2, 7 and 8, in `tatarus-extproc-server`.

## Context

ADR 0013 makes the gateway an MCP server to its clients and allows
`initialize`, `notifications/initialized`, `notifications/cancelled`, `ping`
and `tools/list` beside `tools/call`. The standalone server answered none of
them: the decision path ends in a dispatch, and everything that is not a
`tools/call` was refused `unsupported_operation`. A stock MCP client could not
connect, so the only way to use the server was to write its requests by hand,
with a session identifier that nothing had issued.

These requests dispatch nothing. They still tell a caller something, and a
list of tools is what a model is given to choose from.

## Decision

1. **After gate 3, not around it.** A local answer is given only to a request
   that passed `ext_authz` (identity, delegation token, rate and budget
   admission) and whose stream passed the Envoy conformance audit. It then
   passes the revocation check as a dispatch would, so a kill or a stale
   revocation copy stops it. No Engine call is made, no write-ahead intent is
   written and no credential is minted. The pipeline records this in its
   types: `Admitted::answered` yields a settled obligation and no permit.
2. **What is answered.** `initialize`, `notifications/initialized`,
   `notifications/cancelled` and `ping` in the legacy era, `server/discover`
   in the modern era and `tools/list` in both. `initialize` offers the `tools`
   capability only and no `listChanged`. `tools/call` takes the full path as
   before.
3. **Sessions are a MAC, not a table.** The gateway issues a legacy session
   identifier that is an HMAC, under a key drawn at process start, over the
   trust domain, the user, the agent, the pod, the route, the signed route
   and backend entries and an expiry of 24 hours. After `initialize`, the
   classifier rejects missing or malformed session headers. A well-formed
   but unrecognized or expired identifier receives HTTP 404 with −32001,
   and the client initializes again. The identifier is not a
   credential: every request that carries it passes every gate again. It is
   bound to the pod and not to one certificate or token, so that rotating
   either does not end the session.
4. **A list is a mask.** `tools/list` asks the tool server for its live list
   and shows a tool only when all of these hold: its served definition matches
   the signed pin; its backend is reviewed and not hidden; the agent's maximum
   grants include its scope; the route's assurance rules admit it; no kill
   covers it; and Cedar permits `tools/list` for it. Only the pinned members
   are returned, in one page, so a cursor is refused. Every later call is
   still decided on its own.
5. **A list is recorded.** When the gateway keeps a receipt spool, a served
   `tools/list` writes a receipt after the last revocation check. If it cannot
   be written the list is withheld with `record_unavailable`.
6. **Discovery is for granted agents, and is bounded apart from calls.** A
   handshake or a list is answered only for an agent the signed Registry grants
   a scope on that server. Any other is refused `policy_denied`. Gate 3 admits
   a request before its body says what it is, so a discovery request holds a
   slot of the route's rate while its body is read and gives it back once it is
   known for one: repeated handshakes do not add up against the route's calls.
   What bounds them is a window of their own. A route with a rate answers at
   most that many such requests a minute and never fewer than six, and one
   caller (route, agent and pod) at most half the rate and never fewer than
   three, which is one handshake and list. One caller is never answered more
   than 120 times a minute, with a rate or without.
7. **A list stops where a dispatch stops.** At the receipt spool's critical
   level a list is refused before the tool server is asked, so listing cannot
   use up what is left for the receipts of calls in flight.

## Consequences

- A team policy must permit `tools/list` as well as `tools/call`. Without it
  the list is empty, and the gateway logs why. This is Cedar's default deny,
  and the platform floor already forbids listing high-impact and
  code-execution tools.
- A legacy `tools/call` now needs a session the gateway issued. A client that
  sent an identifier of its own is answered 404 and must initialize. This is
  a breaking change.
- Sessions end when the process restarts, when a request reaches another
  replica and when the signed route or backend entry changes.
- The gateway still opens no session with the tool server and forwards its own
  identifier. ADR 0013 item 8 asks for a mapping; a legacy tool server that
  requires a session of its own cannot be fronted
  ([known limit SRV-3](../kernel/known-limits.md#tatarus-extproc-server)).
- The advisor and relationship checks are consulted for a call and not for a
  list, so a list can show a tool whose call they later refuse.
- The identifier is authenticated, not encrypted. It carries an expiry and a
  random nonce and nothing about the caller.
