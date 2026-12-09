# 0006. Who a delegation token is bound to at each leg of a gateway call

Status: Accepted

## Context

The specification gives twelve exchange rules, among them: only a token's
audience may exchange it, a token names exactly one target, every token is
bound to a key, and authority only narrows. It describes the enforcement
point as the party that verifies the caller's token and obtains the token for
the next hop. It does not spell out, for the gateway mode, which key each
token is bound to when the gateway rather than the agent holds the connection
to the backend. That has to be fixed precisely, because a wrong answer either
breaks sender binding or lets the gateway act as any agent.

## Decision

Take agent X calling tool server B through the gateway G.

1. X holds a token `T_in` whose audience is X's own registered resource. It
   was issued to whoever called X, or to X as the root of a tree it started.
2. X connects to G on mutual TLS and presents `T_in`. G verifies it as
   **the audience exchanging**: the token's audience must equal the Registry
   resource of the workload identity on the TLS connection. This is rule 2
   ("only the audience exchanges") checked at the first possible point.
3. G asks the Token Service for `T_out` with audience B. The Token Service
   repeats every check. It does not trust G's statement about who the caller
   was more than it must: see the high-assurance case below.
4. `T_out` names B as its only audience, carries X at the head of the actor
   chain, and is bound (`cnf`) to **G's certificate**, because G is the party
   that presents it to B on the forwarded connection. B verifies the token as
   a receiver: audience equal to itself and `cnf` equal to the certificate on
   its TLS connection.

**Default mode.** The Token Service accepts G's assertion of the caller's
identity. G is a protected platform component with its own workload identity
and is authorised by SPIFFE ID to call the exchange endpoint.

**High-assurance mode.** For a high-impact route, and for any exchange by an
agent to which another agent delegated, G's word is not enough. X signs a
request-bound proof with its SVID key over the target, the method, the body
hash, the hash of `T_in`, the time and a nonce. G forwards the proof and X's
certificate chain. The Token Service validates the chain against the trust
bundle itself, verifies the proof against the certificate's key, and refuses
a replayed nonce. The Token Service then holds the exchange to the request
the agent signed (T-015), and the signed body chooses the rule. An MCP
request must be one `tools/call` in the canonical form the gateway sends, and
the exchange must name the tool it calls. A token names no method, so no
token is minted on any other method the Token Service reads as MCP:
`initialize`, `ping`, or a method in one of the MCP namespaces the gateway
knows. `tasks/` is not read as one: A2A 0.3 names its task methods there, and
the gateway refuses every MCP method there, so a request in `tasks/` is held
to the rule for other requests (TS9). Any other request, such as an A2A
request, a REST body or a body that is not JSON, names no tool. The exchange
then names none either, unless it names an operation: it then names the tool
of the operation's attested dispatch intent, which is the enforcement point's
word and not the agent's. Either way the exchange asks for one scope, and an
exchange for an operation must give the SHA-256 of the signed bytes, which
the operation's dispatch intent must carry too. A compromised gateway
therefore cannot change the target or the signed request, nor the tool of a
signed MCP call, nor ask for more than one scope. It still chooses which one
of the agent's scopes at the signed target the token carries ([known limit
TS6](../kernel/known-limits.md#tatarus-token-service)) and, on a request that
is not MCP, the tool its own intent names (TS9). The guarantee assumes that
an agent signs only a body that conforms to its target's protocol.

There is no tenant claim. A tenant is the namespace in a SPIFFE ID or of a
route, both of which are established by the platform.

## Consequences

- Sender binding holds on both legs without the agent ever holding a token
  that a backend would accept: `T_out` is useless to X, because X does not
  have G's key.
- In default mode a compromised gateway can obtain tokens for any agent that
  routes through it, within what the Registry and policy allow that agent.
  This is inherent to a gateway that terminates TLS, and it is the reason
  high-impact routes require the proof.
- The proof is DPoP-shaped (RFC 9449 claim names) with one added claim for
  the body hash. It is forwarded, which DPoP does not describe. This is a
  composition of standard signature and JWT constructions, not a new
  primitive, and it is flagged here so that reviewers look at it.
- The agent signs the bytes the gateway sends, and must know them first. For
  MCP these are the RFC 8785 canonical bytes of the request as the gateway
  rebuilds it, `arguments` and `_meta` included; any other spelling of a
  `tools/call`, one without `arguments`, or one that carries
  `inputResponses`, is refused (TS7).
- The proof names no gateway, so any registered forwarding gateway that holds
  an unspent proof can redeem it for a token bound to its own certificate
  (TS8).
- The catalog records no protocol, so the Token Service reads a request as
  MCP by its method alone, and a REST body whose `method` member names an MCP
  method is refused on the proof path. A2A requests are not affected:
  `tasks/`, where A2A 0.3 names its task methods, is not read as MCP, because
  the gateway refuses every MCP method there. The Token Service reads a
  signed body of any size the proof binds, so size alone never takes an MCP
  request off the MCP rule; a body that is not strict JSON, or is past 64
  levels or 200,000 values, is held to the rule for other requests. On a
  request that is not MCP, an operation-bound token is checked against the
  tool its attested intent names, so a tool revocation binds it only as far
  as the enforcement point is honest (TS9).
- The proof path mints nothing on a request it reads as MCP that cannot call
  a tool, such as `tools/list`, `initialize`, `ping` or a notification,
  because a token names no method. Where the gateway may not vouch for the
  agent, that is in a high-assurance tree, for a delegated token or past the
  15-minute window, no exchange through the gateway mints a token for those
  methods, and nothing yet says how the gateway forwards them there (TS10).

## Open question for the specification's authors

The specification names "DPoP or RFC 9421 signatures with the SVID key" for
high-assurance mode without choosing. This release implements the DPoP
shape only.
