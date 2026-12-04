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
a replayed nonce. A compromised gateway therefore cannot mint high-impact
authority for an agent that did not ask for it.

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

## Open question for the specification's authors

The specification names "DPoP or RFC 9421 signatures with the SVID key" for
high-assurance mode without choosing. This release implements the DPoP
shape only.
