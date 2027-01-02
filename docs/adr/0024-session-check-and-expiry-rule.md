# 0024. The session check and the expiry rule

Status: Accepted (merged in PR #143 at `953f604` after ledger notice in
[7449915129](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7449915129),
with one correction recorded below). Decides IDN-Q8 of the register for the
second and third identity-provider signals. No deviation from the
specification.

## Context

*Session revocation from the IdP* gives three signals that end a user's
trees. ADR 0023 is the first, the pushed event. The other two: "The second is
a poll. Where the IdP offers token introspection (RFC 7662), the Token Service
checks every session that has a live tree every 60 seconds
(sessionCheckInterval, proposed). The third is expiry. Where the IdP offers
neither, or a session's checks fail or get no answer, a tree that a user
started is not renewed past the expiry of the last access token its session
presented at the edge." Identity and trust adds that the gateway "never
renews a tree past the last proof that the session was alive". The register
holds these as IDN-148 to IDN-150, REV-138 and REV-139, all Phase 1.

IDN-Q8 records what the text leaves open: how long after a successful check a
tree may still be renewed; how many failed or unanswered checks put a session
under the expiry rule ("An attacker who can make introspection time out
controls which rule applies"); and nothing says what an `inactive` answer
does beyond ending trees.

The rules belong to the Token Service, whose crate (`tatarus-token`) was on
another branch when this record was drafted [since merged onto `main` in PR #115
alongside `tatarus-token-service` in PR #118; networked service binary wiring
remains open]. They are built here as a library it calls, `tatarus-idp-session`,
with the network and the signing key behind ports.

## Decision

1. **Who is checked.** Every session with at least one live tree, every
   interval: 60 s by default, configurable from 15 s to 5 min, with a check
   timeout from 1 s to 30 s that is shorter than the interval. A session with
   no live tree is not polled.

2. **What a successful check proves, and for how long.** An `active: true`
   answer proves the session alive when it came, if it is unambiguous: a
   `200` with `Content-Type: application/json` and one JSON object in which
   `active` appears once as a boolean, and in which `sub`, `iss` and
   `client_id`, where present, equal the session's, and `exp`, where present,
   is ahead. The proof stands for one interval plus the check timeout, when
   the next answer is due. A tree may be renewed until then, or until the
   last edge token expires if that is later: the token is a proof too.

3. **No failure budget.** The first check that fails, gets no answer, or is
   overdue past that horizon puts the session under the expiry rule at once.
   A later good answer lifts it. There is no count to exhaust: a failed check
   is never proof (IDN-150), so an attacker who makes introspection time out
   buys exactly the expiry rule and nothing more.

4. **`inactive` ends the session, and its trees as transaction entries.** The
   session refuses every renewal and every new tree for good, and its live
   trees are written to the revocation list as one transaction entry each,
   so gateways stop them at once rather than when their tokens expire.
   *Correction to the claim:* the claim said an `inactive` answer revokes the
   user. It does not. An `inactive` answer follows a logout or the ordinary
   expiry of a refresh token as well as a revocation, and a user entry
   refuses the person's later sessions until two people lift it (REV-Q14). The
   specification writes the user to the list for a pushed event, which ADR
   0023 does; for the poll it says only that the session's trees end.

5. **What the provider offers decides the rule.** Neither push nor
   introspection: every session is under the expiry rule. Push only: no
   session is polled, and the expiry rule still applies. A lost push cannot
   renew a tree past the last access token the session presented at the edge.
   Introspection, when the provider offers it, is what renews past that
   token. A provider that is polled gets rules 1 to 4.

6. **Client authentication is `private_key_jwt`.** The specification: "The
   Token Service authenticates to an IdP with its workload identity where the
   IdP accepts that, otherwise with private_key_jwt. That signing key lives in
   the key manager and rotates." The crate builds the RFC 7523 assertion
   (issuer and subject the client, the endpoint as audience, 16 random bytes
   of `jti`, a life of at most 60 s) with a `Signer` the key manager backs,
   and the form-encoded request body, which holds the session's token and is
   erased when dropped. The HTTP call is a port (`Introspector`), and so is
   the list write (`TreeRevocationSink`).

7. **The bound is a ceiling the Token Service applies.** `Session::ceiling`
   returns how far a tree may be renewed (`Until`, with the proof it rests
   on) or why not (`Refusal`, which names the failed check for the receipt,
   as IDN-150 asks). The Token Service gives no token and no txn record a life
   beyond it.

## Consequences

- A provider that offers introspection keeps a user's trees renewable for as
  long as its answers say the session is alive, and no longer than one
  interval plus the timeout after the last such answer.
- An outage of the provider's introspection endpoint bounds every session by
  its last edge token, never by nothing.
- With push only, a lost event cannot renew a tree past the last access
  token the session presented at the edge. The tree is not left renewable
  for its own lifetime on that signal alone. Introspection is what extends
  a tree past that token.
- The edge token used is the last one presented, not the latest-expiring, as
  the specification words it.

## Not verified when this was written

RFC 7662 and RFC 7523 were applied from the author's reading; the build
environment refused `www.rfc-editor.org`. No identity provider's
introspection endpoint was called.
