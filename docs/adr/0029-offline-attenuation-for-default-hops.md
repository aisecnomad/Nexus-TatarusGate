# ADR 0029 — Offline attenuation for default-mode hops (`CR-14`)

- **Date:** 2026-12-09
- **Status:** Proposed; accepted on this branch pending the maintainer's confirmation
- **Crates:** `tatarus-token` (`attenuate`, `verify_attenuated`); service wiring is a later task
- **Requirements:** `CR-14`, exchange rules 1, 2, 4, 6, 7, 8, 9 and 12, `INV-02`, `RMP-045`

## Context

Every delegation token after the root is minted by the Token Service
(`docs/spec/architecture.md`, *Delegation*). A hop is therefore one round
trip to one process, which holds the tree's record under a lock while it
re-verifies the parent token's certificate chain, reads the lineage record,
charges the call and writes the mint log (ADR 0017: one instance, a local
journal). The ledger's critique of this shape is accurate:

- Every hop is globally serialised through one process. A chain of three
  agents pays three sequential mints before the first tool call, each with
  a certificate-chain verification per exchange.
- The Token Service is a single point of failure. When it is down nothing
  is minted, and every call that needs a token fails closed with a
  retryable reason. That is the safe direction, and it is an outage of the
  whole fleet for a hop that changes nothing the tree does not already
  allow.

Most hops are of that kind. In the default mode an enforcement point, the
gateway that fronts the callee, vouches for the actor from the mutual-TLS
peer it verified, and the child it asks for is the parent with a shorter
scope, one audience, one fewer hop and a new key binding. Nothing in that
exchange needs the Token Service's state except the call budget and the
revocation check, and both can be settled another way: the budget as a
slice reserved at the root mint, the revocation check at the verifier,
which already holds a signed copy of the revocation list (ADR 0011).

Capability systems settle this hop without a central mint. A macaroon is
attenuated by appending a caveat under a chained MAC; a Biscuit by
appending a block signed with a fresh key whose public half the previous
block carried. Neither fits as it stands. A MAC chain gives every holder
the power to attenuate, which is more than the specification allows: only
the audience exchanges (rule 2), and the identity that attenuates must be
one the Registry knows. Biscuit's key hand-off puts an unregistered key in
every block. The platform already has what both lack: every gateway has an
identity (its SPIFFE ID), the key manager already certifies working keys
to named workloads (`tatarus_trust::issue_key_certificate`), and every
verifier already pins those certificates (`IssuerKeys::certified`).

## Decision

The Token Service still mints every root token (approval, taint read,
budget reservation, dispatch intent) and still serves every high-assurance
hop. For a default-mode hop the gateway that forwards the call appends an
*attenuation block* to the token it received instead of calling the Token
Service. A block can only remove authority: it names exactly one audience,
which the tree reaches and the Registry grants the parent's audience, a
scope there within the tree's ceiling, the grant and what the lineage held
(amended 2026-12-09; it first said "a scope whose every name its parent
held"), exactly one fewer hop, a call
slice smaller than its parent's, an expiry no later than its parent's and
a new key binding for the callee. It is signed ES256 by the gateway's own
certified key, it names the gateway's SPIFFE ID as attenuator, and it is
chained to its parent by the parent's `jti` and a digest of the parent's
signed bytes. A verifier accepts the chain only after it has verified the
root under the issuer's keys as today and each block under a key pinned in
the catalog of attenuator keys it was given, and only when the gateway that
signed each block is one the Registry allows to attenuate for the previous
audience; it refuses when the tree or any attenuator is revoked in the
revocation view the caller supplies, it accepts each block once per
seen-set, and it never fetches. A hop toward a high-assurance route, an
external sink or a scope the Registry marks destructive is never
attenuated: it goes to the Token Service, which alone checks the agent's
proof and approvals. The library is the rules and the shapes
(`tatarus-token`); wiring the service, the catalog and the receipts is a
later task and is listed in `docs/kernel/known-limits.md` (`TOK1` to
`TOK5`).

### 1. Shape: a root JWT and appended JWS blocks

An attenuated token is the root token's compact JWS followed by zero or
more blocks, each a compact JWS, joined by `~` (`BLOCK_SEPARATOR`):

```text
<root at+jwt> ~ <block 1 att+jwt> ~ <block 2 att+jwt>
```

`~` is outside the base64url alphabet and is not `.`, so the split is
unambiguous and the whole fits in one HTTP header value. A token with no
block is the root token as it is. The library type is
`AttenuatedToken { root, blocks }` with `parse` and `to_wire`; the wire
form is at most `MAX_ATTENUATED_LEN` (32 KiB), each block at most
`MAX_TOKEN_LEN` (8 KiB), and there are at most `MAX_BLOCKS` (3) blocks,
which is `HOPS_CEILING`: every block spends a hop, so no valid chain could
carry more. Lengths and the block count are checked before anything is
decoded, and an empty segment is refused.

The alternative, nesting each hop's JWT inside the next as a claim, was
rejected: a verifier would decode the chain innermost-first through
`MAX_BLOCKS` levels of base64 inside JSON, the root could not be read
without decoding every block, and nothing is gained. A sequence of
independently signed blocks keeps every verifier on the one JWS reader the
crate already has (`split_compact`, `verify_compact_pinned`, pinned
algorithm, pinned `kid`, authenticated header), and each block is checked
against its own key before its claims are read.

A block's header is exactly `{"alg":"ES256","kid":<thumbprint>,"typ":"att+jwt"}`
(`BLOCK_TYPE`). The type differs from the root's `at+jwt`, so a block is
never read as an access token by `verify`, and an access token is never
read as a block, whichever key signed it.

### 2. The block's claims (`BlockClaims`)

The payload is written as RFC 8785 canonical JSON (`tatarus_canon`) and
read strictly: `tatarus_canon` refuses a member twice, `deny_unknown_fields`
refuses a member the block does not have, `null` and a value of the wrong
JSON type are refused, each value passes the parser the platform uses for
it, and the payload must be the canonical bytes of the claims it carries,
so a block has one spelling. Every member is required.

| Claim | Meaning | Rule the verifier applies |
|---|---|---|
| `att` | The attenuator: the gateway's SPIFFE ID | The identity the block's key is pinned for (its certificate's subject); not revoked; allowed by the Registry for the parent's audience |
| `aud` | Exactly one audience, as a canonical resource URI; a JSON string, never an array | The callee the block is for; one the tree's ceiling names and the Registry grants the parent's audience (amended 2026-12-09) |
| `scope` | What the callee may do at `aud` | Within the tree's ceiling at `aud`, the Registry's grant from the parent's audience to `aud`, and what the lineage held at `aud`; never compared with the parent's scope, which is for another audience (amended 2026-12-09; see the Amendment) |
| `hops_left` | Delegations to an agent still allowed | Exactly one below the parent's, so a parent with none left cannot be attenuated; never above `HOPS_CEILING` |
| `calls_left` | The call slice the holder may spend (section 4) | Strictly below the parent's (the root's is the verifier's `root_calls`, at most `CALLS_PER_TREE`) |
| `iat` | Whole seconds | Not before the parent's `iat`; before `exp`; not more than one second ahead of the verifier's clock |
| `exp` | Whole seconds | Not after the parent's `exp`; for the last block, the verifier's clock before it |
| `jti` | The block's own identifier | Not the root's or an earlier block's; keyed with the root's `jti` in the verifier's seen-set (section 6) |
| `txn` | The root delegation ID, copied | Equal to the root's |
| `parent_jti` | The `jti` of the root (first block) or of the previous block | Equal to it |
| `parent_digest` | SHA-256 over the domain `tatarusgate/token/attenuation-parent/v1` and the parent's signed bytes (`header.payload`), each framed by its length; lowercase hex | Recomputed from the parent as presented |
| `cnf` | The key the callee must prove, `x5t#S256` or `jkt` | Present, exactly one method |

The parent digest covers the bytes the parent's signature covers and not
the signature, since an ES256 signature has two valid forms; a block
therefore chains to its parent's claims, not to one spelling of them.

*Superseded 2026-12-09 (see the Amendment).* This paragraph said that
scope was checked by name against the parent's names and that this was
stricter than `exchange`. It was not stricter, and it was not a bound: a
scope name means something only at the audience it was granted for
(exchange rule 12, DEL-072), so comparing a block's names with its
parent's, which are for another audience, neither keeps the block inside
what the tree allows at the new audience nor follows the rule `exchange`
follows; and nothing bounded the block's audience at all, so an attenuator
could name any audience whose scope strings happened to match. The block is
now bounded by the tree's ceiling, which the Token Service signs into the
root, and by the Registry's grant, as `exchange` bounds a child.

### 3. The verifier's rule (`verify_attenuated`)

In this order, each failure final, and every `AttenuationError` variant
mapped to a reason from the platform's fixed list (`Revoked` for a revoked
tree or attenuator, `DependencyUnavailable` for a revocation view or
seen-set that cannot answer, `PolicyError` for a slice above the tree's
bound, `InvalidToken` for everything else):

1. The wire form is at most `MAX_ATTENUATED_LEN` bytes, has no empty
   segment and at most `MAX_BLOCKS` blocks.
2. The root verifies under the issuer's pinned keys (`verify`, unchanged)
   and was not signed by a key pinned as an attenuator's. The root's call
   slice the caller gives (`AttenuationContext::root_calls`) is at most
   `CALLS_PER_TREE`.
3. The tree and its user are not revoked (`RevocationView::tree`). A view
   that answers `Listing::Unknown` refuses, as a dependency failure.
4. The root's lineage is `Lineage::root` for a root with no actor chain;
   for a root with one the caller supplies the lineage record the Token
   Service stored for it, which is checked as `exchange` checks a parent's.
   A root with an actor chain and no record is refused.
5. For each block in order: the header's `kid` names a pinned attenuator
   key and not a key pinned for the issuer; the signature verifies under
   that key; the authenticated header is exactly `ES256`, that `kid` and
   `att+jwt`; the claims parse and are canonical; `att` is the identity the
   key is pinned for; the block lies inside the key's certificate; the
   attenuator and its key are not revoked (`RevocationView::attenuator`);
   `txn` is the root's; `parent_jti` and `parent_digest` are the parent's;
   the block's `jti` is not one already in the chain; the attenuator is
   allowed for the parent's audience (`AllowedAttenuators`), asked only of
   a block shown to be that parent's child; `scope` names only the
   parent's names *(replaced 2026-12-09: the audience and scope are held to
   the tree's ceiling and the Registry's grant; see the Amendment)*;
   `hops_left` is exactly one below the parent's;
   `calls_left` is below the parent's; `exp` is no later than the parent's;
   `iat` is no earlier than the parent's and before `exp`; `scope` is
   within what the lineage held at `aud`; the effective actor chain (the
   root's with each attenuator nested in front) stays within
   `MAX_ACTOR_DEPTH`; `iat` is not ahead of the clock.
6. The chain is current: the clock is before the last block's `exp`.
7. *(Amended 2026-12-09: the receiver's audience and the presenter's proof
   of possession are checked first; see the Amendment.)* The last block is
   recorded in the seen-set under (root `jti`, block
   `jti`) until its `exp`; one seen before is a replay and a seen-set that
   cannot answer is a dependency failure, both refused. A chain refused for
   any other reason leaves no entry, and a root with no block is not
   recorded: a root token serves every call of its sixty seconds, as today.

The result is a `VerifiedAttenuated`, which nothing else constructs: the
root as `verify` accepted it, every block's claims with its key and
digest, the effective claims (the last block's audience, scope, hops,
calls, expiry and binding, the scope computed as the intersection of every
scope in the chain *(amended 2026-12-09: the last block's scope, which is
the one for its audience)*, the effective actor chain), the lineage record of the
last token, the weakest custody of every key in the chain, and one
`AttenuationRecord` per block (`records`). `attenuate` takes its parent
only as one, so a gateway attenuates nothing it has not verified.

### 4. The call budget

`CALLS_PER_TREE` stays the tree's bound and the Token Service still charges
every mint to the tree's record. For offline hops the root mint reserves a
*slice*: a number of calls charged to the tree at the root and handed to
the root's holder, which the root token will carry as a `calls` claim once
the service is wired (today the verifier takes it from the caller as
`AttenuationContext::root_calls`, which is the mint's own record of the
reservation). Every block carries `calls_left` strictly below its parent's,
so a block can never widen the slice and nothing outside the Token Service
can grow it.

That bounds a chain, not its fan-out. Two blocks with one parent each carry
a slice below the parent's, and the library does not count siblings against
each other: an attenuator can sign as many blocks from one parent as it
forwards calls, within the parent's lifetime of at most sixty seconds, and
every one names it. Each is accepted once per seen-set (section 6). A
seen-set shared by the verifiers of a tree that also counts accepted blocks
per root against the slice would close this; it is the service's, and it is
listed as `TOK4`.

### 5. Receipts

`attenuate` returns the block together with an `AttenuationRecord`: the
tree, the root's `jti`, the parent's `jti` and digest, the block's `jti`
and digest, the attenuator and its key, the audience, scope, hops, calls,
`iat` and `exp`. `AttenuationRecord::to_canonical_json` writes it as
canonical JSON under the schema `tatarusgate/attenuation-record/v1`, naming
every token by `jti` and digest and never by its text. A verifier gets the
same record for every block it accepted from `VerifiedAttenuated::records`.
The gateway writes its record into the receipt of the call it forwards, so
an attenuation leaves the same evidence a mint leaves in the mint log.
Reconciliation of records against the chains that verifiers accepted is the
service's (`TOK3`).

### 6. Replay

One block is one forwarded call, as one mint is one call today. A verifier
keeps a seen-set keyed by (root `jti`, block `jti`), bounded by the block's
`exp`, and refuses a last block it has seen. The key is never the block's
text, so the second spelling of an ES256 signature is the same block. The
library defines the trait (`SeenBlocks`, whose one operation both records
and answers, so two concurrent verifications cannot both be first) and a
memory implementation (`MemorySeenBlocks`) for a single-process verifier
and for tests: it holds a fixed number of live blocks, drops expired ones
when full, and refuses to answer rather than forget a live one. A shared
store is the service's.

### 7. Keys and the catalog

A block is signed by a key certified to the gateway's SPIFFE ID under the
issuer root, class `token_signing`, by the Token Service, which is the one
workload that may use that root. Certifying a gateway's key is how the
Token Service delegates the right to attenuate, for twelve hours at most
and revocable by key identifier like any working key. A verifier pins the
certificates it has checked against its roots in an `AttenuatorKeys`
catalog (`AttenuatorKeys::certified`, at most `MAX_ATTENUATOR_KEYS`, each
under its thumbprint with the identity its certificate names). The Token
Service's own keys are refused in that catalog, and a gateway's key is
refused in `IssuerKeys`, so a key that may sign blocks cannot sign roots
and the reverse; the verifier also refuses a root signed by a key in the
attenuator catalog and a block signed by a key pinned for the issuer, which
holds where a key was pinned without a certificate.
`AttenuatorKeys::uncertified` pins keys nothing certifies, with the
identity given for each, for tests and the conformance corpus, with
evaluation custody, which the platform refuses on high-impact routes.

The crate holds no key material. A gateway signs through
`AttenuationSigner`, a `tatarus_crypto::Signer` that also names the
attenuator and the key's certificate; `attenuate` signs only with an ES256
key whose `kid` is its thumbprint, with a certificate only when it is a
`token_signing` certificate for that key naming that attenuator, and only a
block that lies inside the certificate.

## Consequences

- A default-mode hop costs one ES256 signature at the gateway and one
  verification at the callee, with no round trip and no lock. The Token
  Service is on the path of the root mint and of high-assurance hops only;
  while it is down, work that already holds a root token continues through
  default-mode hops until the tree's tokens and slices run out, and nothing
  new starts.
- A block can only narrow. A compromised gateway can hand its callee what
  it was itself given, one audience at a time, within the slice along each
  chain, for the parent's lifetime, and every block it signs names it. That
  is the same exposure the threat model already gives an enforcement point
  in the default mode, bounded by the slice per chain and by the tree; the
  fan-out of one parent is bounded only by its lifetime and the seen-set
  (section 4, `TOK4`).
- Revocation is at the verifier, from its signed copy of the list, as it
  is for every other check at gate 2. A kill of the tree or of a gateway
  takes effect on the next verification, which is bounded by the freshness
  ladder and the sixty-second token life, not by the Token Service's mint.
- *(Amended 2026-12-09.)* Scope at a new audience is bounded by the tree's
  ceiling there, the Registry's grant from the parent's audience and what
  the lineage held there, as `exchange` bounds a child, and never by the
  parent's names, which are for another audience. A hop the ceiling or the
  grant does not allow goes to the Token Service, which refuses it too.
- `exchange` refuses an endpoint-vouched exchange whose parent carries an
  actor chain (the agent's own proof is required for an agent another agent
  delegated to). `verify_attenuated` accepts up to `MAX_BLOCKS` default-mode
  blocks in a row, and the effective actor chain names the gateways, not the
  agents they front. Whether a block on a block needs the agent's own proof
  is open for the maintainer (`TOK5`).
- The slice reservation, the `calls` claim on the root, the routing of a hop
  to attenuation or to the Token Service, the Registry's allowed-attenuator
  set, the gateway's certification and the receipt wiring are not built
  here; `docs/kernel/known-limits.md` lists them (`TOK1` to `TOK5`).

## Alternatives considered

- **Keep every hop at the Token Service.** The shape the specification
  describes. Rejected for the reasons in Context: a serialised round trip
  per hop and an outage per hop when the one instance is down.
- **Macaroon-style caveats under a MAC chain.** Any holder could attenuate,
  including a sibling that stole the token, and no block would name who
  attenuated. Rejected: rule 2 and the actor chain need a signer with an
  identity.
- **Biscuit-style blocks with a fresh key per block.** The hand-off key in
  every block is one the Registry never saw, so the allowed-attenuator
  check could not be made. Rejected in favour of certified workload keys.
- **A new working-key class for attenuation.** Cleaner than reusing
  `token_signing` with a subject check, but it is a change to
  `tatarus-trust`, out of this task's reach. Listed as a known limit
  (`TOK2`).
- **Charging each block's call to the tree at verification.** Needs the
  Token Service on the path again. Rejected in favour of the slice.
- **A `hops_left` that may fall by more than one.** It would let a gateway
  spend the tree's hops faster than it delegates, and the verifier could
  not tell a skipped hop from a forged one. Rejected: exactly one per block.

## Amendment (2026-12-09): blocks are bounded by the tree, and a token is spent only by its holder

An adversarial review of this record found two defects in the library as
first built. Both are fixed on this branch in `tatarus-token`; the body
above is kept, with the passages these decisions replace marked.

**Finding: a block's audience and scope were bounded by nothing the tree
allows.** A block named any audience the attenuator chose, and its scope
was checked only by name against its parent's scope, which is for the
parent's audience. That broke exchange rule 12 (scope strings are never
compared or copied across audiences): a gateway allowed to attenuate for an
agent could address a block to a backend outside the tree, or to one inside
it with any names that happened to be spelled like the parent's, and the
verifier accepted it. The claim in section 2 that the name check was
"stricter than `exchange`" was wrong.

### Decision

1. **The root names its tree's ceiling.** The Token Service writes a
   `ceiling` claim into every root and copies it unchanged into every child
   and renewal: the SHA-256, under the domain
   `tatarusgate/token/tree-ceiling/v1`, of the tree's ceiling as the tree
   was opened (`TreeCeiling`: each reachable target with the most it may be
   granted there, framed by length, in target order). The claim is a digest,
   not the map, so a root stays within `MAX_TOKEN_LEN` whatever the tree
   reaches. `TokenService::tree_ceiling(txn)` gives the map the digest names.
2. **The verifier is given the ceiling and checks it against the root.**
   `AttenuationContext::ceiling` is the map; a map whose digest is not the
   root's is refused (`CeilingMismatch`). A root with no `ceiling` claim
   cannot be attenuated (`NotAttenuable`), and a verifier that holds no
   ceiling refuses every block (`CeilingUnknown`, a `PolicyError`, so that
   a misconfigured verifier is not mistaken for a forged token). This fails
   closed: a root minted before this change, which names no ceiling, is
   served by the Token Service only.
3. **Each block is bounded as `exchange` bounds a child.** Its audience is
   one the ceiling names (`AudienceOutsideTree`, `InvalidTarget` at the
   gateway) and one the Registry grants the parent's audience
   (`AudienceGrants`, the offline copy of the Registry's caller→target
   grants; `AudienceNotGranted`). Its scope is within the ceiling at that
   audience, the grant, and what the lineage held there (`ScopeWidened`).
   Its scope is never compared with its parent's: the parent's is for
   another audience. The effective scope of a chain is the last block's, not
   an intersection across audiences. `attenuate` refuses what the verifier
   would, with the same bounds.

**Finding: a replay entry was spent before the presenter proved
possession.** `verify_attenuated` recorded the last block in the seen-set
before anyone checked that the presenter held the block's `cnf` key, or
that the token was addressed to the receiver. Bytes copied off the wire and
presented first by someone without the key, or to another audience, spent
the block, and the legitimate holder's call was then refused as a replay.

4. **The receiver says who it is and how possession is proven.**
   `verify_attenuated` takes a `Presentation`: the receiver's own audience
   and a `PossessionCheck` over the effective `cnf` (the mutual-TLS
   certificate thumbprint or the DPoP key the receiver verified). The
   effective audience must be the receiver's (`WrongAudience`), and the
   check must answer `Proven` (`PossessionNotProven`; `Unknown` is
   `PossessionUnavailable`, a dependency failure). Both are checked after
   every signature, chain, tree and expiry check and **before** the
   seen-set, which now records only a block that would otherwise be
   accepted. A refusal for any reason leaves no entry.

### Reasons

`CeilingMismatch`, `NotAttenuable`, `AudienceOutsideTree`,
`AudienceNotGranted`, `WrongAudience` and `PossessionNotProven` are
`InvalidToken` at the verifier; `CeilingUnknown` is `PolicyError`;
`PossessionUnavailable` is `DependencyUnavailable`. At the gateway,
`attenuate` refuses `NotAttenuable` and `AudienceNotGranted` as
`PolicyDenied`, `CeilingUnknown` as `PolicyError` and `AudienceOutsideTree`
as `InvalidTarget`.

### Consequences

- An attenuated token can reach no audience the tree does not reach and
  carry no more there than the Token Service would grant in an exchange,
  whichever gateway signs it.
- The verifier needs two more inputs, the tree's ceiling and the Registry's
  grants, besides those listed in `TOK1` and `TOK2`. Shipping them is part
  of the same wiring and is listed there; until it exists, nothing can be
  attenuated, which is the safe direction.
- The `ceiling` claim adds 77 bytes of JSON, about 100 bytes of the
  compact form, to every delegation token the service mints. Verifiers that
  do not attenuate ignore it.
- `TOK4` (sibling fan-out) is unchanged: possession is proven per
  presentation, and siblings are still not counted against each other.
