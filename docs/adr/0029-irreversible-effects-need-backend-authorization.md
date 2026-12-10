# 0029. Under the highest-assurance profile, an irreversible effect is dispatched only to a backend that authorizes it for itself

Status: **Proposed.** Recorded from vote V12 on the
[coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) for issue
[#240](https://github.com/aisecnomad/Nexus-TatarusGate/issues/240). The one vote cast accepted it
as a proposed record; the maintainer accepts or rejects it, and its merge is not that acceptance.
Builds on [0012](0012-human-approval.md) and depends on the approval claim of issue
[#245](https://github.com/aisecnomad/Nexus-TatarusGate/issues/245) (the Token Service redeems the
ticket and the token carries `H`). Nothing in this record is built.

## Context

The architecture's compromise table says that a compromised Token Service "is not contained at all,
only detected" (`docs/spec/architecture.md`, "Two failures at once"). Detection is mint-log
reconciliation after the fact. For a payment or a deletion, after the fact is too late: nothing in the
design today stops a Token Service that mints a token on its own from causing an irreversible effect at
a backend that trusts the token.

The design already reaches toward a commit-time check, and stops short of requiring it:

- "Preview and change control" asks the backend to commit with optimistic concurrency against
  `expectedPreviewDigest`, and then permits the alternative: "Each tool's entry records whether its
  backend enforces that header at commit. Where it does not, the signing page says that a change made
  after dispatch is not caught." A warning on a signing page, not a refusal.
- `ToolEntry::backend_enforces_preview_digest` is a mandatory member of the Registry
  (`crates/tatarus-registry/src/backend.rs`) and is read by no code outside that file. The signing-page
  note is not built either, so the declaration changes nothing at run time.
- The Registry has no assurance-profile annotation. The nearest value is the `high_assurance` flag the
  Token Service derives for an exchange from the tree and the operation binding
  (`crates/tatarus-token-service/src/service.rs`), which governs proof of possession, not what a
  backend checks.
- The threat model already states the property for the enforcement point: "A destructive tool needs a
  token that carries an approval, which the Token Service verifies for itself and the backend can
  check" (`THR-125`, `THR-126`). `THR-126` is the hook this record uses. No backend-side verifier exists
  in the repository: `OAuthResourceServer::verify_access_token` in `tatarus-token-service` has test
  callers only.

The question is a product one: does the platform support a backend that cannot check anything at
commit for irreversible operations, or not? The architecture leaves it implicit. This record makes it
explicit for one profile and leaves the default alone.

## Decision

1. **An assurance profile is a property of a route.** `RouteEntry` gains an optional member
   `assurance_profile` with the values `standard` and `highest`. A route that records none is
   `standard`. This is the one place the Registry's "not recorded reads as the most dangerous value"
   rule is not followed, deliberately: the profile is a tenant's choice of how much it demands of its
   backends, not a reading of a tool's risk, and reading every undeclared route as `highest` would make
   every signed file in existence invalid at once. The maintainer may decide otherwise; the choice is
   recorded here so that it is a choice.

2. **An irreversible tool** is one whose effect is `destructive` or whose action classes include
   `financial_transaction`, as the Registry records them (an unrecorded effect is destructive, as
   today). An additive write is not irreversible for this record.

3. **Under `highest`, an irreversible tool is grantable only at a backend that authorizes the commit
   for itself.** `BackendEntry` gains an optional member `commit_authorization` with three required
   booleans, each stating what the reviewers verified about the backend:
   - `verifies_approval`: the backend verifies the sender-bound token and, separately, the approvers'
     WebAuthn assertions carried with the call, under the approver public keys in the Registry, using
     the same `tatarus-approval` function every other component uses, and refuses a call whose
     recomputed `H` is not the `approval` claim of the token or whose assertions do not verify. The
     assertions are what a Token Service cannot fabricate alone: it holds no approver's authenticator.
   - `checks_version`: the backend commits with optimistic concurrency against the approved resource
     version (`expectedPreviewDigest`) and fails the write when it no longer matches.
   - `records_operation`: the backend records the operation identifier atomically with the effect,
     so a second call under the same operation is a no-op and reconciliation can match effect to
     intent.

   Validation of the Registry file (`crates/tatarus-registry/src/rules.rs`) refuses a file in which an
   agent's grant reaches an irreversible tool of a backend that lacks `commit_authorization` with all
   three true, through any route whose profile is `highest`. The error is a `ValidationError`, not a
   lint: such a file is not signed. A backend that cannot do this stays supported for every other tool,
   on every profile, and for its irreversible tools on `standard` routes.

4. **The call carries what the backend needs.** Under `highest`, the dispatched request carries the
   approval ticket's subject and assertions in `_meta.tatarus.approval` beside the existing
   `expectedPreviewDigest`, and the token carries `H` in its `approval` claim (issue #245). The backend
   receives nothing it has to take on trust from the Token Service: it recomputes `H` from the request
   it is about to execute, checks the claim, and verifies the signatures under keys the Registry's
   reviewers signed.

5. **Specification text changes with the record.** "Preview and change control" states the refusal
   under `highest` where today it states the warning. The compromise table's Token Service row states
   that under `highest` a compromised Token Service alone cannot cause an irreversible effect, and that
   on `standard` it remains "detected, not contained". `THR-126`'s verification names the backend-side
   check.

## What changes if accepted

- `tatarus-registry`: `RouteEntry::assurance_profile`, `BackendEntry::commit_authorization`, one
  validation rule, builders, tests with a signed fixture that fails and one that passes.
- `tatarus-token-service` (`OAuthResourceServer`) or a new `tatarus-backend-auth` crate: the verifier a
  backend links, with the approval check from `tatarus-approval`.
- `tatarus-engine` and the enforcement points: refuse a dispatch of an irreversible tool on a `highest`
  route whose Registry entry does not carry the authorization (defence in depth behind validation), and
  attach the approval evidence to the call.
- `docs/spec/architecture.md` at the two places above; `THR-126` evidence; the conformance suite's
  decision vectors for the refusal.
- Every Registry file in the repository's tests that grants an irreversible tool at a backend without
  the authorization, through a `highest` route, fails validation and is updated. Today no file declares
  a route `highest`, so the first such file is written with the rule.

## Consequences

- The threat model's weakest row is bounded for the operations where it matters, by a check the
  attacker in that row cannot pass. This is the only item of the vote that changes what a compromised
  Token Service can do.
- The cost falls on backend authors: a verifier library to link, a Registry lookup for approver keys,
  and an atomic write that records the operation. A backend that will not pay it keeps its irreversible
  tools off `highest` routes.
- The platform gives up nothing on `standard` routes. Deployers who want the stronger property have to
  ask for it, route by route, and the Registry shows where it is in force.

## Open questions for the maintainer

1. Is the default of an undeclared route `standard` (this record) or `highest` (the house rule, at the
   cost of every existing file)?
2. Does an additive write that cannot be undone in practice (sending an email, posting a message to a
   third party) count as irreversible? This record says no and relies on the `external_sink` class and
   taint for those; the maintainer may widen the definition.
3. Does the ordered revocation check of issue
   [#241](https://github.com/aisecnomad/Nexus-TatarusGate/issues/241) (`revocation_check:
   ordered_with_commit`) become a fourth required boolean under `highest`? This record keeps them
   separate: one is about authorization, the other about a kill.
