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
   - `verifies_approval`: the backend verifies the sender-bound token and, separately, the *approval*
     carried with the call, not one signature of it. `tatarus-approval::verify_assertion` verifies a
     single assertion; the quorum, the approvers' eligibility, the exclusions and the distinct-person
     rules live in `Ticket`, which the backend does not hold and must not take from the issuer. The
     backend therefore rebuilds the approval from what it is given: it recomputes `H` from the request
     it is about to execute, derives the rules the subject's operation requires from the Registry, and
     verifies that the assertions satisfy every one of them, with a stateless function the approval
     crate gains for the purpose (below), the one the Token Service and the Engine are also made to call.
     One valid assertion out of a two-person approval is refused, as is a signer the Registry does not
     hold as eligible for the rule. The backend checks the subject's `expires_at` against its own clock,
     because the digest only requires the value to be positive and the assertion verifier has no clock,
     and refuses an operation identifier it has already recorded. The assertions are what a Token
     Service cannot fabricate alone: it holds no approver's authenticator, and under this rule it cannot
     substitute one assertion for a quorum either.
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

4. **The call carries what the backend needs.** Under `highest`, the dispatched request carries in
   `_meta.tatarus.approval` the approval ticket's subject and, for each assertion, the raw assertion
   together with the `challenge_id` of its ceremony, beside the existing `expectedPreviewDigest`; the
   token carries `H` in its `approval` claim (issue #245). The identifier is required: the WebAuthn
   challenge is derived from `challenge_id` and `H`, so without it the backend cannot show that an
   assertion was signed over this `H` and not another. The backend receives nothing it has to take on
   trust from the Token Service: it recomputes `H` from the request it is about to execute, checks the
   claim, recomputes each challenge, verifies the signatures under keys the Registry's reviewers signed,
   and checks the rules and the expiry as Decision 3 states.

   What the backend cannot rebuild is the exclusion context the Token Service holds from the mint log
   and the linked delegation trees (`ExclusionContext::linked_subjects`, `linked_actor_chains`,
   `extra_excluded_people`). The backend verifies under the Registry's record and the live revocation
   feed where it has one; the linked-tree exclusions stay the Token Service's check and are recorded as
   residual risk of this record. A compromised Token Service can at most let an approver that a linked
   tree should have excluded count, never fewer approvers than the rule requires.

5. **Specification text changes with the record.** "Preview and change control" states the refusal
   under `highest` where today it states the warning. The compromise table's Token Service row states
   that under `highest` a compromised Token Service alone cannot cause an irreversible effect, and that
   on `standard` it remains "detected, not contained". `THR-126`'s verification names the backend-side
   check.

## What changes if accepted

- `tatarus-registry`: `RouteEntry::assurance_profile`, `BackendEntry::commit_authorization`, one
  validation rule, builders, tests with a signed fixture that fails and one that passes.
- `tatarus-approval`: a stateless verifier that takes a subject, the assertions with their challenge
  identifiers, `&Registry`, an `ExclusionContext` and `now`, rebuilds the rules the operation requires,
  and returns the verified approval or an error; `Ticket::redeem_at_mint` and `verify_for_engine` are
  made to call the same code so the three verifiers cannot drift.
- `tatarus-token-service` (`OAuthResourceServer`) or a new `tatarus-backend-auth` crate: the verifier a
  backend links, which calls that function and adds the clock check and the operation record.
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
