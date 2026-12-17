# 0029. Under the highest-assurance profile, an irreversible effect is dispatched only to a backend that authorizes it for itself

Status: **Proposed.** Recorded from vote V12 on the
[coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) for issue
[#240](https://github.com/aisecnomad/Nexus-TatarusGate/issues/240). The one vote cast accepted it
as a proposed record. On 10 December 2026 the maintainer decided the three questions the first draft
left open, as recorded on the ledger in
[7592612327](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592612327)
and [7592653967](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592653967):
a route that declares no profile is `highest`, an additive write that cannot practically be undone is
irreversible under it, and a revocation check ordered with the backend's commit is a fourth required
commitment. Later the same day the maintainer decided the three questions the amended text left
open, as recorded in
[7593663308](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7593663308):
a route declared `standard` carries no irreversible tool and nothing bypasses that, the commitments
are proven again at every backend release and every scheduled review, and the migration window is
one release cycle. This text carries those decisions. The maintainer accepts or rejects the record;
its merge is not that acceptance. Builds on [0012](0012-human-approval.md) and depends on the approval
claim of issue
[#245](https://github.com/aisecnomad/Nexus-TatarusGate/issues/245) (the Token Service redeems the
ticket and the token carries `H`) and on the backend revocation check of issue
[#241](https://github.com/aisecnomad/Nexus-TatarusGate/issues/241)
([PR #261](https://github.com/aisecnomad/Nexus-TatarusGate/pull/261)).
Implementation status (2026-12-17): the Registry assurance profile, commit-authorization commitment, and fail-closed admission preflight are built (`crates/tatarus-registry/src/backend.rs`, `crates/tatarus-registry/src/assurance.rs`); backend-side commit verification in a deployed backend is not yet qualified. The record remains Proposed until the maintainer accepts it.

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
  (`crates/tatarus-registry/src/backend.rs`). The signing page does render the preview banner
  (`PreviewBanner` in `crates/tatarus-approval/src/display.rs`, including the
  unenforced-after-dispatch warning), and the declaration is now read at admission and approval
  redemption (for example `crates/tatarus-registry/src/assurance.rs` and
  `crates/tatarus-token-service/src/approvals.rs`). What remains missing is the backend-side
  commit check itself: the declaration is the gateway's record of a backend commitment, not proof
  the backend kept it. (Corrected 2026-12-17: an earlier draft said the signing-page note was not
  built and the declaration changed nothing at run time; both were false.)
- The Registry now carries the assurance-profile annotation this record proposed
  (`AssuranceProfile` in `crates/tatarus-registry/src/backend.rs`, defaulting to `highest`), and
  admission preflight enforces it (`crates/tatarus-registry/src/assurance.rs`).
- The threat model already states the property for the enforcement point: "A destructive tool needs a
  token that carries an approval, which the Token Service verifies for itself and the backend can
  check" (`THR-125`, `THR-126`). `THR-126` is the hook this record uses. No backend-side verifier exists
  in the repository: `OAuthResourceServer::verify_access_token` in `tatarus-token-service` has test
  callers only.

The question is a product one: does the platform support a backend that cannot check anything at
commit for irreversible operations, or not? The architecture leaves it implicit. This record makes it
explicit, and by the maintainer's decisions the answer is no: no route carries an irreversible tool to
such a backend, and a route that says nothing is held to the stronger profile.

## Decision

1. **An assurance profile is a property of a route, and `highest` is the default.** `RouteEntry`
   gains an optional member `assurance_profile` with the values `standard` and `highest`. A route
   that records none is `highest`, by the Registry's rule that a value not recorded reads as the most
   dangerous one. A route is `standard` only where a file the reviewers sign declares it, and a
   `standard` route carries no irreversible tool (Decision 3). No profile, declaration or accepted
   risk lets an irreversible tool through to a backend that does not keep the commitments of
   Decision 3. The first draft made `standard` the default so that no signed file would change, and a
   later draft kept `standard` open to irreversible tools with the risk accepted; the maintainer chose
   the default that fails closed, with every signed file migrated explicitly (Decision 7), and no
   bypass.

2. **An irreversible tool** is one of these, as the Registry records it:
   - its effect is `destructive` (an unrecorded effect is destructive, as today);
   - its action classes include `financial_transaction` (a tool with no recorded classes is in
     every high-impact class, as today);
   - its action classes include `external_sink`, because a later call cannot recall what a third
     party has already received, even when the tool is marked read-only;
   - its effect is `additive` and the reviewers have no current proof of practical reversal.

   For an internal additive write, the signed entry must name a distinct write tool of the same
   backend as its `undo_tool`. Reviewers must exercise the forward and undo calls and verify
   restoration of the affected state. They bind the report digest in `undo_evidence` to both tool
   pins, the attested backend image and the scheduled review (Decision 6). Missing or stale proof
   leaves the tool irreversible. An undo declaration never lowers the other classifications.

   The maintainer included irreversible additive writes in the decision. The
   classification decides what each profile carries: a route declared `standard` carries no
   irreversible tool, and a `highest` route carries one only to a backend that keeps the commitments
   of Decision 3.

3. **An irreversible tool is grantable only on a `highest` route, to a backend that keeps four
   commitments at its commit, each proven for the backend's current release and review.**
   `BackendEntry` gains an optional member `commit_authorization` with three required booleans, each
   stating what the reviewers verified about the backend, the digest of the report that proves them,
   and the release and review period the proof is for (Decision 6); the fourth commitment is the
   member issue #241 adds:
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
   - `records_operation_and_approval`: in the transaction that commits the effect, the backend
     records the operation identifier and consumes the approval digest `H` under independent
     uniqueness constraints. The subject signs a ticket nonce and omits the operation identifier.
     Reusing either value must cause no second effect, including across replicas and concurrent
     requests. An exact retry can return the recorded result. A different pairing is refused.
     An aborted transaction leaves neither record committed.
   - The revocation check ordered with the commit: `BackendEntry::revocation_check` recorded as
     `ordered_with_commit` ([PR #261](https://github.com/aisecnomad/Nexus-TatarusGate/pull/261)).
     The backend refuses to commit a call whose identity was revoked before the commit, whatever the
     gateway saw when it dispatched, so a kill reaches work the backend accepted and has not yet done.
     One member records it, and this record adds no second one. PR #261 reports a missing ordered
     check as a lint, for a tool whose effect may not outlive a kill; under `highest` it is part of
     the validation rule below, because a declaration and a lint alone do not stop a commit.
   - `conformance_report`: the SHA-256 digest of the report that shows the backend passing the cases
     of Decision 6. The reviewers read the report before they record the commitments.
   - `image_digest` and `review_due_at`: the backend release the report was run against and the
     review period it was made for. They must equal the backend entry's own `image_digest` and its
     review's `review_due_at` (Decision 6), so a backend entry that records neither cannot carry an
     irreversible tool. The signed backend must also supply `image_repository` for a
     digest-pinned SPIRE registration. Before dispatch, verify the peer identity issued for the
     reviewed repository and digest. Refuse missing or mismatched workload evidence.

   Validation of the Registry file (`crates/tatarus-registry/src/rules.rs`) refuses a file in which an
   agent's grant reaches an irreversible tool through a route declared `standard`, or through a route
   whose profile is `highest` (declared or by default) to a backend that lacks any of the four:
   `commit_authorization` with all three booleans true and its release and review equal to the
   entry's, and `revocation_check` ordered with the commit. The error is a `ValidationError`, not a
   lint: from the second step of Decision 7, such a file is neither signed nor loaded. A backend that
   cannot keep the commitments stays supported for every other tool, on every profile; its
   irreversible tools are granted on no route.

4. **The call carries what the backend needs.** Under `highest`, the dispatched request carries in
   `_meta.tatarus.approval` the approval ticket's subject and, for each assertion, the raw assertion
   together with the `challenge_id` of its ceremony, beside the existing `expectedPreviewDigest`; the
   sender-bound token carries the operation identifier and `H` in its operation binding and
   `approval` claim respectively (issue #245). The backend takes the operation identifier from the
   verified binding and consumes the independently recomputed `H` as in Decision 3. The identifier is required: the WebAuthn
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
   under `highest` where today it states the warning, and that a route declared `standard` carries no
   irreversible tool. The compromise table's Token Service row states that a compromised Token Service
   alone cannot cause an irreversible effect on any route: a `highest` route, the default, carries one
   only to a backend that verifies the approval for itself, and a `standard` route carries none.
   "Measuring the kill" states that a kill reaches an irreversible call up to the backend's commit.
   `THR-126`'s verification names the backend-side check.

6. **A commitment is proven, not declared.** The reviewers record the four commitments only after
   the backend has refused each of these calls, and they record the report's digest in
   `conformance_report`:
   - for `verifies_approval`: one valid assertion of a two-person approval; an assertion by a signer
     the Registry does not hold as eligible for the rule; a subject past its `expires_at`; an `H` that
     is not the digest of the request to be executed; an operation identifier the backend has already
     recorded;
   - for `checks_version`: a commit whose `expectedPreviewDigest` no longer matches the resource;
   - for `records_operation_and_approval`, retry the same operation, then present the same
     approval under a fresh operation identifier and a fresh approval under the first identifier.
     Race the calls across replicas and retry after a lost response. Require exactly one effect
     and one committed pair. Also prove a rollback permits the original pair to retry;
   - for release identity, refuse a missing repository, a different running image, a stale
     review and a peer without the digest-pinned identity;
   - for reversal, verify the forward and undo report and treat an absent report, a changed
     tool pin, a different image or an expired review as irreversible;
   - for the ordered revocation check: a call whose caller is revoked after the gateway dispatched it
     and before the backend commits.

   The cases join the conformance suite (`conformance/`), so a backend's author runs the calls the
   reviewers will run.

   The proof is made again at every release of the backend and at every scheduled review, by the
   maintainer's decision. `commit_authorization` records the `image_digest` the report was run
   against and the `review_due_at` of the review it was made for, and validation requires both to
   equal the backend entry's current values. A new release, or a review renewed under `MED-025`,
   therefore lapses the commitments in the same signed file that records the change, and the
   backend's irreversible tools are refused until the reviewers record a passing report for the new
   release or review period. Validation compares signed values. Admission also checks the current
   time against `review_due_at` and refuses expired proof.

7. **The migration fails closed, in two steps.** The Registry loader runs every validation rule
   (`Registry::load`, step 5). If the rule were an error in the same release that changes the default,
   an unmigrated file would be refused at load, and a gateway would stop serving its reads along with
   its irreversible writes. The maintainer's decision denies the irreversible writes, so the rule
   arrives in two steps:
   - **First step.** A route that declares no profile reads as `highest`. The Engine and every
     enforcement point refuse an irreversible tool on a `highest` route at a backend that lacks any of
     the four commitments, before a credential is minted for the call. Irreversible writes are denied
     from this release on, and every other call continues. The Registry lint names each grant the
     rule will refuse, with its route, its tool and the missing commitment, so the reviewers get the
     migration list from the files they sign.
   - **Second step.** One release cycle after the first, as the maintainer decided, the rule becomes
     a `ValidationError`, and a file that still carries a refused grant is neither signed nor loaded.

   Between the two steps the reviewers migrate each listed grant explicitly in a signed file. They
   record the backend's four commitments on a passing report for its current release and review, or
   remove the grant. Declaring the route `standard` is not a migration for an irreversible tool: such
   a route carries none. Nothing is migrated by default.

## What changes if accepted

- `tatarus-registry`: `RouteEntry::assurance_profile` (unrecorded reads as `highest`; `standard`
  carries no irreversible tool), `BackendEntry::commit_authorization` (three booleans, the report
  digest, and the `image_digest` and `review_due_at` the proof is for), `ToolEntry::undo_tool` and
  `undo_evidence` (Decision 2), the validation rule over the four commitments with PR #261's
  `revocation_check` and the release and review match, the migration lint of Decision 7's first step,
  builders, and for each commitment, and for a lapsed release and a lapsed review, a signed fixture
  that fails and one that passes.
- `tatarus-approval`: a stateless verifier that takes a subject, the assertions with their challenge
  identifiers, `&Registry`, an `ExclusionContext` and `now`, rebuilds the rules the operation requires,
  and returns the verified approval or an error; `Ticket::redeem_at_mint` and `verify_for_engine` are
  made to call the same code so the three verifiers cannot drift.
- `tatarus-token-service` (`OAuthResourceServer`) or a new `tatarus-backend-auth` crate: the verifier a
  backend links, which calls that function and adds the clock check and the operation record, and the
  revocation check a backend makes inside its commit.
- `tatarus-engine` and the enforcement points: from Decision 7's first step, refuse a dispatch of an
  irreversible tool on a route declared `standard`, and on a `highest` route to a backend that lacks
  any of the four commitments for its current release and review (defence in depth behind validation
  once the second step lands), and attach the approval evidence to the call.
- `conformance/`: the backend cases of Decision 6, and decision vectors for the refusal.
- `docs/spec/architecture.md` at the three places above, and `THR-126` evidence.
- Every Registry file in the repository's tests reads as `highest` once the default changes. Each one
  that grants an irreversible tool at a backend without the four commitments (now including every
  `external_sink` write and every additive tool with no undo tool) is migrated in the first step. A
  test about something else either grants only reversible tools or gives its backend fixture
  commitments for its release and review, and the fixtures for this record carry the commitments.

## Consequences

- The threat model's weakest row is bounded on every route, for the operations where it matters, by a
  check the attacker in that row cannot pass. This is the only item of the vote that changes what a
  compromised Token Service can do.
- The cost falls on backend authors: a verifier library to link, a Registry lookup for approver keys,
  an atomic write that records the operation, a revocation check ordered with the commit, and the
  conformance cases run again for every release and every review. It also falls on every deployment:
  each signed Registry is migrated, a backend release or a review renewal is not complete for its
  irreversible tools until a passing report is recorded, and until then those tools are refused.
- There is no weaker property to ask for. A route either carries no irreversible tool or carries
  them to backends that keep the commitments, and the Registry shows which.
- Some backends of additive writes to third parties cannot keep the commitments: a backend that sends
  an e-mail cannot record the operation atomically with the recipient's copy. Their tools are granted
  on no route, so the platform offers no effect that it can neither undo nor contain. A deployment
  that needs such a tool needs a backend that keeps the commitments for it: for example, one that
  commits each send to its own outbox under the operation identifier, after the checks of Decision 3,
  and sends only what it committed.

## Decided

The maintainer decided the first draft's three open questions on 10 December 2026, as recorded on
the ledger in
[7592612327](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592612327)
and [7592653967](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592653967):

1. A route that declares no profile is `highest`, not `standard`. Signed files are migrated
   explicitly, and irreversible writes are denied until the backend's commit-time approval,
   approved-version and atomic operation and approval checks are proven (Decisions 1, 6 and 7).
2. Under `highest`, an additive write whose real-world effect cannot practically be undone is
   irreversible (Decision 2).
3. Under `highest`, such an effect needs a revocation check ordered with the backend's commit, a
   fourth required commitment. Issue #241's declaration and lint alone do not satisfy it
   (Decision 3).

The maintainer decided the amended text's three open questions the same day, as recorded in
[7593663308](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7593663308):

4. A route declared `standard` carries no irreversible tool. There is no accepted-risk bypass
   (Decisions 1, 2 and 3).
5. A backend's four commitments are proven again at every backend release and every scheduled
   review (Decision 6).
6. The window between the two migration steps is one release cycle; after it, a missing commitment
   is a Registry validation error (Decision 7).

No question is open.
