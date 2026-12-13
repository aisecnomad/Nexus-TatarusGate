# 0030. A task is authorized by a signed grant from a trusted issuer, and a model's proposal is checked against it

Status: **Proposed.** Recorded from vote V13 on the
[coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) for issue
[#238](https://github.com/aisecnomad/Nexus-TatarusGate/issues/238). The one vote cast accepted it
as a proposed record on one condition, met under Decision 2: the record names who issues a grant and
from what input. On 10 December 2026 the maintainer decided who may issue one, as recorded on the
ledger in
[7592612327](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592612327):
explicitly registered, signed workflow identities or the owner's approval, each workflow and its input
provenance independently reviewed before registration, and never the agent or the model, which can
neither issue a grant nor widen one. This text carries that decision. The maintainer accepts or rejects
the record, and its merge is not that acceptance. Builds on
[0007](0007-typed-grants.md), [0008](0008-policy-evaluation.md), [0010](0010-write-ahead-log.md) and
[0012](0012-human-approval.md). The implementation described below does not change this
record's proposed status.

## Context before implementation

The guarantee table names three sources of authority: "Policy, the task's grant and a human approval
are the only sources of authority" (`docs/spec/architecture.md`, as [0027](0027-release-1a-is-one-qualified-path.md)
reworded it). Before this change, two of the three existed in code.

- The task scope was one boolean. `DecisionInput.context.record_in_task_scope`
  (`crates/tatarus-policy/src/input.rs`) says whether the record a call names is in the task's scope.
  The Engine copied it from its request (`crates/tatarus-engine/src/engine.rs`,
  `req.record_in_task_scope`). The enforcement point asserted it, and the Engine, the policy and the
  receipt took it on that word. The boolean carried no recipient, amount or deadline.
- `tatarus-relationship` holds the only `TaskScope` type (`src/types.rs`, a monotonically narrowing
  scope) and no crate in the workspace depends on it.
- Data zones (`crates/tatarus-inspection/src/zones.rs`) prove where a value appeared. They cannot say
  why the model chose it or whether the user asked for it. So a recipient copied out of a trusted
  document into a payment passes every zone check and every classifier, and policy, which says what
  the agent *may* do, has nothing that says what the user *asked for this time*.

That is the confusable-destination attack of the issue, and the specification already promises the
primitive that stops it. This record says what the grant is, who may issue one, and what checks it.

## Decision

1. **A `TaskGrant` is a signed statement in `tatarus-core`.** It names the tree (`txn`), the issuer,
   the time of issue, a deadline, a nonce, and a list of clauses. A clause names a backend and one of
   its tools, or an action class, and bounds one argument: `equals` one canonical value, `one_of` a
   list, or `max_minor_units` with a cumulative window for an amount. The backend is part of the name
   because tool names are local to a backend (`Registry::tool` takes both), and a clause that named a
   tool alone would match the same name at every backend the agent can reach. A clause may instead be
   `unbounded`, naming a backend and tool or a class the issuer leaves unrestricted on purpose; it exists
   so that the unrestricted case is written down, and the Registry lint warns on each. Arguments are
   compared in their RFC 8785 canonical form, the form `H` already uses. A grant with no clause is valid
   and grants nothing: under Decision 4 a task under it is held at its first write, as a task with no
   grant is, and the lint warns on it.

2. **Who issues a grant, and from what.** Authority must come from outside the model, so the issuer is
   one of exactly two:
   - **A trusted workflow**, which is a workload with its own identity and signing key, registered in
     the Registry with a `may_issue_task_grants` grant that names the backends its clauses may name and,
     for each, the record fields its clause values may come from. Its inputs are structured records a
     person or a system of record produced: a ticket, a form, an API call made with a human principal's
     token. A record is not trusted as a whole: a ticket has fields a customer typed and fields a model
     filled, and a workflow that re-signed those would launder them into a grant. The workflow binds a
     clause value only from a field the Registry names for it, and only when the record system's own
     provenance shows a person or the system of record set it; a value from any other field, from free
     text or from a model-filled field is not an input, and a task whose bounds exist nowhere else takes
     the human path below. Its grants are signed under its key, which the Registry binds to its SPIFFE
     identity; a grant whose clause names a backend outside the workflow's `may_issue_task_grants`
     grant does not verify. A workflow is registered only after an independent review of the workflow
     and of the provenance of every field it may bind from: people who neither wrote nor operate it read
     its code and trace each field to the person or system of record that sets it. The
     `may_issue_task_grants` grant carries the digest of that review's record and names the workflow's
     authors, and `Registry::load` refuses a file that registers a workflow when one of the reviewers
     who signed the file is among them. A workflow registered any other way issues nothing.
   - **The task's owner**, through [0012](0012-human-approval.md): a `tatarus-approval` ticket whose
     subject is the grant itself and whose one required approver is the owner, the user the delegation
     tree acts for, or, for a tree that acts for no user, the named human owner the Registry holds for
     the agent. The owner's WebAuthn assertion is the signature, and `H` of the grant is what they
     signed. This is a rule of its own, not a group approval: 0012 excludes the tree's user and the
     owners of its agents from group approvals (`APR-091`, and `APR-092` for linked trees) so that
     nobody approves their own high-impact call, while a grant records what the owner asked for, which
     only the owner can say. No one else's approval issues a
     grant. This is how a grant is created when no registered workflow exists, and it is the only issuer
     Release 1a has.

   Never an issuer, and never able to widen a grant: the agent, the model, the Engine on its own, the
   enforcement point, or any value that passed through a data zone. The agent may propose a grant to its
   owner, and the proposal carries no authority: the approval page shows every clause, marks each value
   the model proposed, and the grant exists only once the owner's assertion signs its `H`. A grant
   changes only by a new grant from one of the two issuers. A grant whose issuer the Registry does not
   hold, whose signature does not verify, whose `txn` is not the tree's or whose deadline has passed is
   no grant: the task has none, and under Decision 4 every call that carries an argument a clause could
   bound is held.

3. **A grant is recorded before it is used.** The Receipt WAL gains a `TaskGrant` statement kind
   ([0010](0010-write-ahead-log.md)), written with the grant's signature before the first dispatch
   intent under it. Reconciliation shows the grant each dispatch ran under, and a dispatch intent under
   a tree with no recorded grant is visible as such.

4. **The platform floor checks every proposal against the grant.** The Engine verifies the grant and
   puts its clauses into `DecisionInput.context` under a new `DIGEST_FORMAT` name
   (`crates/tatarus-policy/src/input.rs`); the Cedar schema exposes them. A floor rule, which team
   policy cannot weaken ([0008](0008-policy-evaluation.md)), **holds for approval** a call in any of
   four cases: its argument falls outside a clause that names its backend and tool or its class; it
   is a writing call (the Registry's effect for the tool is not read-only) to a tool or class the grant
   names in no clause and no `unbounded` clause covers; it is a writing call to a tool that operates on
   records (one the Engine runs the record-level check for today) and no clause of the grant bounds the
   record identifier for that tool or class; or it is a writing call made with no grant. The third case
   is its own case because a clause on another argument of the same tool does not stand in for it: an
   amount-only grant on `issue_refund` names the tool, so the second case is silent, and bounds no
   record, so the first case is silent too, yet a refund against any order the standing grants allow is
   the confusable-record attack this record exists to stop. A grant that means to leave the record open
   says so with an `unbounded` clause on the record identifier, and the lint warns on it. The second case is what makes the grant a grant: a grant that bounds `issue_refund` says nothing
   about `transfer`, and a task that was asked for a refund did not ask for a transfer, so a call the
   grant does not name is outside it, not beside it. A read needs no grant, because a grant records what
   the task may change. Held, not denied: an argument outside the grant is new authority, and a person
   may approve it. An approval of the held call, under the rules 0012 applies to that call, releases
   that one call and leaves the grant as it was; a wider grant is a new grant from one of the two
   issuers of Decision 2. A benign inspection verdict, a trusted zone or a classifier can never widen the
   grant, as the guarantee table already says.

   `record_in_task_scope` keeps both halves of its meaning. Today the Engine computes it as the user's
   relationship to the record *and* the record's membership of the task's narrowing record set
   (`docs/policy-guide.md`, "Record-Level Checks"). Under this record the record set becomes a `one_of`
   clause on the record identifier, so it is signed and recorded like every other bound, and the
   relationship check stays where it is, in the Engine against the relationship store. The value is the
   conjunction: a grant that names the record does not waive a relationship the user does not have, and
   a relationship does not admit a record the grant does not name. When the grant has no record clause
   for the tool, the membership half is `false`, not absent: `record_in_task_scope` is `false`, the
   conjunction cannot be satisfied by the relationship alone, and the call is held under the third case
   above. The only way a record-bearing write is permitted is a grant that names the record and a user
   who is related to it.

5. **A grant narrows, as every grant does.** It is a per-task grant inside the standing typed grants of
   [0007](0007-typed-grants.md): a clause can only bound what policy and the agent's Registry grants
   already allow, never add to them. The approval that mints a grant is held to the same.

## Implementation and deployment

The first implementation uses these boundaries while the remaining design questions are open.

- `tatarus-core` defines the signed subject and proof. `tatarus-approval` verifies either the
  owner's dedicated WebAuthn ceremony or two signatures covering the same workflow grant.
  The second signature comes from the system of record. The signed Registry lists each
  workflow separately from agents and maps the source field and origin to an exact backend,
  tool and argument. Workflows cannot issue class-wide or unrestricted clauses. The owner
  ceremony exposes sanitized proposed clauses to the signing client.
- `Deployment::install_task_grant` accepts a verified grant out of band. The gateway selects it
  from the authenticated tree and actor. An empty store after restart supplies no grants.
  The Engine checks the subject, actor, tree, Registry digest and validity interval again.
  It also checks the agent's standing backend scope in the signed Registry.
- Every supplied write argument needs a matching clause. The owner may explicitly leave a
  named argument unrestricted. For a record-bearing write, declare `record_argument` on the
  tool and configure `DecisionEngine::with_record_check`. An internal-record write with no
  declared record argument is refused. A missing or negative relationship never permits a
  record write, even on the approved retry.
- `DecisionEngine::with_grant_counter` configures the atomic debit store. `GrantJournal`
  serves a single host with a shared protected directory. The journal locks per grant,
  checks all matching rolling windows and syncs one append before release. Unsent or
  unanswered authorizations stay charged. Retain each journal through its grant deadline.
  Multiple hosts require one transactional counter shared across all of them. A missing or
  unavailable counter holds an amount-bounded proposal for fresh authority.
- The signed floor, Cedar schema, PAP proofs and versioned permit digest cover the new
  facts. The gateway records the signed grant in the Receipt WAL for each covered operation
  before the dispatch intent. See [the policy guide](../policy-guide.md) for the context
  fields and [the shared refund vectors](../../conformance/vectors/task-grants.json) for
  the cases checked by Rust, TypeScript and the Python reference.

## Consequences

- The confusable-destination attack is caught where it belongs: a recipient the user did not name is
  outside the grant, and no amount of trusted provenance makes it inside. The check is deterministic
  and runs outside the model.
- The cost is a grant per task. Where no trusted workflow exists, that is one approval at the start
  of a task instead of one per call, and the record expects that to be the common case at first.
- A grant that is too wide is a grant that protects nothing, and the lint says so; a deployer who
  writes `one_of` every customer has chosen that.
- A registered workflow is as trustworthy as its review. The review's digest and the workflow's
  authors are in the signed Registry, so an auditor can see who vouched for each issuer and that none
  of them vouched for their own work.

## Decided

The maintainer decided the first draft's first open question on 10 December 2026, as recorded on the
ledger in
[7592612327](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592612327):
bounded task grants are issued by explicitly registered, signed workflow identities or by the owner's
approval; each workflow and its input provenance are reviewed independently before registration; and
the agent and the model can neither issue a grant nor widen one (Decisions 2 and 4).

## Open questions for the maintainer

1. Whether a clause may bound by data zone as well as by value (an argument must come from Zone 1):
   this record says no, because zones prove provenance and not intent, and intent is what a grant
   records.
2. Whether a grant may be renewed by the same issuer without a new ceremony when its deadline passes
   mid-task. This record says a renewal is a new grant.
3. Whether the Registry should name, per writing tool, the arguments every grant that names the tool
   must bound (the counterparty, the amount, the record), so that a clause which bounds the amount of a
   refund and leaves its destination open is refused at issue. Pending a decision, the Engine holds
   any write with an argument the signed grant leaves unnamed.
