# 0030. A task is authorized by a signed grant from a trusted issuer, and a model's proposal is checked against it

Status: **Proposed.** Recorded from vote V13 on the
[coordination ledger](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1) for issue
[#238](https://github.com/aisecnomad/Nexus-TatarusGate/issues/238). The one vote cast accepted it
as a proposed record on one condition, met under Decision 2: the record names who issues a grant and
from what input. The maintainer accepts or rejects it, and its merge is not that acceptance. Builds on
[0007](0007-typed-grants.md), [0008](0008-policy-evaluation.md), [0010](0010-write-ahead-log.md) and
[0012](0012-human-approval.md). Nothing in this record is built.

## Context

The guarantee table names three sources of authority: "Policy, the task's grant and a human approval
are the only sources of authority" (`docs/spec/architecture.md`, as [0027](0027-release-1a-is-one-qualified-path.md)
reworded it). Two of the three exist in code. The task's grant does not:

- The task scope is one boolean. `DecisionInput.context.record_in_task_scope`
  (`crates/tatarus-policy/src/input.rs`) says whether the record a call names is in the task's scope.
  The Engine copies it from its request (`crates/tatarus-engine/src/engine.rs`,
  `req.record_in_task_scope`): the enforcement point asserts it, and the Engine, the policy and the
  receipt take it on that word. It carries no recipient, no amount, no deadline and no bound a
  proposal could be checked against.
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
     grant does not verify. The Registry's reviewers decide which workflows are trusted and which fields
     they may read.
   - **A human approval**, through [0012](0012-human-approval.md): a `tatarus-approval` ticket whose
     subject is the grant itself, so the approvers' WebAuthn assertions are the signature and `H` of the
     grant is what they signed. This is how a grant is created when no trusted workflow exists, and it
     is the only issuer Release 1a has.

   Never an issuer: the agent, the model, the Engine on its own, the enforcement point, or any value
   that passed through a data zone. A grant whose issuer the Registry does not hold, whose signature
   does not verify, whose `txn` is not the tree's or whose deadline has passed is no grant: the task
   has none, and under Decision 4 every call that carries an argument a clause could bound is held.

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
   may grant it. A benign inspection verdict, a trusted zone or a classifier can never widen the grant,
   as the guarantee table already says.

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

## What changes if accepted

- `tatarus-core`: `TaskGrant`, `GrantClause`, their canonical form and signature verification.
- `tatarus-registry`: `may_issue_task_grants` on agent or edge entries, with its backends and the
  record fields each may bind from; the lint on an empty grant and on each `unbounded` clause.
- `tatarus-wal`: the `TaskGrant` statement kind and its reader.
- `tatarus-approval`: a ticket subject that is a grant.
- `tatarus-policy`: the context members, the schema, the floor rule and its text; `tatarus-pap`'s
  floor proofs for the new rule.
- `tatarus-engine` and the enforcement points: verify the grant, derive `record_in_task_scope`, attach
  the grant's digest to the receipt.
- The conformance suite and the Python reference: vectors in which an argument inside the grant is
  permitted and one outside it is held, whatever the zone and the verdict say.

## Consequences

- The confusable-destination attack is caught where it belongs: a recipient the user did not name is
  outside the grant, and no amount of trusted provenance makes it inside. The check is deterministic
  and runs outside the model.
- The cost is a grant per task. Where no trusted workflow exists, that is one approval at the start
  of a task instead of one per call, and the record expects that to be the common case at first.
- A grant that is too wide is a grant that protects nothing, and the lint says so; a deployer who
  writes `one_of` every customer has chosen that.

## Open questions for the maintainer

1. Which workloads count as trusted workflows in the first deployment that has any, and who reviews
   their inputs: the record leaves it to the Registry's reviewers, and Release 1a has none.
2. Whether a clause may bound by data zone as well as by value (an argument must come from Zone 1):
   this record says no, because zones prove provenance and not intent, and intent is what a grant
   records.
3. Whether a grant may be renewed by the same issuer without a new ceremony when its deadline passes
   mid-task. This record says a renewal is a new grant.
4. Whether the Registry should name, per writing tool, the arguments every grant that names the tool
   must bound (the counterparty, the amount, the record), so that a clause which bounds the amount of a
   refund and leaves its destination open is refused at issue rather than relied on. This record leaves
   an argument no clause names to the standing grants and to policy, and asks, because the alternative
   is a Registry member on every tool.
