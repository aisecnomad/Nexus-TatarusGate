# 0021. One node key writes an operation's intent and first outcome

Status: Accepted. It refines [0010](0010-write-ahead-log.md): the contradiction
rule there says a replica refuses a second, different statement for one
subject, and this record adds who may write the first outcome. It follows
finding 5 of the independent review of the kernel
([PR 20](https://github.com/aisecnomad/Nexus-TatarusGate/pull/20)).

## Context

A replica keeps one first outcome for each operation and refuses a different
second one as a contradiction (0010). The first outcome is whichever reaches
the replica first, from any workload that has the grant to write outcomes.

The Engine runs as several pods of one deployment. They share one workload
identity (`spiffe://…/ns/gateway/sa/engine`), and each pod has an audit key of
its own, certified for its own pod. A replica checks that the key's certificate
names the caller and the pod, and that the statement's `node` is the key's
subject. All pods of the deployment pass those checks for each other's
operations.

So a compromised pod B that learns the ID of an operation that pod A is
dispatching can write `not_sent` for it before A writes `committed` or
`unknown`. Every replica then refuses A's outcome, and reconciliation has an
outcome for the operation and reports nothing. `not_sent` tells the caller that
it may retry, which a committed high-impact action must never be told. The
architecture says a compromised node's window "does not extend to other nodes'
receipts, and it does not include high-impact receipts".

## Decision

A replica holds the intent of an operation and its first outcome signed by one
node key. Whichever of the two arrives second under another key is refused
(`StoreError::OtherWriter`, with the reason `PolicyDenied`, as for a
contradiction), and the refusal is counted with the conflicts.

- **Both orders.** If an outcome of another key is stored first, the intent is
  refused. The call is then not dispatched: no intent is durable on a quorum, so
  nothing runs. The other order would leave the action to run and its outcome
  blocked.
- **Keys, not identities.** The pods of a deployment share a workload identity,
  so the comparison is on the key that signed. The claim of a statement holds
  its signer, so the rule needs no state of its own and is rebuilt with the
  claims when the log is opened.
- **A resolution is not bound.** An outcome with `resolved_by` closes an earlier
  `unknown` through a re-send, a status call or a person, and the node that
  dispatched the call may be gone by then (architecture, "Resolving an unknown
  outcome"). It has its own statement key, as before.
- **Reconciliation reports what a replica could not refuse.** A replica that
  never received the intent accepts an outcome of any key. `reconcile` carries
  the signer of every statement and reports `OutcomeFromAnotherKey` for a first
  outcome that no intent of its operation shares a key with. Two intents that
  conflict are their own finding, and an outcome of either's key is not a second
  one.

## Consequences

- **Cost: the key has to outlive the call.** A node that rotates its audit key
  between the intent and the outcome cannot record the outcome. The operation
  stays open and is reported as an intent without an outcome after its deadline,
  which a person resolves. A writer finishes an operation under the key that
  wrote its intent, while that key is valid. Known limit W13.
- **Cost: nobody else writes a first outcome.** The Audit Ledger closing an
  intent as `unknown` (`FindingKind::close_as`) cannot do it as a first outcome
  under its own key. Nothing in this repository writes such a closure, and the
  Audit Ledger service is not built (deviation D7). A design that has it write
  into the WAL has to use a statement that is not a first outcome. Inferred
  from the rule, not run.
- **Residual: the replicas that never got the intent.** A replica that lacks
  the intent can hold the forged outcome and then refuse the true one. The true
  outcome still reaches the replicas that hold the intent, which are a quorum,
  because the intent was durable on a quorum before the call ran. The replicas
  differ until something repairs them (known limit W9), and `reconcile` reports
  the forged outcome.
- **Residual: a resolution is first writer wins.** The same attack through a
  false resolution is not closed. Known limit W12.
- **Structural fix, not done.** The outcome names the intent it closes only by
  operation ID. Putting the digest of the intent in `DispatchOutcome`, and
  binding the outcome's signer to the intent's, would make the rule a property
  of the statement and not of what a replica has been sent. It changes the
  statement and so the specification.

## Alternatives considered

- **Compare `node`, the workload identity.** Rejected: all pods of a
  deployment have the same one, so the forged outcome in the context passes.
- **Compare the certified pod UID.** It survives a key rotation inside one pod.
  Rejected for now: the pod UID is in the certificate chain stored with each
  entry and not in the envelope, and the index that holds the claims is rebuilt
  from the log without verifying chains. A reader of the entry could do it. See
  W13.
- **Hold only the outcome to the intent.** Rejected: an attacker who writes an
  outcome before any intent exists, on every replica, leaves the intent
  accepted and its outcome blocked. Refusing the intent turns that into a call
  that is not dispatched.
- **Report only.** Rejected: the true outcome would stay blocked on every
  replica that took the forged one first, and the caller would have been told
  `not_sent`.

## Not verified

The rule is shown by tests of the store, of reconciliation and of the replica
server over mutual TLS, with two pod-bound keys of one workload. It was not run
against a real key rotation, because the Engine that rotates keys is not built.
