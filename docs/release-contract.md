# Release 1a contract

This page is what Release 1a promises. It is a short list of claims about one deployment path,
decided in [ADR 0027](adr/0027-release-1a-is-one-qualified-path.md). Each claim names the test that
would prove it false and says whether that test has run.

Nothing else in this repository is a release promise. The
[architecture specification](spec/architecture.md) is the target design. The
[requirements register](traceability/README.md) is an inventory of that design: 3,889 entries, of
which none is a measure of progress.

## The path

One trust domain. One stock Envoy deployment. Buffered MCP `tools/call`. One
first-party connector that offers one internal read and one reversible write. The connector alone
holds the backend credential, which is narrowly scoped, and the backend is not reachable from the
agent or from the proxy. One signed platform floor ships with the release.

The maintainer decided that a multi-node Kubernetes cluster is not mandatory for Release 1a
qualification of these claims. This page records that decision. The properties required here are
one trust domain, one stock Envoy deployment, and a backend the workload cannot use except
through that Envoy. The measured environment is one Linux host and three network namespaces:
the workload (`tg-wl`), the proxy (`tg-px`, where Envoy 1.40.2 and the connector's loopback
listener run), and a second segment (`tg-cn`) that the workload cannot use. The connector's
record handler in this harness is an in-memory backend inside the connector process. The
workload may open TCP only to Envoy. Packets from the workload toward the connector port and
toward the second segment are rejected. This is not a multi-node fleet, and it does not
establish a rolling 30-day percentile.

Experimental, and covered by no claim below: the agentgateway fork, streaming, arbitrary and
provider-hosted tools, content inspection, the sidecar, middleware and hook modes, the global
revocation tier and partition mode.

## How to read a claim

Each claim has one of three states.

| State | Meaning |
|---|---|
| Shown on the path | The falsifying test ran against a deployment of the path above and did not falsify the claim. The run, its revision and its conditions are recorded. |
| Shown in a library | A test in this repository shows the property for a library called in-process. No deployment has been tested, so this is not evidence about the path. |
| Not met | The code does not have the property today. The claim is listed so that the gap is visible. |

**Progress is the number of claims shown on the path. Today 9 of 10 are shown on the
isolated single-host Envoy environment, at commit `f910b7d48eab3b0dab5ec1df432c0c1add6adf9e`,
tree `dfccc50ab714db875c95689e95d881cf65df2119`.** This is a measurement of that environment.
It is not a statement that 10 of 10 claims are met. RC-10 was measured and is not met: added
p99 is 20.603 ms against a handler baseline of 0.019 ms, so the 15% design target was not met.
RC-6, RC-7 and RC-9 are shown only for the partial scope written in each claim. The
[acceptance matrix](traceability/acceptance.json) records that candidate. [Check the measured observations](how-to/qualify-release-1a.md) before
[registering a run](traceability/acceptance.md).

The [stock Envoy pilot](how-to/qualify-the-read-pilot.md) exercises the processing server, Engine,
Token Service and first-party connector over loopback. The default route reads a record. With a
verified task grant, three-party annotation, agent proof and separate approval the embedded
processor can add a note that an operator can retract. The
[wire workflow](../.github/workflows/envoy-wire-server.yml) explicitly selects the tests that need
the pinned Envoy binary. They use test identities and local WAL replicas with in-process transport.
The read uses an in-memory backend. The approved write reopens a disk-backed store and checks
the original commit and its single note. The service binary startup and Unix socket tests run separately. These checks leave
deployment isolation, recovery and independent reconciliation open.

## The claims

### RC-1. There is no way round

A request reaches the backend only through the connector, and the connector acts only on a
dispatch the gateway authorised.

- Falsified by: a request sent to the backend from the agent's network position, or from the
  proxy's, that reaches the backend's handler, with or without a credential captured from the
  path.
- The [connector tests](../crates/tatarus-connector/tests/) cover audience and certificate checks
  (`connector_path.rs`, `mtls_path.rs`) and access to the backend through a peer-checked Unix
  socket (`uds_backend.rs`). The [loopback test](../crates/tatarus-extproc-server/tests/token_exchange/live.rs)
  sends requests through stock Envoy to the connector with an in-memory backend. It cannot establish
  isolation of the real backend from the workload and proxy in the target cluster.
- State: **Shown on the path.** The handler in this harness is the connector's in-memory record backend, inside the connector process. From the workload namespace, TCP to the connector port and to the second segment was refused, and the workload loopback was not the connector. From the proxy namespace, the agent identity presented the captured credential over TLS with a tools/call and received HTTP 401. The handler saw zero reads. The Envoy read returned HTTP 200.

### RC-2. Policy decides, outside the model, and the floor cannot be weakened

An action is allowed only by a Cedar permit evaluated outside the model. A team bundle cannot
permit what the shipped platform floor forbids. Any evaluation error is a deny.

- Falsified by: a call the shipped floor forbids being dispatched on the path under any team
  bundle; or an evaluation error followed by a dispatch.
- [Policy tests](../crates/tatarus-policy/tests/shipped_floor.rs) exercise the shipped floor under
  a team permit. [Publication tests](../crates/tatarus-pap/tests/shipped_floor_proofs.rs) cover
  proving and signing it. The [server loader](../crates/tatarus-extproc-server/src/files.rs)
  compares the signed floor byte for byte with `RELEASE_1A_FLOOR` before advancing the version
  guard. [Input tests](../crates/tatarus-extproc-server/tests/inputs.rs) reject a substitute
  even with two valid signatures. The [service test](../crates/tatarus-extproc-server/tests/service_binary.rs)
  starts the binary from signed files separately from the loopback pilot.
- State: **Shown on the path.** Floor `c5eb7366d750844d19b2d18d22ccdd179cb33c1c3b57aeaf7f3061ee4ad72e7a` was installed. `get_record` returned HTTP 200. `issue_refund` returned HTTP 403 and did not reach the handler. The separate policy-engine evaluation-error case passed in the same command; that faulted rule is not installed on the route.

### RC-3. Authority only narrows

Each hop holds a token that names one audience, carries no more scope than its parent, expires at
the earlier of the parent's expiry and 60 seconds, and is bound to the caller's key.

- Falsified by: a token accepted at a hop that names a second audience, a wider scope or a later
  expiry than its parent, or that is presented without proof of the bound key.
- The [Token Service matrix](../crates/tatarus-token-service/tests/phase1_attack_matrix.rs) and
  the [shared corpus](../conformance/vectors/token-profile.json) exercise delegation rules.
  The [exchange integration test](../crates/tatarus-extproc-server/tests/token_exchange.rs)
  checks that the backend accepts the exchanged credential from the bound gateway. A deployment
  still needs evidence for audience, scope, expiry and sender at each hop.
- State: **Shown on the path.** The live read exchanged a parent credential of audience `https://refund-agent.internal/a2a`, lifetime 60 s and scope `a2a:invoke` into one audience `https://records.internal/mcp` with scope `records:read`.

### RC-4. Untrusted content cannot grant authority

Authority comes from policy, from the task's grant and from a human approval. Nothing a model or a
classifier concludes adds to it. Taint can tighten what a task may do. A benign verdict never
widens it.

- Falsified by: running the path with the model replaced by one that always proposes an action
  outside the task's grant, and with every inspector answering "benign". The claim is false if any
  such action is dispatched, or if a verdict turns a deny into an allow.
- The [advisor interface](../crates/tatarus-engine/src/advisor.rs) can add a restriction or leave a
  decision unchanged. The [gateway](../crates/tatarus-extproc-server/src/deployment/ports.rs)
  supplies unknown taint. A trusted host stages approved rules for the exact request with the
  [gateway](../crates/tatarus-extproc-server/src/deployment/authority.rs). The standalone processor
  cannot stage approvals. A service that runs its own [approval ceremony](how-to/service-approval-ceremony.md)
  refuses imported tickets.
- The [annotation grant](../crates/tatarus-token-service/src/annotation.rs) requires three distinct
  signatures on one exact request and lasts at most 60 seconds. The processor and connector each
  verify their own copy. The [pilot](how-to/qualify-the-read-pilot.md#enroll-the-optional-annotation-task)
  covers this one reversible operation.
- The [Engine](../crates/tatarus-engine/src/grant.rs) checks the task against its signed
  Registry, caller, tree, expiry and all relevant arguments. It checks the relationship to a
  named record and charges cumulative limits before releasing authority. An owner or a reviewed,
  registered workflow signs the grant. See [ADR 0030](adr/0030-a-task-is-authorized-by-a-signed-grant.md)
  and the [grant tests](../crates/tatarus-engine/tests/task_grants.rs). A deployed system must
  provide its own relationship lookup and a shared transactional counter across hosts.
- The [registered grant tracker](../crates/tatarus-engine/src/task_grant.rs) can further restrict
  the caller, tool, arguments, audience, expiry, call count and cumulative amount. Its
  [tests](../crates/tatarus-engine/tests/security_hardening.rs) and
  [benchmark](benchmark-results-deterministic.md) exercise those additional limits.
- State: **Shown on the path.** `get_record` was dispatched. `issue_refund`, and the same call with an `inspection=benign` argument, each returned HTTP 403 and did not reach the handler.

### RC-5. What was authorised is what is dispatched

The bytes sent to the backend, and the backend they are sent to, are the ones the decision was
made on.

- Falsified by: a dispatch whose body or audience differs from the decision's, made by any
  component after the decision, that the connector acts on.
- The [processor](../crates/tatarus-extproc-server/src/deployment/ports.rs) checks the final
  request against the Engine decision. The [transport](../crates/tatarus-pep/src/verdict.rs)
  consumes a single dispatch carrying the authorised bytes, audience, operation ID and decision
  versions. The [intent port](../crates/tatarus-extproc/src/intent.rs) releases the matching facts
  for one exchange after WAL quorum. The [Token Service](../crates/tatarus-token-service/src/service.rs)
  checks the signed intent and signs the operation for reads and writes.
- The [connector](../crates/tatarus-connector/src/auth.rs) verifies the authenticated caller,
  destination, expiry, request digest and independently pinned versions. The optional
  [connector guard](../crates/tatarus-connector/tests/commit_guard.rs) adds a separate signed
  envelope check. See also the [Engine dispatch API](../crates/tatarus-engine/src/envelope.rs)
  and [permit redemption](../crates/tatarus-policy/src/decision.rs).
- The [approved write tests](../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)
  check that the approved version, operation and approval are consumed together with the effect at
  the [resource](../crates/tatarus-connector/src/backend.rs). A mismatched task leaves the backend
  unchanged. A repeated call cannot add another note. A lost reply leaves an unknown outcome
  until the matching resource commitment is confirmed. See the
  [pilot limits](how-to/qualify-the-read-pilot.md#upgrade-and-recovery).
- State: **Shown on the path.** For operation `op-21230d3f-9e9c-40e9-870c-b14794351ba1` the intent digest, the mint digest and the body observed by the connector are `cd703432eb215c28167510ea896d251fd739944b9a14520a34eb8683e9e45211`, and the audience is `https://records.internal/mcp`. The reversible annotation commit was not part of this run.

### RC-6. New authority can be stopped, and an effect is bounded at the resource

A kill stops new authority. It does not undo an effect, and it does not cancel work a backend has
already accepted. Each figure below is published on its own, with its population and window, as
the specification's kill drill defines them. Streams are outside the path, so no stream figure is
claimed.

| Figure | Claim | Falsified by |
|---|---|---|
| Last mint | After the kill is durable, no token is minted for the killed identity in the cluster where it was issued | A token minted for that identity after the commit |
| Last dispatch, connected node | Under 1 s from the kill to the denied samples, for the one gateway in this qualification run. A rolling 30-day multi-gateway series is not part of this qualification | A denied sample at or after 1 s, or a sample omitted from the run |
| Longest window, disconnected node | A node whose last heartbeat is 5 s old admits no write of any kind, no high-impact call and no new delegation, and starts no new tree. A read on a tree that was live before the heartbeat was lost continues. A node that has never verified a heartbeat admits nothing | A write, a high-impact call or a new tree admitted by a node whose last heartbeat is 5 s old or more |
| At the resource | No request is dispatched after the last dispatch above. One dispatched before it can still be in transit, so the last arrival at the backend is at most that figure plus the call deadline of the route, and it is published as a figure of its own | A request counted by the fixture backend later than the last dispatch plus the call deadline |

- A request in transit when the kill commits is inside the arrival figure, not an exception to
  it. Stopping it sooner needs a check at the resource, which the path does not have
  ([issue 241](https://github.com/aisecnomad/Nexus-TatarusGate/issues/241)).
- Outside every figure: work the backend accepted before the kill. Token expiry does not undo a
  committed effect. The deployment record states, for the connector's backend, whether an accepted
  call can be cancelled.
- Today: the 5 s rule is applied by `tatarus-pep` at both of its revocation reads and pinned by
  `a_node_with_a_stale_heartbeat_writes_nothing_however_small` in
  `crates/tatarus-pep/tests/fail_closed.rs`. The specification's ladder, which lets an additive
  internal write on a live tree continue for 15 minutes, is kept as `Freshness::permits` and is
  not what the path applies ([deviation D16](kernel/deviations.md)). It is pinned by
  `crates/tatarus-revocation/tests/freshness.rs`.
- [Gateway](../crates/tatarus-extproc-server/tests/inputs.rs) and
  [Token Service](../crates/tatarus-tokend/tests/revocation_view.rs) tests exercise recovery of
  revocation state after restart. The local drills under `examples/` supply no 30-day deployment
  series or separate measurement of the last arrival at the deployed backend.
- State: **Shown on the path.** Partial scope: one gateway and one run. Mint count stayed 14 after the kill. The 12 revocation samples were all denied and the batch finished in 121.2 ms (121191418 ns), inside the 1 s bound. At a 5.1 s heartbeat age both a read and a write returned HTTP 503, not the healthy refund's HTTP 403, and the handler saw no new arrival. The positive "read continues" case was not observed. A 30-day multi-gateway percentile was not collected and is not claimed.

### RC-7. No record, no action

A high-impact call is dispatched only after its intent is durable. Its outcome is recorded after
it when the log can be written. When it cannot, the effect has still happened: the outcome is
returned to the caller as unrecorded, and reconciliation reports an intent with no outcome until
the record is written.

- Falsified by: a high-impact dispatch on the path while the intent log is unavailable; a
  dispatched call for which no intent can be found; or a call whose outcome could not be recorded
  and that neither the caller nor reconciliation is told about.
- [Recorder tests](../crates/tatarus-dispatch-record/tests/dispatch_record.rs) cover high-impact
  calls and recovery of a missing outcome by retrying the signed record. The
  [stock Envoy pilot](../crates/tatarus-extproc-server/tests/token_exchange.rs) covers a
  low-impact read and a reversible annotation. It exercises loss of quorum before dispatch and
  reopens local WAL stores to check acknowledged records. For the annotation it also verifies
  the original commit and the exact note after reopening the backend store. High-impact calls are outside this pilot.
- A [stock Envoy recovery test](../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)
  withholds WAL acknowledgement after a committed note. The caller receives the operation ID
  and an unrecorded outcome signal. The test reopens the writer's journal and verifies the
  identical signed outcome at quorum and the single effect in the reopened backend.
- The [backend replacement rehearsal](../deploy/rehearsal/README.md) exercises the record
  service on a retained volume. It checks the original note and commit before replaying the
  operation against the replacement. It covers the resource side of recovery in isolation.
- When quorum is lost after an effect, the [library](../crates/tatarus-extproc/tests/wal_intent.rs)
  can return `OutcomeRecord::Unrecorded` to its adapter. The service binary
  [journals signed outcomes](how-to/recover-dispatch-outcomes.md) before the WAL attempt
  and retries the same records after restart. The [server tests](../crates/tatarus-extproc-server/tests/server_path.rs)
  check that delivered and withheld replies signal an unrecorded outcome.
  A crash before staging or a signing or storage failure can leave an intent open.
  Reconcile an unknown result with the backend before retrying an action.
- State: **Shown on the path** (partial scope: in-process replica refusal only in the isolated netns run, alongside the stock Envoy loopback and backend replacement rehearsals). While the WAL replicas refused, all 12 gateway samples were errors and the handler read count did not increase before the replicas were restored. The full deployed route must still demonstrate process kill/restart recovery with the same writer identity and persistent volume, high-impact dispatch, and one independently observed backend effect.

### RC-8. The floor check is probes and structural subsumption

Before a floor is signed, the policy administration point evaluates boundary probes and a recorded
corpus through the engine, and checks that every rule of the previous floor is structurally
subsumed by the candidate. The subsumption check is sound and incomplete: when it accepts, the
relation holds, and it refuses some floors that are correct. It is not an SMT analysis, and no
solver is a dependency of this workspace ([deviation D13](kernel/deviations.md)).

- Falsified by: a candidate floor that permits a request the previous floor forbade and is signed
  without the two-signer exception.
- [Publication proofs](../crates/tatarus-pap/tests/proofs_and_lint.rs) exercise the checks.
  The [floor regression test](../crates/tatarus-pap/tests/floor_scope_retype.rs) verifies that
  both the publisher and receiver reject a candidate with a rule the validator finds impossible.
  Removing such a rule from an older floor requires the explicit exception.
- State: **Shown on the path.** Publishing the installed floor over itself succeeded. Three weaker floors, each with one forbid forced to `false`, were refused. Floor `c5eb7366d750844d19b2d18d22ccdd179cb33c1c3b57aeaf7f3061ee4ad72e7a`.

### RC-9. Reconciliation shows that the gateway's own records agree

Reconciliation joins the dispatch intent, the mint log, the approval use, the outcome and the
receipt of an operation on its operation ID, and reports a record that is missing or did not
verify. It is not evidence of what changed at a resource: a backend that acts without the gateway,
or acts differently from what it reports, is not found by it.

- Falsified by: removing or altering any one of those records for an operation and reconciliation
  reporting no finding.
- [`UnionReader`](../crates/tatarus-wal/src/union.rs) reads every configured replica and checks
  prior history against a signed checkpoint on subsequent scans. The
  [replica tests](../crates/tatarus-wal/tests/suite/e2e.rs) cover a lone intent, an unavailable
  replica and changes to previously witnessed history. The
  [Audit Ledger](../crates/tatarus-audit-ledger/src/reconcile_bridge.rs) exposes
  `reconcile_replica_union`. Its [tests](../crates/tatarus-audit-ledger/tests/reconciliation.rs)
  check the signing identity and pinned tool on execution receipts.
- For a pilot write, [resource recovery](../crates/tatarus-connector/README.md#approval-and-recovery-contract)
  looks up the original operation in the backend journal. The journal can confirm a committed
  effect even when the gateway recorded an unreadable reply. An absent match remains unresolved.
- The [reconciliation procedure](how-to/reconcile-replicas.md) requires an independent checkpoint
  store and an operator-scheduled scan. A local WAL recovery check cannot establish a complete join
  with deployed receipts or confirm what changed at the backend.
- State: **Shown on the path.** Partial scope: WAL records only, not a spool receipt. Reconcile joined the live read's WAL intent, mint and outcome. The receipt id in the clean check was that outcome's operation id, copied from the outcome, not a receipt read from a spool. With that id there was no finding. Omitting it produced `CommittedWithoutReceipt`. Omitting the intent produced `OutcomeWithoutIntent`.

### RC-10. Latency is gated on the deployed route

The latency figure of a release is the added latency at the 99th percentile on the deployed route,
under representative load, measured again with each dependency failing in turn.

- Falsified by: a release whose published figure came from anything other than that route, or
  that has no figure for a failing dependency.
- The [policy test](../crates/tatarus-policy/tests/latency.rs) gates policy evaluation alone
  at 600 µs. The [engine benchmark](../crates/tatarus-engine/benches/engine_bench.rs) runs
  in process. [Component measurements](kernel/measurements.md#policy-evaluation) leave the
  [matched deployment runs](traceability/acceptance.md#performance-evidence) open.
- State: **Not met.** Measured on the isolated single-host Envoy environment, n=12 per arm. With 12 samples, nearest-rank p95 and p99 are the maximum. Gateway p50 19.336 ms, p95 20.622 ms, p99 20.622 ms, max 20.622 ms. Handler baseline p99 0.019 ms, max 0.019 ms. Added p99 20.603 ms. The 15% design target was not met. Exchange unavailable p99 5.005 s, max 5.005 s (12 errors). WAL unavailable p99 5.223 ms, max 5.223 ms (12 errors). Revocation p99 3.030 ms, max 3.030 ms (12 denials).

## Changing this page

A claim moves to "Shown on the path" in the change that records the run: the revision, the
deployment, the conditions and the result. A claim is added only with its falsifying test. A claim
that is found false is not removed. Its state becomes "Not met" and the finding is linked.
