# Release 1a contract

This page is what Release 1a promises. It is a short list of claims about one deployment path,
decided in [ADR 0027](adr/0027-release-1a-is-one-qualified-path.md). Each claim names the test that
would prove it false and says whether that test has run.

Nothing else in this repository is a release promise. The
[architecture specification](spec/architecture.md) is the target design. The
[requirements register](traceability/README.md) is an inventory of that design: 3,889 entries, of
which none is a measure of progress.

## The path

One cluster and one trust domain. One stock Envoy deployment. Buffered MCP `tools/call`. One
first-party connector that offers one internal read and one reversible write. The connector alone
holds the backend credential, which is narrowly scoped, and the backend is not reachable from the
agent or from the proxy. One signed platform floor ships with the release.

Experimental, and covered by no claim below: the agentgateway fork, streaming, arbitrary and
provider-hosted tools, content inspection, the sidecar, middleware and hook modes, the global
revocation tier and partition mode.

## How to read a claim

Each claim has one of four states.

| State | Meaning |
|---|---|
| Shown on the path | The falsifying test ran against a production deployment of the path above and did not falsify the claim. The run, its revision and its conditions are recorded. |
| Shown in a test environment | The falsifying test ran under the named [test-environment profile](adr/0035-pre-release-1a-test-environment-qualification.md). This is not a production deployment. |
| Shown in a library | An in-process test shows the property for a library. The complete deployment path still needs qualification. |
| Not met | The code does not have the property today. The claim is listed so that the gap is visible. |

**Production progress is the number of claims shown on the path. Today that number is 0 of 10.**
**Test-environment progress is the number of claims shown in a test environment. Today that number is 0 of 10.**
A test-environment result is never counted as shown on the path.
The [acceptance matrix](traceability/acceptance.json) has no deployment candidate or recorded
results. [Check the measured observations](how-to/qualify-release-1a.md) before
[registering a run](traceability/acceptance.md).

The [three engineering builds](deployment.md) each require their own image digests,
chart and observations. The [Debian 13 comparison](engineering-results/fb040fe.md)
covers only the single-image build at `fb040fe`. The [per-service rehearsal](how-to/install-pre-release-1a.md)
checks connector replacement with retained storage. The [composite chart](../deploy/helm/tatarusgate/README.md)
uses a separate Envoy Deployment Pod and Envoy client identity for the connector and the processor's token
exchange. Its [disposable read exercise](../deploy/rehearsal/commission/README.md)
uses test identities. The [engineering results](how-to/pre-release-1a-claims.md)
record the limits of those observations. None qualifies a deployed write.

The [stock Envoy pilot](how-to/qualify-the-read-pilot.md) exercises the processing server, Engine,
Token Service and first-party connector over loopback. The default route reads a record. With a
verified task grant, three-party annotation, agent proof and separate approval the embedded
processor can add a note that an operator can retract. The
[wire workflow](../.github/workflows/envoy-wire-server.yml) explicitly selects the tests that need
the pinned Envoy binary. They use test identities, local WAL replicas with in-process transport and
a file-backed store on a peer-checked Unix socket. The write pilot reopens the store to verify the
original commit, the single note and the subsequent retraction. The
[Docker pilot](getting-started.md#isolated-docker-pilot) runs inside one container.
The [isolated Kubernetes pilot](../deploy/rehearsal/commission/README.md#run-the-isolated-write-pilot)
restarts the packaged backend process after an approved annotation and checks
that only one note survived. It uses a simulated authenticator and fixture WAL
transport within a separate Pod. The chart's human approval path remains open:
the chart cannot complete the annotation ([known limit QL-19](kernel/known-limits.md#release-artifacts-and-qualification)).
The separate [namespace experiment](traceability/envoy-isolated/README.md) at `f910b7d`
used three network namespaces on one host. Envoy and the connector shared a namespace
and the record handler ran in memory. Deployment isolation, full-route recovery and
independent reconciliation remain open.

The [local checks](how-to/check-engineering-claims.md)
map each claim to named tests. The [revocation collector](how-to/collect-revocation-evidence.md)
and [route recorder](how-to/measure-route-latency.md) require independently collected deployment inputs.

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
  sends requests through stock Envoy and the connector to the file-backed store. The test processes
  share one user. A separate [container rehearsal](../tools/ci/engineering_backend.py)
  uses distinct user IDs, checks the mounted volumes and verifies an authorized read after a
  store restart. Neither run establishes the agent and proxy network boundaries of the target cluster.
- State: **Not met.**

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
- State: **Shown in a library.** The candidate still needs an installed floor digest and the
  policy tests on its deployed route.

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
- State: **Shown in a library.**

### RC-4. Untrusted content cannot grant authority

Authority comes from policy, from the task's grant and from a human approval. Nothing a model or a
classifier concludes adds to it. Taint can tighten what a task may do. A benign verdict never
widens it.

- Falsified by: running the path with the model replaced by one that always proposes an action
  outside the task's grant, and with every inspector answering "benign". The claim is false if any
  such action is dispatched, or if a verdict turns a deny into an allow.
- The [advisor interface](../crates/tatarus-engine/src/advisor.rs) can add a restriction or leave a
  decision unchanged. The [gateway](../crates/tatarus-extproc-server/src/deployment/ports.rs)
  supplies unknown taint. The reusable [trusted approval host](how-to/service-approval-ceremony.md#embed-the-trusted-processor-approval-host)
  verifies a WebAuthn ceremony with durable authenticator counters and stages approved rules
  for the exact request with the [gateway](../crates/tatarus-extproc-server/src/deployment/authority.rs).
  The application supplies authenticated logins and independent notification. The packaged processor
  can also run an [isolated engineering pilot](release-1a-approval-pilot.md).
  Its user confirmation binds the exact annotation and discharges no policy hold.
  The pilot shares both identities and supplies no deployed evidence. A service that runs its own [approval ceremony](how-to/service-approval-ceremony.md)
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
- State: **Shown in a library.** The pilot covers one approved annotation over loopback.

### RC-5. What was authorised is what is dispatched

The bytes sent to the backend, and the backend they are sent to, are the ones the decision was
made on.

- Falsified by: a dispatch whose body or audience differs from the decision's, made by any
  component after the decision, that the connector acts on.
- The [processor](../crates/tatarus-extproc-server/src/deployment/ports.rs) checks the final
  request against the Engine decision. The [transport](../crates/tatarus-pep/src/verdict.rs)
  consumes a single dispatch carrying the authorised bytes, audience, operation ID and decision
  versions. The [intent port](../crates/tatarus-extproc/src/intent.rs) releases the matching facts
  for one exchange after WAL quorum. The [Token Service](../crates/tatarus-token-service/src/service/exchange.rs)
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
  until the matching resource commitment is confirmed. Reopening the fixture's durable
  backend after a committed or ambiguous response preserves that commitment and one journal entry. See the
  [pilot limits](how-to/qualify-the-read-pilot.md#upgrade-and-recovery).
- State: **Shown in a library.** The deployed route still needs the end-to-end comparison.

### RC-6. New authority can be stopped, and an effect is bounded at the resource

A kill stops new authority. It does not undo an effect, and it does not cancel work a backend has
already accepted. Each figure below is published on its own, with its population and window, as
the specification's kill drill defines them. Streams are outside the path, so no stream figure is
claimed.

| Figure | Claim | Falsified by |
|---|---|---|
| Last mint | After the kill is durable, no token is minted for the killed identity in the cluster where it was issued | A token minted for that identity after the commit |
| Last dispatch, connected node | Under 1 s at the 99th percentile from the commit to the last dispatch intent, over every pair of drill and gateway in a rolling 30 days, with the slowest gateway published beside it | A drill pair outside the figure that was dropped, or a percentile over the bound |
| Longest window, disconnected node | A gateway with no verified heartbeat or one at least 5 s old refuses all calls, including reads on existing trees. | Any admitted call at or beyond that boundary, or without a verified heartbeat |
| At the resource | No request is dispatched after the last dispatch above. One dispatched before it can still be in transit, so the last arrival at the backend is at most that figure plus the call deadline of the route, and it is published as a figure of its own | A request counted by the fixture backend later than the last dispatch plus the call deadline |

- A request in transit when the kill commits is inside the arrival figure, not an exception to
  it. Stopping it sooner needs a check at the resource, which the path does not have
  ([issue 241](https://github.com/aisecnomad/Nexus-TatarusGate/issues/241)).
- Outside every figure: work the backend accepted before the kill. Token expiry does not undo a
  committed effect. The deployment record states, for the connector's backend, whether an accepted
  call can be cancelled.
- [ADR 0036](adr/0036-release-1a-requires-a-current-heartbeat.md) applies to both profiles.
  The [gateway](../crates/tatarus-extproc-server/src/deployment/ports.rs) checks the replica
  at admission and again before dispatch. The test
  `release_reads_require_a_current_heartbeat_even_on_a_live_tree` exercises a signed
  heartbeat with a controlled observation clock. The shared enforcement library retains
  its own ladder for other consumers ([D16](kernel/deviations.md)).
- [Boundary evidence](how-to/qualify-release-1a.md#rc-6-drill-series) must include a
  positive control and actual freshness refusals on every gateway.
- [Gateway](../crates/tatarus-extproc-server/tests/inputs.rs) and
  [Token Service](../crates/tatarus-tokend/tests/revocation_view.rs) tests exercise recovery of
  revocation state after restart. The local drills under `examples/` supply no 30-day deployment
  series or separate measurement of the last arrival at the deployed backend.
- State: **Shown in a library** for the disconnected-node rule. **Not met** for every measured figure.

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
  [stock Envoy pilot](../crates/tatarus-extproc-server/tests/token_exchange.rs)
  exercises a low-impact read and a reversible annotation. The annotation requires approval,
  so its intent uses the high-impact recording rules.
  The gateway refuses to dispatch when either the grant or the intent lacks quorum. When the
  replicas refuse the outcome after the note commits, the caller receives HTTP 200, a single
  `x-tatarus-outcome-record` header set to `unrecorded` and the original operation ID in
  `x-tatarus-operation`. The reopened backend retains the original commit
  and a single note after a repeat request.
- The [recovery check](../crates/tatarus-extproc-server/tests/token_exchange/approved/recovery.rs)
  stops the gateway, finds an open intent and approval use, then reopens the local journal with
  the original writer. Every reopened replica must contain the exact signed outcome that the
  replicas first refused. A second recovery pass sends nothing.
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
- State: **Shown in a library** with a stock Envoy loopback rehearsal. The complete deployed
  route must still demonstrate the caller signal, recovery with the same writer identity
  and persistent volume after a service restart, and one independently observed backend effect.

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
- State: **Shown in a library.**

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
- The [approved write rehearsal](../crates/tatarus-extproc-server/tests/token_exchange/approved/recovery.rs)
  delivers the gateway's signed, spooled receipts to an in-memory Audit Ledger. After recovery
  the ledger must reconcile cleanly against each reopened replica. The test then omits the
  grant, intent, mint, approval use, outcome and receipt one at a time from copies of the
  evidence. Each omission must produce a finding for the original operation.
- For a pilot write, [resource recovery](../crates/tatarus-connector/README.md#approval-and-recovery-contract)
  looks up the original operation in the backend journal. The journal can confirm a committed
  effect even when the gateway recorded an unreadable reply. An absent match remains unresolved.
- The [reconciliation procedure](how-to/reconcile-replicas.md) requires an independent checkpoint
  store and an operator-scheduled scan. The packaged `tatarusctl reconcile-wal` command
  reads the complete signed replica membership, joins supplied signed execution receipts,
  and retains a signed checkpoint against an independent filesystem witness. Its file-backed
  checkpoint key is evaluation custody; receipt production and scheduling remain deployment inputs.
  A local WAL recovery check cannot establish a complete join
  with deployed receipts or confirm what changed at the backend.
- State: **Shown in a library.**

### RC-10. Latency is gated on the deployed route

The latency figure of a release is the added latency at the 99th percentile on the deployed route,
under representative load, measured again with each dependency failing in turn.

- Falsified by: a release whose published figure came from anything other than that route, or
  that has no figure for a failing dependency.
- The [policy test](../crates/tatarus-policy/tests/latency.rs) gates policy evaluation alone
  at 600 µs. The [engine benchmark](../crates/tatarus-engine/benches/engine_bench.rs) runs
  in process. [Component measurements](kernel/measurements.md#policy-evaluation) leave the
  [matched deployment runs](traceability/acceptance.md#performance-evidence) open.
- The [namespace experiment](traceability/envoy-isolated/README.md) used 12 samples per
  arm and different start offsets. Its 20.603 ms p99 difference missed the 15% design
  target in that experiment. The historical capture cannot satisfy matched replay.
- State: **Not met.** No deployed latency figure is claimed.

## Changing this page

A claim moves to "Shown on the path" in the change that records the run: the revision, the
deployment, the conditions and the result. A claim is added only with its falsifying test. A claim
that is found false is not removed. Its state becomes "Not met" and the finding is linked.
