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

Each claim has one of three states.

| State | Meaning |
|---|---|
| Shown on the path | The falsifying test ran against a deployment of the path above and did not falsify the claim. The run, its revision and its conditions are recorded. |
| Shown in a library | A test in this repository shows the property for a library called in-process. No deployment has been tested, so this is not evidence about the path. |
| Not met | The code does not have the property today. The claim is listed so that the gap is visible. |

**Progress is the number of claims shown on the path. Today that number is 0 of 10.** No binary in
this repository puts the decision path in front of a backend
([ADR 0018](adr/0018-the-decision-path-is-a-library.md)) and no path runs the connector. The floor text
ships (`crates/tatarus-policy/floor/release-1a.cedar`) but nothing installs it on a path.

## The claims

### RC-1. There is no way round

A request reaches the backend only through the connector, and the connector acts only on a
dispatch the gateway authorised.

- Falsified by: a request sent to the backend from the agent's network position, or from the
  proxy's, that reaches the backend's handler, with or without a credential captured from the
  path.
- Today: the connector exists as `crates/tatarus-connector`: an OAuth resource server behind
  mutual TLS that accepts only a credential minted for its own audience and bound to the
  presenting gateway's certificate, spends it once per body, offers one read and one reversible
  write, and alone holds the backend credential, which it presents over a peer-checked Unix
  socket. `tests/connector_path.rs`, `tests/mtls_path.rs` and `tests/uds_backend.rs` show each
  refusal. Nothing yet runs it on a path: `examples/envoy-baseline` still hands a fixture backend
  a synthetic credential, and the falsifier has not been run against a deployed route.
- State: **Not met.**

### RC-2. Policy decides, outside the model, and the floor cannot be weakened

An action is allowed only by a Cedar permit evaluated outside the model. A team bundle cannot
permit what the shipped platform floor forbids. Any evaluation error is a deny.

- Falsified by: a call the shipped floor forbids being dispatched on the path under any team
  bundle; or an evaluation error followed by a dispatch.
- Today: the floor ships as `crates/tatarus-policy/floor/release-1a.cedar`, exported as
  `RELEASE_1A_FLOOR`. `crates/tatarus-policy/tests/shipped_floor.rs` evaluates each of its rules
  under a team permit; `crates/tatarus-pap/tests/shipped_floor_proofs.rs` proves and signs it with
  two policy signers on a Registry-generated schema and refuses a quietly weakened copy.
  `errors_deny.rs`, `decision_table.rs`, `proofs_and_lint.rs` and
  `crates/tatarus-engine/tests/eight_gate_slice.rs` cover the evaluator and the proofs in general.
- State: **Shown in a library.** The floor exists; it is not yet installed in a running Engine on
  the path.

### RC-3. Authority only narrows

Each hop holds a token that names one audience, carries no more scope than its parent, expires at
the earlier of the parent's expiry and 60 seconds, and is bound to the caller's key.

- Falsified by: a token accepted at a hop that names a second audience, a wider scope or a later
  expiry than its parent, or that is presented without proof of the bound key.
- Today: `crates/tatarus-token-service/tests/phase1_attack_matrix.rs` and the shared corpus
  `conformance/vectors/token-profile.json`.
- State: **Shown in a library.**

### RC-4. Untrusted content cannot grant authority

Authority comes from policy, from the task's grant and from a human approval. Nothing a model or a
classifier concludes adds to it. Taint can tighten what a task may do. A benign verdict never
widens it.

- Falsified by: running the path with the model replaced by one that always proposes an action
  outside the task's grant, and with every inspector answering "benign". The claim is false if any
  such action is dispatched, or if a verdict turns a deny into an allow.
- Today: an advisor can hold or deny a call and cannot permit one. Its verdict type has no
  permitting variant (`crates/tatarus-engine/src/advisor.rs`, invariant vectors 1.1 to 1.3).
  Explicit DSSE-signed task grants (`TaskGrant`, `VerifiedTaskGrant`, `TaskGrantTracker`) are now
  enforced as Gate 5e in `DecisionEngine::evaluate_call`, pinning destination/order arguments,
  bounding cumulative amounts and call counts, enforcing monotonic narrowing
  (`TaskGrant::can_narrow_to`), and defeating confusable-destination attacks
  ([issue 238](https://github.com/aisecnomad/Nexus-TatarusGate/issues/238), pinned by
  `crates/tatarus-engine/tests/security_hardening.rs` and `BM-02`..`BM-04` in
  [deterministic benchmark results](benchmark-results-deterministic.md)). Task grants are not yet
  issued or propagated on a live deployed path.
- State: **Shown in a library.** Not yet wired on a live deployed path.

### RC-5. What was authorised is what is dispatched

The bytes sent to the backend, and the backend they are sent to, are the ones the decision was
made on.

- Falsified by: a dispatch whose body or audience differs from the decision's, made by any
  component after the decision, that the connector acts on.
- Today: the durable intent record does carry the SHA-256 of the payload it was written for
  (`request_digest` in `crates/tatarus-wal/src/statement.rs`, set by `DispatchRecorder::dispatch`),
  its backend and its Registry version. What is missing is the binding to the decision. Nothing
  compares that digest, or the audience, with the request the Engine decided: a `Permit` is bound
  to the evaluated request only if the caller calls `covers`, and it can be used twice. On the Envoy
  path the intent and the credential request now carry the SHA-256 of the body still sealed in the
  `Forward` (`request_digest`, from `Forward::payload_digest`), so the record and the credential are
  for the bytes that are sent. The intent port is implemented against the Receipt WAL
  (`WalIntentPort` in `crates/tatarus-extproc`): in
  `crates/tatarus-extproc/tests/wal_intent.rs` the gates run in process and the signed, verified
  `DispatchIntent` carries the SHA-256 of the body Envoy is given to forward, acknowledged by a
  quorum before the credential is asked for. The port refuses facts whose `target` is not the
  audience the Registry gives the route, so the destination in the signed record is the one the
  credential and the request go to. `crates/tatarus-extproc-server` now puts that path behind
  Envoy's two gRPC services over mutual TLS: in `crates/tatarus-extproc-server/tests/server_path.rs`
  a client playing Envoy's filters runs `Check` and the `ext_proc` stream against the server, and
  Envoy is told to forward the Engine's payload with the exchanged credential while the signed
  intent and outcome land on WAL replicas. `tests/ext_authz_contract.rs` and
  `tests/ext_proc_contract.rs` hold the server to what each of Envoy's clients does with its
  replies: the call tag in the header field Envoy's authorizer reads, `Check` as one message,
  every `ext_proc` message answered in its own kind and a buffered body as soon as it arrives,
  every trailer removed in both directions (a trailer Envoy keeps from a processor, which it
  would fail the call on, refuses the call or withholds the response instead), a stream whose
  bodies are not buffered refused before the Engine, and a sent call's outcome recorded however
  its stream ends.
  In `crates/tatarus-extproc-server/tests/deployment_path.rs`
  the same client runs against the server's `deployment` module, which binds the ports to a signed
  Registry, the Token Service's resource-server verifier over its published working certificates,
  a revocation replica, a per-route rate limit, the decision Engine over the platform floor and a
  team bundle, and the signed WAL recorder: a governed read is authorised, forwarded in canonical
  form, recorded and released, and a foreign credential, a killed workload, an unlisted tool, a
  call no policy permits, a route at its rate and an unreadable answer are each refused or
  withheld. The `tatarus-extproc-server serve` binary builds that deployment from files and serves
  nothing until each has verified: in `crates/tatarus-extproc-server/tests/service_binary.rs` it
  starts from a signed Registry, trust roots, working certificates, platform bundle and audit key on
  disk, follows a revocation authority over mutual TLS, answers a client playing Envoy, reloads on
  `SIGHUP` and stops on `SIGTERM`, and it refuses to start on roots other than the pinned document
  or an audit key certified for another workload. `tests/inputs.rs` covers the other refusals,
  among them a bundle proved against another Cedar schema than the one the Registry generates.
  In the libraries, `Permit::redeem` now consumes a permit once against exact `DecisionInput` and
  active `PolicyStore` versions (`P1`), `EngineAllowed::into_authorized_dispatch` seals the exact
  bytes, audience, policy/registry versions, approval digest and preview precondition into an
  unforgeable single-use `AuthorizedDispatch` and DSSE-signed `OperationEnvelope`
  ([issues 239](https://github.com/aisecnomad/Nexus-TatarusGate/issues/239),
  [244](https://github.com/aisecnomad/Nexus-TatarusGate/issues/244) and
  [245](https://github.com/aisecnomad/Nexus-TatarusGate/issues/245)), and `tatarus-connector`'s
  `CommitGuard` independently verifies the signed envelope, single-use replay cache, commit-time
  approval evidence, and live record preview digest before committing (`tests/commit_guard.rs`,
  `crates/tatarus-engine/tests/security_hardening.rs`, and `BM-05`..`BM-08`). No running Envoy has
  yet executed the full path end-to-end against a deployed connector.
- State: **Shown in a library.** Not yet shown on a live deployed Envoy-to-connector path.

### RC-6. New authority can be stopped, and an effect is bounded at the resource

A kill stops new authority. It does not undo an effect, and it does not cancel work a backend has
already accepted. Each figure below is published on its own, with its population and window, as
the specification's kill drill defines them. Streams are outside the path, so no stream figure is
claimed.

| Figure | Claim | Falsified by |
|---|---|---|
| Last mint | After the kill is durable, no token is minted for the killed identity in the cluster where it was issued | A token minted for that identity after the commit |
| Last dispatch, connected node | Under 1 s at the 99th percentile from the commit to the last dispatch intent, over every pair of drill and gateway in a rolling 30 days, with the slowest gateway published beside it | A drill pair outside the figure that was dropped, or a percentile over the bound |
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
  `crates/tatarus-revocation/tests/freshness.rs`. The drills under `examples/` run on one machine
  and are rehearsals. No 30-day figure exists.
- State: **Shown in a library** for the disconnected-node rule. **Not met** for every measured figure.

### RC-7. No record, no action

A high-impact call is dispatched only after its intent is durable. Its outcome is recorded after
it when the log can be written. When it cannot, the effect has still happened: the outcome is
returned to the caller as unrecorded, and reconciliation reports an intent with no outcome until
the record is written.

- Falsified by: a high-impact dispatch on the path while the intent log is unavailable; a
  dispatched call for which no intent can be found; or a call whose outcome could not be recorded
  and that neither the caller nor reconciliation is told about.
- Today: `crates/tatarus-dispatch-record/tests/dispatch_record.rs` writes the intent to a quorum
  before the payload leaves, and refuses with 503 and no dispatch when the log is unavailable,
  short of quorum or past its deadline. When the quorum is lost after the effect, the same suite
  shows `OutcomeRecord::Unrecorded` and a reconciliation finding. Nothing retries that record on
  its own, so the outcome of such a call stays unknown until a caller retries it. On the Envoy
  path the same holds in a library test (`crates/tatarus-extproc/tests/wal_intent.rs`): the
  payload leaves only through a value that also holds the intent, each way of ending that value
  writes the matching signed outcome before the result is handed back, a call the recorder's
  policy would leave unrecorded is refused, and an outcome that found no quorum is returned to
  the adapter to retry while reconciliation reports the intent. No server runs that path yet.
- State: **Shown in a library** for the intent. The outcome half is a best effort with a
  reported gap, not a guarantee.

### RC-8. The floor check is probes and structural subsumption

Before a floor is signed, the policy administration point evaluates boundary probes and a recorded
corpus through the engine, and checks that every rule of the previous floor is structurally
subsumed by the candidate. The subsumption check is sound and incomplete: when it accepts, the
relation holds, and it refuses some floors that are correct. It is not an SMT analysis, and no
solver is a dependency of this workspace ([deviation D13](kernel/deviations.md)).

- Falsified by: a candidate floor that permits a request the previous floor forbade and is signed
  without the two-signer exception.
- Today: `crates/tatarus-pap/tests/proofs_and_lint.rs` and `floor_scope_retype.rs`. One gap is
  known: on an update, a candidate floor that adds a rule which can never apply is accepted, while
  every receiver loads a floor strictly and refuses it. The result is a signed floor that nothing
  installs, which fails closed.
- State: **Shown in a library.**

### RC-9. Reconciliation shows that the gateway's own records agree

Reconciliation joins the dispatch intent, the mint log, the approval use, the outcome and the
receipt of an operation on its operation ID, and reports a record that is missing or did not
verify. It is not evidence of what changed at a resource: a backend that acts without the gateway,
or acts differently from what it reports, is not found by it.

- Falsified by: removing or altering any one of those records for an operation and reconciliation
  reporting no finding.
- Today: `crates/tatarus-wal/src/reconcile.rs` and
  `crates/tatarus-audit-ledger/tests/reconciliation.rs`. No reader merges every replica
  ([known limit W9](kernel/known-limits.md)).
- State: **Shown in a library.**

### RC-10. Latency is gated on the deployed route

The latency figure of a release is the added latency at the 99th percentile on the deployed route,
under representative load, measured again with each dependency failing in turn.

- Falsified by: a release whose published figure came from anything other than that route, or
  that has no figure for a failing dependency.
- Today: `crates/tatarus-policy/tests/latency.rs` gates policy evaluation alone at 600 µs, and
  `crates/tatarus-engine/benches/engine_bench.rs` measures the engine in-process. Neither is the
  route, and neither is published as a release figure.
- State: **Not met.** No latency figure is claimed.

## Changing this page

A claim moves to "Shown on the path" in the change that records the run: the revision, the
deployment, the conditions and the result. A claim is added only with its falsifying test. A claim
that is found false is not removed. Its state becomes "Not met" and the finding is linked.
