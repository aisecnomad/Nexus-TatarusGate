# Reviewed single-container workload admission

Load `admission::Rule` from the verified Registry and security-owned builder
configuration. The rule binds the Kubernetes namespace, service account,
publisher, full OCI image reference and SPIFFE workload identity to a reviewed
AgentBOM and builder attestation. Pin the complete Pod spec, labels and
annotations with `pod_template_digest`. Derive the pin from the reviewed object
as sent to validating admission after Kubernetes defaulting and mutation.
Changes to the template or mutating admission require a new review and pin.
Generated names and other runtime metadata are outside that pin. Reserve Pod template publication and
Kubernetes impersonation to trusted identities. A valid digest is one part of
workload authority. Keep existing workload and sandbox policies in force.

Serve `Webhook::handle` through `tatarus-net`. Configure the API server to
present a dedicated client certificate with its enrolled SPIFFE ID. The
webhook's server certificate must validate for the configured Kubernetes
service name as well as its SPIFFE consumers. Scope the webhook to governed
namespaces, use `admissionReviewVersions: ["v1"]`, `matchPolicy: Exact`,
`failurePolicy: Fail` and `sideEffects: None`. Match CREATE and UPDATE for
`pods`, and UPDATE for `pods/ephemeralcontainers`. This single-container
profile refuses extra containers and ephemeral updates. Protect the webhook
configuration and namespace selector. A transport or ledger failure rejects
the admission.

Use a separate PostgreSQL login for `PostgresAdmission` with read-only
transactions, read-committed isolation, schema USAGE and SELECT on
`tatarus_discovery.scope` and `tatarus_discovery.hold`. Connect over mTLS to
the pinned writable primary. On each decision the reader checks the exact
tenant and inventory generation in one statement. Serve
`discovery::webhook::Findings::handle` on a separate scanner ingress using
its dedicated PostgreSQL writer. Pin an exact scanner SPIFFE identity and
signing key per tenant and scope. Send the DSSE envelope to `POST /v1/findings`
as `application/json`. A `204` means the replay watermark and response state
committed. A `503` may include an ambiguous commit. Resolve that state through
the durable scope before replaying an operation. Supply `MeshSource` from the
independently authenticated Registry and mesh feed. Signed scanner inputs
cannot select the scope or alter the reviewed catalog.

## Promote a reviewed workload

Use `Webhook::new` only to restore an already approved catalog. Callers that
construct a `Rule` must now supply `registry_version` from the authenticated
Registry file. Keep the last approved rules and their nonzero versions in the
controller's durable state. Neither the Pod nor the scanner supplies a version,
template digest, builder pin or discovery scope.

Call `Webhook::promote(expected_version, expected_template, next)` on the
serving instance with the current rule's Registry version and template digest.
The replacement needs a higher Registry version, the same namespace, service
account, SPIFFE identity, publisher and discovery scope, and at least the
current generation and build assurance. A return to an earlier template also
needs a new version. Retrying the identical installed rule rechecks live
authority without writing it again. Conflicting retries leave the catalog
unchanged.

The promotion decision takes effect at the primary's single read of the exact
generation and workload hold. The webhook locks just that workload through
the read, evidence recheck and local replacement. This orders decisions on one
instance. The publisher remains responsible for coordinating replicas and
restoring the last approved state after a restart.

An active hold blocks promotion and Pod admission for its workload. A missing,
failed, audit-only or incomplete scan cannot authorize promotion. An incomplete
enforcing scan also latches a scope freeze. A later complete scan cannot lift
that freeze. Existing Pod admission continues to require valid evidence, a
matching active generation and no hold.

Before enabling promotion, drain older writers, apply the discovery completion
migration, upgrade the writer and require a new complete enforcing scan per
scope. Older writers could retain completion across a scanner setup failure.
Watch the scope's `complete_generation`, `frozen` and active holds when a
promotion fails. Keep promotion paused if rolling back the writer. Recover
by reconciling the approved catalog and obtaining fresh scan evidence.

For running workloads the gateway can consume the same typed hold state at
dispatch. Keep promotion and dispatch consumers bound to the same generation.
Drain the old writer and rebind to the qualified primary during failover.

```sh
cargo test --locked -p tatarus-governance --test admission -- --ignored
```

The test runs real TLS endpoints and disposable PostgreSQL. For the API
server path, put checksum-verified `kube-apiserver` and `etcd` executables in a
directory and rerun the same test with `TATARUS_KUBE_FIXTURES` set to that
directory. The fixture uses local `openssl` and `curl` and starts a
loopback-only Kubernetes API server and etcd. It verifies that an approved
Pod is persisted, that a changed template and a held workload are denied
without persisting either Pod, and that the API server rejects creation when
discovery state is unavailable. Deployment qualification still needs the
protected Registry publisher and Engine dispatch consumers.

The Kubernetes 1.37 loopback fixture sets `--endpoint-reconciler-type=none`.
This avoids publishing a loopback address for the Kubernetes Service. The
test continues to require authentication, RBAC and the validating webhook.
Keep the production endpoint reconciler enabled.

## Gate the signed Registry and xDS publisher

Use the [workload reviewer](../../crates/tatarus-governance/src/review.rs)
inside the trusted publisher. Resolve the backend, image, SPIFFE identity,
namespace, pins and Registry payload digest from the same authenticated
snapshot. Keep the review signing key independent of the builder and submitter.
The reviewer authenticates the source, builder and subject independently of
inventory rollout. It signs the result for one namespace, backend and exact
snapshot digest with a lifetime of at most one minute. Refresh the projection
before expiry and discard cached results on revocation or trust changes.

The v1 reviewer requires both a SPIFFE identity and an image digest.
It cannot review `remote_saas_mcp` entries that lack those fields. Keep
those entries outside this profile. Never synthesize either field or sign
a verified result to work around a missing workload identity.

Use `NewGovernedReconciler` for static policy. For [staged AgentBOM
enforcement](agentbom-rollout.md), use `NewStagedReconciler` on every
publisher and follow the journal recovery procedure. Supply the signed
Registry reviewers, discovery coverage, a review key pin per namespace and
a trusted `WorkloadReviews` implementation. The store must supply a bounded
local read, invalidate stale evidence on feed loss, and durably append
`RecordFailure` before acknowledging it. Store no BOM or build payloads in
the refusal journal. Test a lost acknowledgement and check the journal
before retrying. Use an authenticated checkpoint only for recovery.
Existing discovery-only constructors do not enforce the inventory check.

For static policy, set `AuditInventory` only in namespaces approved for migration.
Only a correctly authenticated inventory refusal can continue under the
independently signed Registry and discovery checks. Missing or malformed
reviews, wrong builders, stale evidence and an unavailable refusal journal
block the affected backend. Set `AuditInventory` to false for enforcement and replay
the same candidate. Confirm a refusal record and unchanged Registry, route
state and revision.

Registry removals still require signed quorum and the correct parent digest.
They can proceed without new reviews for unchanged backends. New or changed
backends and signed routes require fresh evidence at the proposed digest.
Every route emission, including an exact retry, rechecks the live view.
Releasing a registered backend from quarantine also requires current coverage
and review.

Use `SnapshotForPublication` before redistribution. On error, retain the
last accepted configuration and reconcile the evidence feed before retry.
Never distribute a snapshot without a digest.

If quarantine, a Registry change or a host or backend grant revocation
evicts a route, send the resulting withdrawal immediately. The reconciler
checks each remaining route against the active digest and omits routes with
unavailable owner or grantee coverage or failed owner reviews. If the whole
discovery view is unavailable, distribute the empty snapshot with its digest.
Check the issued routes against the desired set and inspect the refusal
journal and discovery feed. Retry after evidence recovers. A changed set
receives a new revision. An evicted route requires fresh admission. Confirm
the withdrawal reached the proxy and revoke existing traffic at dispatch.

Exercise the withdrawal and recovery paths from the repository root.

```sh
go -C controller test -race -count=1 ./pkg/reconcile -run '^TestGoverned'
```
