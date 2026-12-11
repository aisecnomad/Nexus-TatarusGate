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
