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

An unexpired discovery hold denies creation or update for that workload.
An incomplete scan freezes catalog promotion through `promotions_open`.
Promotion also requires a complete scan of the active enforced generation.
Apply the discovery completion migration before upgrading the reader or writer.
Operators can use the last configured reviewed Pod while the freeze is active.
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
