# Admit a reviewed tool and shim together

Use the authenticated [workload admission](reviewed-workload-admission.md)
endpoint and its fail-closed webhook registration. Keep the pilot namespace
closed to workload creation until the network policy, Kata runtime, resource
limits, SPIFFE identity selectors and egress gateway have been qualified.

## Enrol a pair

1. Create a separate `admission::Rule` for each role from trusted Registry
   and builder configuration. Each role needs a reviewed, signed AgentBOM
   for the workload and its exact image digest, plus signed build provenance
   for the repository, digest and approved source. Verify any additional OCI
   signature requirements separately. Use distinct tool and shim digests.
2. Bind both rules to the same namespace, service account, SPIFFE identity,
   publisher, Registry version, discovery scope and inventory generation.
   Set the shim build assurance floor at least as high as the tool's.
   Compute both `template_digest` fields with `pod_template_digest` from
   the same independently reviewed, **post-mutation** Pod. Include defaulted
   fields. Review all environment, resource and network settings in the
   pinned spec. Never derive a release pin from an incoming AdmissionReview.
3. Restore the last approved catalog with
   `Webhook::with_sandboxes(api_server, singles, pairs, reader, clock)`.
   Each element in `pairs` is `SandboxRule { tool, shim }`. The same namespace
   and account cannot appear twice. Use the pinned primary's read-only
   `PostgresAdmission` as the reader. Serve `Webhook::handle` as usual.
   Existing `Webhook::new` callers still only admit single-container Pods.

The pilot requires a Kata Pod with restart policy Never, token automount
disabled, no host or shared process namespaces, and exactly two containers
in order. Use `tool` with UID and GID 21001 and `shim` with UID and GID
21002. Both require non-root execution, read-only root filesystems, no
privilege escalation or privileged mode, all capabilities dropped and
RuntimeDefault seccomp. Only the shim may mount the single read-only
`identity` volume from `csi.spiffe.io` at `/run/spire/sockets`. Block
init and ephemeral containers. The admission check validates the spec.
Verify separately that SPIRE issues credentials only to the enrolled shim
and that the network and node enforce the intended isolation.

## Promote and recover

Before restoring or promoting a pair, the trusted publisher must check the
reviewed, defaulted Pod against both roles and the isolation requirements
above. Recompute the shared pin from that Pod. The catalog receives only
the digest, so the webhook can check the full Pod only at admission.

Call `Webhook::promote_sandbox(version, template_digest, next_pair)` with
the installed version and pin. Supply both roles even when just one changes.
Changing either image repository or digest requires a new template pin.
A Registry version change alone can reuse the existing pin.
Each promotion requires a higher Registry version, current evidence and
permission from one live discovery snapshot. An identical retry rechecks
authority. A failed update retains both prior roles. The single-image
promotion API cannot replace a pair.

Monitor `UnreviewedWorkload`, `DiscoveryHold` and HTTP 503 responses.
Check the post-mutation template, evidence expiry, discovery generation and
read privileges before retrying. Restore the last approved pair from trusted
durable controller state on restart. The lock orders updates on one instance.
Coordinate replica rollout in the controller. For rollback, pause publication
and reauthorize the prior pair at a higher version after reconciling holds.
Do not turn off validating admission during recovery.

## Verify locally

Run the authenticated HTTP tests first. The second command additionally
requires PostgreSQL 17 or newer on PATH and uses disposable data.

```sh
cargo test --locked -p tatarus-governance --test admission sandbox
cargo test --locked -p tatarus-governance --test admission -- --include-ignored
```

The fixture Pod in `crates/tatarus-governance/tests/admission/kata.json`
uses synthetic image digests. The tests bind its namespace and service
account to ephemeral evidence. They exercise the webhook over mTLS and
the effect of losing database access. They do not start a Kata workload.
