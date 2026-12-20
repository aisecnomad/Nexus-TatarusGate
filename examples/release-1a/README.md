# Disposable Pre-Release 1a service rehearsal

> **Not runnable at this revision.** These runners and the `chart_fixture`
> helper install the per-service chart `charts/tatarusgate`. That chart was
> folded into [`deploy/helm/tatarusgate`](../../deploy/helm/tatarusgate/README.md),
> whose values have another shape, and this rehearsal was not ported to it.
> `run_cluster.py` and `run-containers.py` stop at start-up and create nothing.
> Use the [commissioned `kind` exercise](../../deploy/rehearsal/commission/README.md),
> which Verified CI runs against the consolidated chart. This is
> [known limit DOC-6](../../docs/kernel/known-limits.md#library-claims-that-are-not-a-live-control-tg-aud-077);
> the text below describes the rehearsal as it ran against the removed chart.

These tools generate fresh **test trust**, then exercise the packaged services.
They do not create production authority or satisfy Release 1a qualification.
No private keys are checked in. Every generated file is private; keep the output
outside the checkout and delete the disposable deployment and credentials when
finished. Certificates expire after one hour. Exporting again creates unrelated
trust, so use a new deployment and new volumes.

The fixture uses a development CA, software evaluation keys, synthetic pod IDs,
automated test signers and a single Token Service with in-memory proof replay.
It does not demonstrate SPIRE enrollment, human independence, durable shared
replay, an approved write, or the 30-day revocation window. The timeout values
allow slow disposable machines and are not latency qualification measurements.

From the repository root, build the fixture helper with the pinned Rust toolchain:

```sh
export CARGO_TARGET_DIR="$PWD/../tatarus-fixture-target"
export TATARUS_RELEASE_1A_TEST_TRUST=disposable-only
export TATARUS_RELEASE_1A_FIXTURE_DIR="$PWD/../tatarus-disposable-fixture"
export TATARUS_RELEASE_1A_RELEASE=r1a
export TATARUS_RELEASE_1A_NAMESPACE=tatarus-system
cargo run --locked -p tatarus-extproc-server --example chart_fixture \
  -- export
```

The output directory must not exist. `fixture.json` lists each Secret's name and
source directory; `values.json` supplies the matching chart configuration.
`agent/` and `edge/` contain only the local probe identities and are not installed
into service pods. The `TEST-TRUST-NOTICE.txt` and `status` fields identify every
fixture as unqualified test material.

For an independently created disposable kind cluster, install the Secrets using
an explicit context and kubeconfig:

```sh
python3 examples/release-1a/install_fixture_secrets.py \
  --fixture "$TATARUS_RELEASE_1A_FIXTURE_DIR" \
  --kubeconfig /absolute/path/to/disposable-kubeconfig \
  --context kind-tatarus-release-1a
```

The installer creates the two dedicated namespaces with restricted Pod Security
Admission. It refuses existing namespaces owned by another fixture and never
replaces Secrets. Follow the chart's [bootstrap sequence](../../deploy/helm/tatarusgate/README.md),
adding `-f "$TATARUS_RELEASE_1A_FIXTURE_DIR/values.json"` and the verified image
pins for the freshly built candidate. A functioning NetworkPolicy provider is
required to test Kubernetes isolation.

After the services are ready, explicitly forward the Token Service and Envoy
listeners to separate loopback ports. The probe verifies exact SPIFFE identities
over mutual TLS even though the TCP destination is a local forward:

```sh
export TATARUS_RELEASE_1A_TOKEN_ADDRESS=127.0.0.1:19144
export TATARUS_RELEASE_1A_GATEWAY_ADDRESS=127.0.0.1:19143
cargo run --locked -p tatarus-extproc-server --example chart_fixture \
  -- probe
```

The probe mints a sender-bound root token through the real Token Service, reads
the seeded record through Envoy, rejects missing authorization, rejects an
unapproved annotation, and verifies the record remains unchanged. `probe.json`
records only statuses and a response digest; it never records the token.
Loopback forwarding does not prove CNI isolation or agent-to-backend exclusion.
If the same service inputs are run in isolated Docker networks, label that result
as a container rehearsal, not a Helm installation or Kubernetes qualification.

A Docker fallback is available for environments that cannot delegate cgroups to
kind. It uses the chart's service arguments and Envoy configuration, a private
Docker bridge network, a networkless backend reached through its peer-checked Unix
socket, and loopback published listeners. This fallback does not block service
egress or establish Kubernetes NetworkPolicy enforcement. Its one-time volume preparation runs
as container root with only the file ownership capabilities needed to model
Kubernetes volume ownership; the services run without capabilities as their
separate non-root accounts.

```sh
python3 examples/release-1a/run-containers.py \
  --fixture "$TATARUS_RELEASE_1A_FIXTURE_DIR" \
  --distribution /absolute/path/to/verified/distribution \
  --probe "$CARGO_TARGET_DIR/debug/examples/chart_fixture" \
  --helm /absolute/path/to/helm \
  --envoy-image sha256:REPLACE_WITH_VERIFIED_LOCAL_ENVOY_IMAGE_ID \
  --output /absolute/path/to/new-private-rehearsal-output
```

The Python environment needs the hash-locked PyYAML dependency in
`tools/ci/requirements-traceability.txt`. This verifies and loads the complete
packaged distribution. `--binaries` can replace `--distribution` during local
engineering; that mode records binary hashes and explicitly does not claim
package installation evidence. The runner repeats the read/refusal probe after
restarting a WAL replica, the backend and the Token Service on their existing
volumes. The second probe also exercises discovery of the restarted Token
Service's fresh working key. Before and after the restart it separately observes
the gateway outcome journal draining to two consecutive empty segment snapshots;
a successful read alone is not receipt-durability evidence. Failed runs retain a
partial inventory with `completed: false`. It removes its containers, volumes and network on
exit and verifies their absence before reporting success. A cleanup failure retains
a private resource inventory and fails the rehearsal; diagnostic errors do not skip cleanup.
`--keep` explicitly retains resources with a private inventory for debugging.
`rehearsal.json` and `probe.json` remain explicitly unqualified. Container logs
are private diagnostics and should be reviewed before sharing.
