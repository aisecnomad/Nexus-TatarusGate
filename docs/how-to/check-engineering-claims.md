# Exercise the ten Release 1a claims locally

Run the [engineering checker](../../tools/ci/engineering_claims.py) on a
clean Linux x86-64 checkout before reviewing a candidate. It builds Rust test
executables, exercises the signed floor, connector and gateway, starts stock
Envoy on loopback and checks the offline observation validators. It never
contacts a cluster, changes the dashboard or authorizes publication.

## Run offline

Prepare the pinned Rust toolchain, native build prerequisites and Python 3.12.
While online, fetch the locked crates and install the
[traceability wheels](../../tools/ci/requirements-traceability.txt) in
a virtual environment outside the checkout.

```sh
set -eu
umask 077
cargo fetch --locked
venv="$(mktemp -d)"
python3.12 -m venv "$venv"
. "$venv/bin/activate"
python3 -m pip install --require-hashes --only-binary=:all: -r tools/ci/requirements-traceability.txt
```

Obtain the exact Envoy 1.40.2 Linux amd64 executable pinned by the
[wire workflow](../../.github/workflows/envoy-wire-server.yml). The checker
verifies its digest before starting it. Use a private executable temporary
filesystem, a trusted dependency cache and an output location outside the
checkout.

From the repository root, with the prepared Python environment active, run
the following in one shell. Set `ENVOY` to the local executable.

```sh
set -eu
umask 077
export ENVOY=/absolute/path/to/envoy-linux-amd64
out="$(mktemp -d)"
revision="$(git rev-parse HEAD)"
python3 -I -B tools/ci/engineering_claims.py "$out/claims.json" \
  --revision "$revision" --envoy "$ENVOY"
sha256sum "$out/claims.json"
python3 -m json.tool "$out/claims.json"
```

The checker compiles with `cargo test --workspace --frozen --no-run`, selects
each integration executable from Cargo's output by package and target, and
requires one exact pass per selected test. It includes explicitly selected
cases skipped by default. A missing, skipped, duplicate or failed case, a
changed checkout or mismatched timing summary stops the run. Each output
path can be used only once. Keep failed logs alongside successful reports.

## Read the result

The report uses schema `tatarus.engineering-claims.v1`. `claims` lists
the actual test IDs and the separate deployment requirement for each
[contract claim](../release-contract.md). Tests shared by claims run once.
`source_floor_sha256` identifies the source floor. The installed policy and
the service binaries require their own verification. The local binaries
in `test_binaries_sha256` are Rust test harnesses.

| Claim | Local exercise | Evidence still needed from the target deployment |
| --- | --- | --- |
| RC-1 | Peer and credential checks, service initialization, reversible socket write | Workload and proxy isolation from the backend |
| RC-2 | Signed floor loading, team restrictions and policy errors | Installed floor digest and live permit and refusal cases |
| RC-3 | Audience, key, scope and lifetime limits | End-to-end exchanges for every hop |
| RC-4 | Task grants and restriction-only advice | Out-of-grant proposals with benign inspection on the route |
| RC-5 | Message, intent, approval, destination and recorded effect bindings | Correlated read and annotation observations at every stage |
| RC-6 | Revoked mint requests and stale heartbeat refusals | All gateways over a rolling 30 days, with dispatch and backend arrival measured separately |
| RC-7 | Quorum loss, unrecorded outcome signal and signed replay | Recovery with the real writer identity, persistent volumes and one effect |
| RC-8 | Publication, floor weakening and structural regression tests | Published bundle, probes, corpus and structural checks at deployment |
| RC-9 | Detection of missing or mismatched intent, mint, grant, approval, outcome and receipt records | Independent join of the same operations used for RC-5 and RC-7 |
| RC-10 | 100 serial pairs of healthy reads and inventory outages through stock Envoy | Baseline and gateway under the same representative schedule with each dependency failing |

The [loopback measurement](measure-read-pilot.md) includes the raw samples.
It records complete response times under a synthetic workload. Do not
report these as added latency on a deployed route. The synthetic tests in
`validator_fixture_tests` check the measurement software only.

## Check real observations when available

By default `checked_observations` is null. To check an independently
authenticated, complete [observation set](qualify-release-1a.md) for this
same commit, rerun with a new output path and all four inputs.

```sh
python3 -I -B tools/ci/engineering_claims.py "$out/claims-with-observations.json" \
  --revision "$revision" --envoy "$ENVOY" \
  --deployment "$DEPLOYMENT" --image-inventory "$IMAGES" \
  --environment "$ENVIRONMENT" --proofs "$PROOFS"
```

The checker reads the [deployment manifest](qualify-release-1a.md#the-deployment-manifest)
with the image inventory it names, and calls the existing
[qualifier](../../tools/traceability/qualify_1a.py) for all ten claims,
including the joins across RC-5, RC-7 and RC-9. Only the candidate identity
and validated observation index digests enter this section. Keep the report
private. No local run can supply the missing observation files. Operators
must still authenticate the evidence, verify the signature over the image
inventory and obtain [independent candidate review](review-release-candidate.md).
The report always records `release_authorized` as false.
