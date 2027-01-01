# CI gates

The **Current Status** column distinguishes blocking checks from targets. See [Verified CI](../.github/workflows/verified-ci.yml) for the jobs required by the aggregate check and [the CI guide](../tools/ci/README.md) for how to change a lane. Related: [security invariants](security-invariants.md), [kernel status](kernel/status.md).

## Additional CI Gates

| Gate | Requirement | Target Blocking? | Current Status on `main` |
|------|-------------|------------------|--------------------------|
| Invariant vectors | Executable vectors across Rust workspace (`tatarus-token`, `tatarus-pep`, `tatarus-engine`, `tatarus-dataplane-diff`) and TypeScript conformance suite pass | Yes | **Active & blocking** in `Verified CI` (`rust`, `conformance`) |
| RustSec / `cargo-deny` | Zero advisories, banned crates, or unapproved licences in root `Cargo.lock` | Yes | **Active & blocking** in `Verified CI` (`deny` job + weekly run) |
| Independent receipt verification | Reference rig receipt chain verified by pinned Nexus-Symbiote verifier (`tools/ci/verify_receipts.sh` / `reference` lane) | Yes | **Active in `reference` lane** for reference rig; live Rust-service Symbiote binary replay remains open |
| Latency budget (hot path) | Warm gates 1–3 under 1 ms p99 and governed gates 1–5 under 5 ms p99 without relationship lookup or inspection | Yes (once 8-vCPU rig exists) | **Open (not blocking)** — comparator (`tools/ci/reference_rig.py`) exists; dedicated 8-vCPU reference rig runs pending |
| Kill-switch drill | p99 propagation <= 1 s on the reference multi-node rig | Yes (Phase 1+) | **Local rehearsal only** (`examples/revocation_latency.py`, `revocation-cluster.yml`); 30-day production rig drill open |
| Differential conformance | Rust, Go (`controller/internal/jcs`, `contracts/jcs/go`), and Python (`contracts/jcs/python`, `reference/`) agree on shared canonical-JSON & token-profile vectors | Yes | **Active & blocking** in `Verified CI` (`contracts`, `controller`, `rust`, `reference`) |
| Fuzz (`tatarus-canon`, `tatarus-schema`, `tatarus-mcp`) | All six libFuzzer targets (`fuzz/`) and Go JCS fuzzing run with zero panics or fixed-point violations | Yes (smoke); longer campaigns advisory | **Active & blocking** in `Verified CI`: `fuzz-smoke` calls the shared `.github/workflows/fuzz.yml` for 10 s per Rust target; Go JCS runs for 20 s in `controller`. Standalone Rust campaigns retain 60 s per target on relevant PRs and 300 s weekly. |

The Rust smoke gate runs without path filters whenever `fuzz/Cargo.toml` exists.
The base-lane guard refuses a change that removes that marker without explicitly
retiring the lane. All six targets use the same pinned nightly, cargo-fuzz version,
sanitizer instrumentation and resource limits as the longer campaigns. A crash,
timeout, build failure or cancelled job fails the required aggregate; crash
artifacts are retained for seven days. These short runs catch regressions but do
not establish exhaustive parser coverage or replace sustained fuzzing.

## Provenance Generator Status

The [provenance workflow](../.github/workflows/slsa-provenance.yml) produces its
source-archive attestation with the reusable `slsa-framework/slsa-github-generator`
workflow referenced at tag `v2.1.0`. The generator accepts only a `vX.Y.Z` tag
reference and rejects a commit-SHA pin, so the Scorecard `Pinned-Dependencies`
alerts on those tag refs are an accepted structural limitation rather than a
missing pin; the two code-scanning alerts are dismissed as won't-fix on that
tested basis. The SLSA project deprecated the generator on 9 December 2026
([announcement](https://openssf.org/blog/2026/12/09/the-next-chapter-what-comes-after-slsa-github-generator-and-slsa-verifier/)).
Existing attestations stay valid and the reusable workflow keeps running, but
the migration path is to replace it with the attester's reusable workflow from
`slsa-framework/actions`, which attests the artifacts the existing build jobs
already upload. Adopt that successor before cutting the next release tag; the
`release.lock` builder identity and the independent rebuild procedure must be
updated in the same reviewed change.

## Measured Latency Requirements

Release gates once the 8-vCPU reference rig is available:

| Measurement | Specification target |
| --- | --- |
| In-process gates 1–3 with warm caches | Under 1 ms p99 on the reference rig |
| Governed tool call through gates 1–5, without relationship lookup or inspection | Under 5 ms p99 |
| Synchronous receipt for high-impact calls | Adds 5 ms p99, with a 15 ms deadline |
| Deep-path audit | 1,000 ms inline deadline. Hold waits up to 2,000 ms before issuing a pending ticket. Publish the measured distribution at Phase 3b. |
| In-cluster kill propagation | Under 1 second p99. The cross-cluster target is within 5 seconds. |

Publish the hardware, versions, request mix, cache state, load and measured percentiles alongside each result. [Architecture performance targets](spec/architecture.md)

### Paired Phase 0 reference measurements

Run unmodified upstream at the pinned commit and the fork candidate on the same eight-vCPU rig.
Keep the measurement boundary at the warm in-process gates 1–3, with 2,048-byte bodies and
10,000 requests per second. Capture one latency in nanoseconds per request and preserve both
raw reports with the build provenance. The comparison applies the 15% slowdown limit to p99
and checks the absolute p99 ceiling of 1 ms. It also reports p50 and p95.

Use schema `tatarusgate/reference-rig/v1` for each JSON report. Include `revision`,
`binary_sha256`, `configuration_sha256`, `duration_ms`, `attempts`, `failures` and `latencies_ns`.
In `rig` include `id`, `cpu_model`, `kernel`, the eight `cpu_ids` from effective affinity and
the effective `cpu_max` quota and period. In `workload` include `boundary` as
`in-process-gates-1-3`, `body_bytes`, `offered_rps`, `warm_caches`, the `request_mix` description
and `collector_sha256`. The collector records both CPU affinity and the tightest applicable
quota. Both reports must have the same configuration SHA-256, rig, workload and sampling interval. If the configuration changes, capture both runs again.

```sh
python3 tools/ci/reference_rig.py upstream.json fork.json \
  --upstream-revision "$upstream_commit" --fork-revision "$fork_commit" \
  --upstream-sha256 "$upstream_report_digest" --fork-sha256 "$fork_report_digest"
```

The source revisions must match the upstream and fork commits in `tools/ci/agentgateway.lock`
in order. For release review, take both lowercase SHA-256 report digests from the independently
authenticated build evidence. The comparator hashes the bytes it parses. Omitting both digests
keeps the local diagnostic mode and sets `report_digests_checked` to `false`. A numerical
`passes` result alone does not qualify the run. A digest mismatch requires recovering the
original report or repeating the run with fresh provenance.

The command returns `1` when the comparison exceeds either budget and `2` when evidence is
incomplete or the test conditions differ. Release review authenticates the source and raw
measurement artifacts before accepting the comparison. The measured release result remains open
until both builds run on the reference rig.

## Linux FIPS candidate

From a committed Linux checkout, use the pinned Rust toolchain with Python
3.12 or later, CMake, Go, libclang and binutils. Build the separate artifact
and run the Rust workspace tests with the FIPS provider enabled.

```sh
cargo install --locked --version 0.73.2 bindgen-cli
python3 -B tools/ci/build_fips.py --regression
```

The builder stages the commit with the pinned FIPS dependency profile and
checks the Rust binding checksums. It verifies the AWS-LC 4.0.0 source
archive against the certificate's security policy before compiling the
static module and generating bindings from the installed headers. The CLI checks
module mode, version, self-test and its rustls provider before handling every
command. Use `tatarusctl fips-status` to print the result for this build.

The **Linux FIPS candidate** workflow records hosted build and regression
evidence. Release 2 qualification also needs the deployment operating
environment and approved-mode evidence recorded against the module's security
policy. [NIST CMVP certificate 5596](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5596)

## Implementation Notes

- Add a `latency.yml` workflow that runs the drill on every PR that touches the data plane or Engine.
- Fail the workflow if budgets are exceeded.
- Store the raw measurements as artifacts for later analysis.
