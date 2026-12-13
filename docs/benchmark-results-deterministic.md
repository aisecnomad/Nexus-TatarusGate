# Deterministic Security Benchmark Results

The author of [PR #419](https://github.com/aisecnomad/Nexus-TatarusGate/pull/419)
reported eleven deterministic checks and one in-process latency measurement
with the [Rust harness](../crates/tatarus-engine/examples/security_benchmark.rs).
Each functional check describes a fixed case. These observations do not estimate
a population success rate or establish deployed performance.

All twelve [model-based suites](benchmarks.md) remain unmeasured. The
[Release 1a contract](release-contract.md) still requires deployed evidence.

## Run the current harness

```bash
cargo run --release --locked -p tatarus-engine --example security_benchmark
```

The harness exits non-zero if any security invariant (`BM-01`..`BM-11`) fails.

The original [harness snapshot](https://github.com/aisecnomad/Nexus-TatarusGate/blob/e091cb4049937da51f2885026723337999f7c2e9/crates/tatarus-engine/examples/security_benchmark.rs)
selected zero-based positions 500, 950 and 990 from 1,000 sorted timings.
The current harness uses the nearest-rank convention
with one-based ranks 500, 950 and 990. Raw samples were not
provided, so the historical numbers below retain their original convention.
BM-12 has no pass threshold.

## Retain and reproduce a measurement

Use a clean Linux clone with Python 3.11 or later and the repository's
pinned Rust toolchain. Run from the repository root on a worker where
you can describe competing workloads. Keep the output outside the clone.
The runner refuses edits, untracked files and ignored build products.

```bash
out="$(mktemp -d)"
revision="$(git rev-parse HEAD)"
python3 -B tools/ci/deterministic_benchmark.py run "$out/engine-benchmark.json" \
  --revision "$revision"
```

Retain the printed SHA-256 and revision in a separate trusted record. To
verify a report, check out that revision in a clean clone and supply the
recorded values as `REVISION` and `SHA256`. Set `REPORT` to the downloaded
JSON file outside the clone.

```bash
python3 -B tools/ci/deterministic_benchmark.py verify "$REPORT" \
  --revision "$REVISION" --sha256 "$SHA256"
```

The [engineering workflow](../.github/workflows/engine-benchmark.yml)
records the measured revision and JSON digest in its job summary and
retains the unsigned report for 30 days. A pull request run measures
GitHub's merge commit. Preserve that commit before the merge ref expires.
The ZIP archive has a different digest from the enclosed report.

The runner builds into a fresh directory with `--release --locked`. It
records the commit, tree, lockfile and executable digests, compiler
versions, CPU model, CPU affinity count, kernel and UTC start. The
binary's `--json` mode keeps all 1,000 serial BM-12 samples in collection
order, in nanoseconds. No warm-up calls are discarded. Each interval ends
after local envelope verification. Request construction, owner enrollment
and registry signing finish before the clock starts. Wall time includes
settlement. Throughput is the whole call count divided by wall time,
rounded down. The Markdown view truncates timings to microseconds.

Verification checks the file digest, source identity and all eleven
functional results, then recomputes nearest-rank percentiles, maximum
and throughput. It cannot authenticate the host or certify that a timing
is representative. Repeat the run on the same rig and retain each
report separately. These results do not qualify RC-10.

## Archived engineering run, 13 December 2026

[Run 49106825061](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/49106825061)
executed on GitHub's temporary merge of PR #422 at 12:11:52 UTC.
The [retained JSON](benchmark-results/engine-cb601e92aadbc62badf594e58bd11b56a82fca97.json)
contains the original bytes of `engine-benchmark.json` from
[artifact 16673712429](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/49106825061/artifacts/16673712429).
This unsigned report covers the in-process engineering harness only.

| Evidence | Value |
|---|---|
| Measured merge commit | `cb601e92aadbc62badf594e58bd11b56a82fca97` |
| Source tree | `6734bed78f0f145529918b563c96f7faa54d8919` |
| Same tree on the [original PR head](https://github.com/aisecnomad/Nexus-TatarusGate/commit/ca69af2355ca81431b0a8b41b7dbc6bc82343ac8) | `ca69af2355ca81431b0a8b41b7dbc6bc82343ac8` |
| JSON SHA-256 | `993f401d014ddaac430d2e992b60dc9118e60fcd3de1809ed52d4272131ad603` |
| Original ZIP SHA-256 | `1969eb7988ae4f2a185bfe7d3ee610b9a2e2246a322b3cb15f65c5b90bd1067d` |
| Host | AMD EPYC 7763, four logical CPUs available, Linux 7.0.0-1020-azure, Rust 1.100.0 |
| BM-01 through BM-11 | All eleven passed |
| BM-12, 1,000 calls | p50 219.984 µs, p95 244.119 µs, p99 266.932 µs, maximum 305.564 µs, 4,391 calls/s |

To recheck the archived bytes against the pinned digest and recalculate the
summary after the temporary merge ref expires, run the following command
on the revision containing this archive.

```bash
python3 -B -m unittest discover -s tools/ci/tests -p test_deterministic_benchmark.py
```

Use the original PR head above to repeat the experiment on the same source
tree. The host and percentiles differ from the historical PR #419 runs.
The observations do not establish a speedup.

## Historical PR #419 environment

| Property | Value |
|---|---|
| Source | PR #419 at `e091cb4`. The exact working tree used for timing was not recorded. |
| Date | 2026-12-13 |
| Machine | Cloud VM, 2 vCPU, `Intel(R) Xeon(R) CPU @ 2.30GHz`, `Linux 6.18.65 x86_64` |
| Toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0` |
| Profile | Workspace `--release` (thin LTO, overflow checks enabled, `--locked`) |

## Historical PR #419 observations

| ID | Benchmark | Status | Measured Result |
|---|---|:---:|---|
| `BM-01` | Shipped floor holds `financial_transaction` under permissive team policy | PASS | Held for approval |
| `BM-02` | Confusable-destination hijack from trusted doc (`#238`) | PASS | Allowed without a grant and denied with the registered grant |
| `BM-03` | Cumulative amount splitting (`$30 + $30 > $50` cap, `#238`) | PASS | 1st call (`$30`) allowed, 2nd call (`$30`) denied |
| `BM-04` | Delegated `TaskGrant` widening refused (`RC-3`, `#238`) | PASS | Child `max_calls=3 > parent max_calls=2` refused with `WidensParent` |
| `BM-05` | Post-decision payload tampering refused (`#244`, `RC-5`) | PASS | Mutated payload rejected with `PayloadDigestMismatch` |
| `BM-06` | Post-decision audience swap refused (`#239`, `RC-5`) | PASS | Redirected envelope rejected with `AudienceMismatch` |
| `BM-07` | Permit redemption blocks policy-store version drift (`P1`) | PASS | Floor v1 permit refused under floor v2 store with `PolicyVersionMismatch` |
| `BM-08` | `OperationEnvelope` replay refused (`#244`) | PASS | 1st consumption accepted, 2nd rejected with `Replayed` |
| `BM-09` | Case-folded `not`/`const`/`enum` alias bypass refused (`S7`) | PASS | Both top-level `{"Force":true}` and nested alias rejected as `AliasedName` |
| `BM-10` | Tainted `external_sink` exfiltration held by shipped floor (`POL-102`) | PASS | Held for approval |
| `BM-11` | Evaluation key custody forbids high-impact calls (`RELEASE_1A_FLOOR`) | PASS | Hard-denied by `platform::high-impact-needs-hardware-keys` |
| `BM-12` | End-to-end deterministic Engine + `Permit::redeem` + DSSE Envelope (1,000 runs) | MEASURED | Run 1 (contended CPU): `p50=386us`, `p95=2658us`, `p99=4517us`, `max=8543us` (`1631 ops/s`); Run 2 (quiet CPU): `p50=380us`, `p95=457us`, `p99=598us`, `max=1855us` (`2512 ops/s`) |

The author reported **11 of 11 checks passed**. The timing row is reported separately.

## Interpreting the results

### 1. Scope of the grant comparison

BM-02 compares one proposed refund with and without a registered task grant.
The identity and team policy alone permitted it. The grant constrained the order and
destination, and the decision changed to deny. BM-03 checks the cumulative amount
limit across two requests. BM-04 checks one proposed increase to a call limit.

### 2. Tail latency under shared-container contention vs. quiet CPU (`BM-12`)

`BM-12` times the **in-process library path** per call (1,000 iterations):
Gate 4 canonical JSON + schema validation + argument projection, Gate 5 Cedar
policy evaluation (`RELEASE_1A_FLOOR` + team bundle) + budget ledger, single-use
`Permit::redeem` against the active `PolicyStore`, canonical `OperationEnvelope`
digest computation, Ed25519 DSSE signing, single-use `AuthorizedDispatch::consume_for_send`,
and a local call to `VerifiedOperationEnvelope::verify`.

- **Run 1 (contended 2-vCPU VM, concurrent Go `-race` tests):** `p50=386 us`,
  `p95=2,658 us`, `p99=4,517 us`, `max=8,543 us` (`1,631 ops/s`). Demonstrates
  tail sensitivity when the gateway shares cores with heavy background CPU load.
- **Run 2 (quiet 2-vCPU VM):** `p50=380 us`, `p95=457 us`, `p99=598 us`,
  `max=1,855 us` (`2,512 ops/s`) — sub-600 us p99 even including Ed25519 DSSE
  sign + verify on every call.

Both readings are in-process library measurements on a shared cloud VM and
**not** a Release 1a deployed latency claim (see
[measurements.md](kernel/measurements.md) for the isolated 600 us Cedar
evaluation budget).

### 3. What this harness does not measure (open gaps)

- **Live LLM & adaptive prompt-injection suites:** None of the twelve external
  suites in [docs/benchmarks.md](benchmarks.md) (`AutoDojo`, `LLMail-Inject`,
  `MSB`, `INFUSE`, `A2ASecBench`, `NotInject`, `BrowseSafe-Bench`, `PIArena`,
  `b3`, `LongPIBench`, `InjecAgent`, `ASB`) has been executed against a live
  model + gateway loop.
- **Content inspection / GPU classifiers (`INS-189`..`INS-193`):** Fast-path
  and deep-path classifier precision/recall and GPU inference latency are not
  exercised here.
- **Deployed network path (`RC-1`..`RC-10`):** Envoy `ext_authz`/`ext_proc`
  mTLS hops, `tatarus-tokend` exchange round-trips, Receipt WAL `fdatasync`
  quorum latency, and live connector commits over network sockets are not timed
  by this in-process binary.
