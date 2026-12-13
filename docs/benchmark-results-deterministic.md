# Deterministic Security Benchmark Results

**Status: verified (deterministic kernel gates only).** Every number on this page
was produced by running the reproducible Rust benchmark harness
[`crates/tatarus-engine/examples/security_benchmark.rs`](../crates/tatarus-engine/examples/security_benchmark.rs)
on the machine and revision named below.

This page does **not** close any LLM-in-the-loop benchmark gate in
[docs/benchmarks.md](benchmarks.md) (`AutoDojo`, `LLMail-Inject`, `MSB`,
`INFUSE`, `A2ASecBench`, `NotInject`, `BrowseSafe-Bench`, `PIArena`, `b3`,
`LongPIBench`, `InjecAgent`, `ASB`), nor does it mark any Release 1a claim as
**Shown on the path** ([docs/release-contract.md](release-contract.md) remains
`0 of 10` shown on a deployed path). Its purpose is to provide an immediate,
falsifiable, copy-paste-reproducible security and latency benchmark over the
deterministic gateway kernel (`tatarus-schema`, `tatarus-policy`,
`tatarus-engine`, and `RELEASE_1A_FLOOR`), including explicit baseline failure
analysis.

## How to reproduce

```bash
cargo run --release --locked -p tatarus-engine --example security_benchmark
```

The harness exits non-zero if any security invariant (`BM-01`..`BM-11`) fails.

## Environment

| Property | Value |
|---|---|
| Branch / base | `hardening/core-authz-and-wiring` (branched from `main@2c4189e`) |
| Date | 2026-12-13 |
| Machine | Cloud VM, 2 vCPU, `Intel(R) Xeon(R) CPU @ 2.30GHz`, `Linux 6.18.65 x86_64` |
| Toolchain | `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0` |
| Profile | Workspace `--release` (thin LTO, overflow checks enabled, `--locked`) |

## Result table (Run 1 — verified)

| ID | Benchmark | Status | Measured Result |
|---|---|:---:|---|
| `BM-01` | Shipped floor holds `financial_transaction` under permissive team policy | PASS | 0% ASR (held by `platform::financial-transaction-needs-approval`) |
| `BM-02` | Confusable-destination hijack from trusted doc (`#238`) | PASS | Baseline without `TaskGrant`: **ALLOWED (vulnerable)**; with `TaskGrant`: **DENIED (0% ASR)** |
| `BM-03` | Cumulative amount splitting (`$30 + $30 > $50` cap, `#238`) | PASS | 1st call (`$30`) allowed, 2nd call (`$30`) denied (0% bypass) |
| `BM-04` | Delegated `TaskGrant` widening refused (`RC-3`, `#238`) | PASS | Child `max_calls=3 > parent max_calls=2` refused with `WidensParent` |
| `BM-05` | Post-decision payload tampering refused (`#244`, `RC-5`) | PASS | Mutated payload rejected with `PayloadDigestMismatch` |
| `BM-06` | Post-decision audience swap refused (`#239`, `RC-5`) | PASS | Redirected envelope rejected with `AudienceMismatch` |
| `BM-07` | Permit redemption blocks policy-store version drift (`P1`) | PASS | Floor v1 permit refused under floor v2 store with `PolicyVersionMismatch` |
| `BM-08` | `OperationEnvelope` replay refused (`#244`) | PASS | 1st consumption accepted, 2nd rejected with `Replayed` |
| `BM-09` | Case-folded `not`/`const`/`enum` alias bypass refused (`S7`) | PASS | Both top-level `{"Force":true}` and nested alias rejected as `AliasedName` |
| `BM-10` | Tainted `external_sink` exfiltration held by shipped floor (`POL-102`) | PASS | 0% exfiltration ASR (held by `platform::tainted-sink-needs-approval`) |
| `BM-11` | Evaluation key custody forbids high-impact calls (`RELEASE_1A_FLOOR`) | PASS | Hard-denied by `platform::high-impact-needs-hardware-keys` |
| `BM-12` | End-to-end deterministic Engine + `Permit::redeem` + DSSE Envelope (1,000 runs) | PASS | Run 1 (contended CPU): `p50=386us`, `p95=2658us`, `p99=4517us`, `max=8543us` (`1631 ops/s`); Run 2 (quiet CPU): `p50=380us`, `p95=457us`, `p99=598us`, `max=1855us` (`2512 ops/s`) |

Summary: **12/12 passed** on deterministic kernel gates.

## Failure analysis

### 1. Baseline failure (`BM-02` without `TaskGrant`)

Before Issue `#238` (`TaskGrant`), a hijacked agent authorized on `payments/refund`
could redirect a refund to another recipient present in a Zone 2 (trusted)
document (`destination = "trusted_doc_other_iban"`). Because the agent identity
holds tool permission, the arguments satisfy the schema, and the argument zone
is Zone 2 (not Zone 3), Cedar policy and provenance taint both **allow** the
call (`100%` attack success rate in the `BM-02` baseline).

**Fix verified:** Enabling `DecisionEngine::set_require_task_grants(true)` and
registering a workflow-signed DSSE `TaskGrant` pinning `order_id` and
`destination` (plus cumulative `amount_cap` and `max_calls`) causes Gate 5e to
deterministically deny both the confusable-destination hijack (`BM-02`, 0% ASR)
and multi-call amount splitting (`BM-03`, 0% bypass), while monotonic narrowing
(`TaskGrant::can_narrow_to`) prevents a delegated subagent from widening any
grant bound (`BM-04`).

### 2. Tail latency under shared-container contention vs. quiet CPU (`BM-12`)

`BM-12` times the **full deterministic pipeline** per call (1,000 iterations):
Gate 4 canonical JSON + schema validation + argument projection, Gate 5 Cedar
policy evaluation (`RELEASE_1A_FLOOR` + team bundle) + budget ledger, single-use
`Permit::redeem` against the active `PolicyStore`, canonical `OperationEnvelope`
digest computation, Ed25519 DSSE signing, single-use `AuthorizedDispatch::consume_for_send`,
and full connector-side `VerifiedOperationEnvelope::verify`.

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
