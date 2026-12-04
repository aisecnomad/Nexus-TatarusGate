# CI Gate Hardening and Measured Latency Requirements

**Status:** Proposal  
**Related:** Security invariants  

## Additional CI Gates

| Gate | Requirement | Blocking? |
|------|-------------|-----------|
| Invariant vectors | All executable vectors in `security-invariants-expanded.md` must pass | Yes |
| RustSec / cargo-deny | Zero vulnerabilities in the lockfile | Yes |
| Independent receipt verification | Nexus-Symbiote verifier confirms receipts produced by the build | Yes |
| Latency budget (hot path) | P99 added latency of gates 1–3 ≤ 5 ms on the reference rig | Yes (once rig exists) |
| Kill-switch drill | p99 propagation ≤ 1 s on the reference multi-node rig | Yes (Phase 1+) |
| Differential conformance | Rust and Go (or reference) produce identical decisions on the golden vectors | Yes |
| Fuzz (JCS, policy) | 60 s fuzz runs with no panics or fixed-point violations | Yes |

## Measured Latency Requirements

These budgets are release gates once the reference rig is available:

- Fast path (identity + policy + pin): P99 ≤ 5 ms
- Deep path (including auditor): P99 ≤ 1000 ms (configurable per route)
- Kill-switch propagation (in-cluster): P99 ≤ 1 s
- Receipt write (local): P99 ≤ 10 ms

All measurements must be published in the release notes and reproducible via a documented drill.

## Implementation Notes

- Add a `latency.yml` workflow that runs the drill on every PR that touches the data plane or Engine.
- Fail the workflow if budgets are exceeded.
- Store the raw measurements as artifacts for later analysis.
