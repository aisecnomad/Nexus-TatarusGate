# CI Gate Hardening and Measured Latency Requirements

**Status:** Proposal  
**Related:** Security invariants  

## Additional CI Gates

| Gate | Requirement | Blocking? |
|------|-------------|-----------|
| Invariant vectors | All executable vectors in `security-invariants-expanded.md` must pass | Yes |
| RustSec / cargo-deny | Zero vulnerabilities in the lockfile | Yes |
| Independent receipt verification | Nexus-Symbiote verifier confirms receipts produced by the build | Yes |
| Latency budget (hot path) | Warm gates 1–3 under 1 ms p99 and governed gates 1–5 under 5 ms p99 without relationship lookup or inspection | Yes (once rig exists) |
| Kill-switch drill | p99 propagation ≤ 1 s on the reference multi-node rig | Yes (Phase 1+) |
| Differential conformance | Rust and Go (or reference) produce identical decisions on the golden vectors | Yes |
| Fuzz (JCS, policy) | 60 s fuzz runs with no panics or fixed-point violations | Yes |

## Measured Latency Requirements

These budgets are release gates once the reference rig is available:

| Measurement | Specification target |
| --- | --- |
| In-process gates 1–3 with warm caches | Under 1 ms p99 on the reference rig |
| Governed tool call through gates 1–5, without relationship lookup or inspection | Under 5 ms p99 |
| Synchronous receipt for high-impact calls | Adds 5 ms p99, with a 15 ms deadline |
| Deep-path audit | 1,000 ms inline deadline. Hold waits up to 2,000 ms before issuing a pending ticket. Publish the measured distribution at Phase 3b. |
| In-cluster kill propagation | Under 1 second p99. The cross-cluster target is within 5 seconds. |

Publish the hardware, versions, request mix, cache state, load and measured percentiles alongside each result. [Architecture performance targets](spec/architecture.md)

## Implementation Notes

- Add a `latency.yml` workflow that runs the drill on every PR that touches the data plane or Engine.
- Fail the workflow if budgets are exceeded.
- Store the raw measurements as artifacts for later analysis.
