# In-process eight-gate slice

This is the smallest path on `main` that runs one `tools/call` through the enforcement hook and the real local decision engine. It is a Rust integration test, not a proxy.

```bash
cargo test -p tatarus-engine --test eight_gate_slice -- --nocapture
```

`crates/tatarus-engine/tests/eight_gate_slice.rs` builds a payments policy (team permit, approval hold above 1,000 USD, platform floor above 10,000 USD) and drives `tatarus_pep::decide` with `DecisionEngine::evaluate_call` as the engine port.

| Case | Result |
|------|--------|
| `amount_usd` 250.50 | Forward, permit covers that input, gate 8 releases the response |
| `amount_usd` 2500.00 | Pause for approval |
| `amount_usd` 20000.00 | Deny at authorize (floor beats the team permit) |
| Arguments that are not JSON | Deny at validate, before policy |
| Advisor reply that cannot be read | Deny `policy_error` (never a permit) |
| Revoked after the engine allows | No dispatch; the engine reservation is released |
| Token verifier unavailable | Refuse at gate 2; the engine is not asked |

## What this does not prove

- Gates 1–3 and the second revocation read use scripted adapter answers. There is no JWT verification, SPIRE, or live revocation service on this path.
- Gate 6 inspection is not called. `DecisionEngine` evaluates schema and Cedar (and the advisor port). It does not run `tatarus-inspection`.
- Nothing listens on a socket. A live MCP or model route is still deployment work.
- The Phase 2 policy-latency exit gate is not measured here.
- This is not the Release 1a path. No claim of the [release contract](../../docs/release-contract.md) is shown by it.
