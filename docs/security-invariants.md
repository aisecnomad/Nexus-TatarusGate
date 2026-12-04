# Security Invariants — TatarusGate (World-Class Baseline)

**Purpose:** Non-negotiable properties that every component and every release must satisfy.  
**Level:** Top 0.1% — designed so that a single violated invariant is a release blocker.

## Core Invariants

| ID | Invariant | Enforcement | Verification |
|----|-----------|-------------|--------------|
| INV-01 | Rules decide, models only advise | Policy engine is deterministic; classifiers can only raise taint or force deep path | Differential tests against pure policy evaluation |
| INV-02 | Authority only narrows | Delegation tokens have hop limit, audience restriction, and shorter lifetime than parent | Formal property tests + exchange rule vectors |
| INV-03 | Byte-exact authorization | Forwarded request/response body is cryptographically bound to the decision | Canonical digest comparison before release |
| INV-04 | Fail-closed on any trust dependency | Unreachable Engine, stale revocation, missing SVID, or unattested sandbox → deny | Chaos tests + negative conformance vectors |
| INV-05 | Human approval bound to exact request | Approval digest H covers the full canonical request; re-verified at mint and vault | WebAuthn ceremony E2E + H mismatch tests |
| INV-06 | No credentials in sandbox | Tools receive only call-handle; no ambient cloud credentials or long-lived keys | Sandbox escape tests + credential scanning |
| INV-07 | Evidence before effect | Decision receipt written and durable before any side-effecting action | Receipt chain verification in CI |
| INV-08 | Kill-switch ≤ 1 s p99 | Revocation propagates to all enforcement points within budget | Drill tests with measured latency |
| INV-09 | Supply-chain pin | Tool and model versions pinned by signed AgentBOM; unsigned = deny | Admission controller + signature verification |
| INV-10 | Data zones respected | Taint tracking prevents Zone 1 data from leaving without explicit grant | Spotlighting + taint propagation tests |

## Operational Requirements

- Every invariant has at least one automated test in Verified CI.
- Latency budgets are measured on the reference rig and published.
- Independent review required before any control is claimed as supported.
- Continuous adversarial evaluation runs against the latest main.

## Residual Risks (Must Be Documented)

- Adaptive prompt injection that stays within allowed tool calls (mitigated by behavior profiling — future).
- Provider-hosted tools that cannot be spotlighted (require higher approval bar).
- Quantum-resistant algorithms not yet mandatory (hybrid mode planned).

These invariants are the floor. Team policies may only strengthen them.
