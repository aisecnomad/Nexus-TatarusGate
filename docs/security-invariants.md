# Security Invariants — TatarusGate (World-Class Baseline)

**Purpose:** Non-negotiable properties that every component and every release must satisfy.  
**Level:** Top 0.1% — designed so that a single violated invariant is a release blocker.

## Core Invariants

| ID | Invariant | Enforcement | Verification |
|----|-----------|-------------|--------------|
| INV-01 | Rules decide, models only advise | Policy engine is deterministic; classifiers can only raise taint or force deep path | Differential tests against pure policy evaluation |
| INV-02 | Authority only narrows | Delegation tokens have hop limit, audience restriction, and expiry bounded by both the parent deadline and 60 seconds | Formal property tests + exchange rule vectors |
| INV-03 | Byte-exact authorization | Forwarded request/response body is cryptographically bound to the decision. The digest is SHA-256 over the JCS (RFC 8785) canonical bytes under the V9 Range rule: below 2^53 in magnitude a number is the nearest IEEE-754 double; magnitudes from 2^53 inclusive to 1e21 exclusive are refused; at or above 1e21 a number is accepted only when the canonical spelling of that double means exactly the decimal written ([1e17] refused, [1E30] accepted, 9007199254740994 refused). Rule R is superseded. | Canonical digest comparison before release |
| INV-04 | Fail-closed on any trust dependency | Refuse unverified identity and sandbox admission. Return 503 for unavailable dependencies or expired required freshness. | Chaos tests + negative conformance vectors |
| INV-05 | Human approval bound to exact request | Approval digest H covers the full canonical request; re-verified at mint and vault | WebAuthn ceremony E2E + H mismatch tests |
| INV-06 | No credentials in sandbox | Tools receive only call-handle; no ambient cloud credentials or long-lived keys | Sandbox escape tests + credential scanning |
| INV-07 | Evidence before effect | Durable intent before high-impact dispatch, followed by recorded outcome | Receipt chain verification in CI |
| INV-08 | Kill-switch ≤ 1 s p99 | Revocation propagates to all enforcement points within budget | Drill tests with measured latency |
| INV-09 | Supply-chain pin | Tool and model versions pinned by signed AgentBOM; unsigned = deny | Admission controller + signature verification |
| INV-10 | Data zones respected | Source-provenance zones ensure only Zones 1 and 2 may instruct; Zone 3 is untrusted data that never instructs or authorises, monotonically taints the tree (`untrusted_content`), gates state-changing/code-exec calls and (with `sensitive_data`) external sinks behind approval, and is spotlighted | Spotlighting + taint propagation + injection boundary tests |

## Operational Requirements

- Record a passing test and its checked revision in Verified CI for each invariant before claiming coverage.
- Latency budgets are measured on the reference rig and published.
- Independent review required before any control is claimed as supported.
- Record the revision, conditions, and result for each release evaluation.

## Residual Risks (Must Be Documented)

- Adaptive prompt injection that stays within allowed tool calls (mitigated by behavior profiling — future).
- Provider-hosted tools that cannot be spotlighted (require higher approval bar).
- Quantum-resistant algorithms not yet mandatory (hybrid mode planned).

These invariants are the floor. Team policies may only strengthen them.
