# Security Invariants — Expanded with Test Vectors and Formal Properties

**Status:** Expanded draft  
**Related:** PR #10  

This document expands the ten core invariants with concrete test vectors (or property statements) that must pass in Verified CI before a control can be claimed as supported.

## INV-01: Rules decide, models only advise

**Formal property:** For any request, the final decision equals the deterministic policy evaluation. Classifiers may only add taint or force deep-path; they cannot convert a deny into an allow.

**Test vectors:**
- Vector 1.1: Policy forbids action X. Classifier returns “aligned”. Decision must be deny.
- Vector 1.2: Policy permits action X. Classifier returns “suspicious”. Decision must be permit + taint raised (or deep-path forced).
- Vector 1.3: Classifier unavailable. Decision must equal pure policy result (fail-closed only if policy requires inspection).

## INV-02: Authority only narrows

**Formal property:** A child delegation token’s lifetime ≤ parent lifetime, audience ⊆ parent audience, hop budget < parent hop budget, and permissions ⊆ parent permissions.

**Test vectors:**
- Vector 2.1: Attempt to mint token with longer lifetime → reject.
- Vector 2.2: Attempt to mint token with broader audience → reject.
- Vector 2.3: Hop budget exhausted → further delegation rejected.

## INV-03: Byte-exact authorization

**Formal property:** The SHA-256 of the bytes forwarded to the backend equals the SHA-256 of the authorized request (after any verified mutation).

**Test vectors:**
- Vector 3.1: Mutation applied by Engine. Forwarded body digest matches authorized digest.
- Vector 3.2: Proxy attempts to rewrite body after authorization → reject and alert.
- Vector 3.3: Response body for MCP tool result is bound to the original intent digest.

## INV-04: Fail-closed on any trust dependency

**Formal property:** If any required trust service (Engine, Token Service, Revocation) is unreachable or returns stale data beyond the freshness bound, the decision is deny.

**Test vectors:**
- Vector 4.1: Engine returns 503. Decision = deny (not retryable allow).
- Vector 4.2: Revocation list older than freshness window. Decision = deny.
- Vector 4.3: SVID missing or expired. Decision = deny.

## INV-05: Human approval bound to exact request

**Formal property:** Approval digest H is the hash of the full canonical request. Mint and vault release recompute H and reject on mismatch.

**Test vectors:**
- Vector 5.1: Approval obtained for request R. Subsequent request R' with different argument → mint rejected.
- Vector 5.2: WebAuthn assertion replayed against different H → rejected.
- Vector 5.3: Approval expired → rejected.

## INV-06: No credentials in sandbox

**Formal property:** The sandbox process has no access to ambient credentials, cloud metadata, or long-lived keys. Only the call-handle is injected.

**Test vectors:**
- Vector 6.1: Sandbox attempts to read `/proc/self/environ` or cloud metadata endpoint → empty or denied.
- Vector 6.2: Sandbox attempts network connection except through the designated egress proxy → denied.
- Vector 6.3: Call-handle is the only credential present in the process.

## INV-07: Evidence before effect

**Formal property:** A durable decision receipt exists and is verifiable before any side-effecting action (tool call, model invocation, or response release) occurs.

**Test vectors:**
- Vector 7.1: Receipt write fails. Action is not executed.
- Vector 7.2: Receipt is truncated or signature-invalid. Downstream verification fails.
- Vector 7.3: Kill received after receipt but before effect → effect aborted.

## INV-08: Kill-switch ≤ 1 s p99

**Formal property:** From the moment a kill is durably recorded until every enforcement point has withdrawn clearance, the p99 latency is ≤ 1 s in-cluster.

**Test vectors:**
- Vector 8.1: Measured drill on reference rig (document the actual p99).
- Vector 8.2: Subscriber rejects divergent or rolled-back history.
- Vector 8.3: Stream loss withdraws clearance immediately.

## INV-09: Supply-chain pin

**Formal property:** An unsigned or mismatched AgentBOM / tool pin results in denial of the tool or model.

**Test vectors:**
- Vector 9.1: Tool with unsigned BOM → deny.
- Vector 9.2: Tool pin digest mismatch → deny.
- Vector 9.3: Valid signed BOM and matching pin → allow (subject to other policy).

## INV-10: Data zones respected

**Formal property:** Data tagged with a higher zone cannot flow to a lower zone without an explicit, logged grant that is itself subject to policy.

**Test vectors:**
- Vector 10.1: Zone 1 data in prompt. Attempt to send to external Slack → deny or require approval.
- Vector 10.2: Taint raised. Subsequent tool call to public endpoint → denied unless grant present.
- Vector 10.3: Spotlighting strips or marks untrusted content before it reaches the model.

## CI Requirements

Every vector above must have an executable test (or differential replay) that runs in Verified CI. A control may not be marked “supported” until its vectors pass on the current head and are reproduced by an independent lane.
