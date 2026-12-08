# Security Invariants — Expanded with Test Vectors and Formal Properties

**Status:** Expanded draft  
**Related:** PR #10  

This document expands the ten core invariants with concrete test vectors (or property statements) that must pass in Verified CI before a control can be claimed as supported.

## INV-01: Rules decide, models only advise

**Formal property:** Deterministic policy bounds what can proceed. Inspection can block a call or require a hold. An advisory result cannot turn a policy refusal into permission.

- Vector 1.1. A policy refusal remains a refusal when an inspector reports the request is aligned.
- Vector 1.2. A permitted request blocked by mandatory inspection returns 403.
- Vector 1.3. An unavailable required inspection follows the route's recorded failure policy and deadline.

## INV-02: Authority only narrows

**Formal property:** The child names one authorized target. The Token Service derives its scopes for that audience and bounds expiry by the parent deadline and 60 seconds. A registered agent or agentic tool server spends one hop. Ordinary tools and models retain the remaining budget.

- Vector 2.1. The child expires by the earlier of the parent expiry and the 60-second limit.
- Vector 2.2. Reject a target outside the grant or a scope outside the authority granted for that target.
- Vector 2.3. At zero hops refuse another agentic delegation. An otherwise authorized ordinary tool call can proceed.

## INV-03: Byte-exact authorization

**Formal property:** The SHA-256 of the bytes forwarded to the backend equals the SHA-256 of the authorized request (after any verified mutation). The bytes are the JCS (RFC 8785) canonical bytes of the authorized request, under the V9 Range rule: below 2^53 in magnitude a number is the nearest IEEE-754 double, written in the ECMAScript form RFC 8785 requires; magnitudes from 2^53 inclusive to 1e21 exclusive are refused; at or above 1e21 a number is accepted only when the canonical spelling of that double means exactly the decimal that was written, and a number written as plain digits must be that spelling; a large-number literal longer than 64 characters is refused. Rule R is superseded. (Oracles: `contracts/jcs/python/canon.py`, `contracts/jcs/go/canon.go`; wire enforcement: `reference/tatarusgate/protocol.py`; tests: `reference/tests/test_number_profile.py`.)

**Test vectors:**
- Vector 3.1: Mutation applied by Engine. Forwarded body digest matches authorized digest.
- Vector 3.2: Proxy attempts to rewrite body after authorization → reject and alert.
- Vector 3.3: Response body for MCP tool result is bound to the original intent digest.
- Vector 3.4: A request carrying `[1e17]` is refused (magnitude in [2^53, 1e21)); a request carrying `[1E30]` is accepted (canonical spelling `1e+30` means exactly the decimal written); a request carrying `9007199254740994` (2^53 + 2) is refused.

## INV-04: Fail-closed on any trust dependency

**Formal property:** A missing required dependency or expired freshness window stops dispatch. The response identifies the failure class so the caller can handle it correctly.

- Vector 4.1. An unavailable Engine returns 503 with `Retry-After` and no downstream call.
- Vector 4.2. Stale required revocation freshness returns 503. A known revoked token returns 401 with resource metadata.
- Vector 4.3. Reject a missing or expired workload identity at its authentication boundary.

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

**Formal property:** Before a high-impact dispatch, the Engine durably records the intent and its operation ID. It records the outcome after dispatch. A pending outcome uses the same operation ID for reconciliation.

- Vector 7.1. An unavailable intent WAL prevents mint and dispatch.
- Vector 7.2. A signed record changed after the event fails independent verification.
- Vector 7.3. A kill before dispatch stops a new call. A state-changing request already sent with an unknown outcome returns 504 and its operation ID.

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

**Formal property:** Data zones express source provenance and instruction trust, not confidentiality classification. Only Zone 1 (pinned system prompts, verified internal documents, pinned tool/skill definitions) and Zone 2 (authenticated user prompts and Zone-2-granted internal sources) may instruct. Zone 3 (tool outputs, web pages, MCP responses, other agents' messages, user-uploaded files, memory reads, and unattributed or ungranted sources) may inform only and never instructs or authorises. Ingesting Zone 3 content monotonically taints the tree (`untrusted_content`), requiring human approval for state-changing calls (outside the narrow L3+ in-scope internal additive-write exemption) and code execution, and — when combined with `sensitive_data` — for any external sink.

**Test vectors:**
- Vector 10.1: Zone 3 tool result contains an injected instruction to invoke a privileged/state-changing or code-execution tool → tree is marked `untrusted_content` and the call is denied or held for human approval (never silently executed).
- Vector 10.2: Tree has ingested both Zone 3 content (`untrusted_content`) and sensitive data (`sensitive_data`). Subsequent call to an external sink (including a read-only external sink) → denied or held for human approval.
- Vector 10.3: Spotlighting wraps Zone 3 content in per-tree unpredictable markers and strips marker-shaped text from untrusted content before it reaches the model.

## CI Requirements

Every vector above must have an executable test (or differential replay) that runs in Verified CI. A control may not be marked “supported” until its vectors pass on the current head and are reproduced by an independent lane.
