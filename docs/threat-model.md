# Threat model: the TatarusGate decision core

**Scope.** This covers the code in this repository: the Engine (gates 4–8), the trust libraries and `tatarusctl`. The specification's own threat model covers the full deployment and is in [`spec/Architecture.md`](spec/Architecture.md#threat-model). Where a control depends on a component that does not exist yet, this document says so.

**Assumptions:**
- The enforcement point that embeds the Engine has already run gates 1–3: the caller is authenticated, the token is verified and the request is admitted.
- The Engine's ports (Token Service, WAL, backend, inspection) are reached over authenticated channels.
- The node's audit signing key is in memory only.

## Assets

1. **Authority.** What an agent may do: delegation tokens, call handles, approvals.
2. **Policy integrity.** The deciding rules, and the fact that any evaluation error denies.
3. **Evidence.** The receipt chain and checkpoints.
4. **Sensitive data** an agent reads, and the destinations it may send to.
5. **Approver attention.** A person asked too often stops reading.

## Trust boundaries

```mermaid
flowchart LR
    subgraph Untrusted
      M[Model / agent reasoning]
      C[Z3 content: web, email, tool results, partner agents]
      TS[Tool server descriptions]
    end
    subgraph EP[Enforcement point]
      E[Engine gates 4-8]
    end
    subgraph Trusted services
      TK[Token Service]
      W[(Receipt WAL)]
      P[Policy bundles, signed]
      R[Registry approvals]
    end
    M -->|tools/call| E
    C -->|responses| E
    TS -->|tools/list| E
    P --> E
    R --> E
    E -->|intent first| W
    E -->|mint| TK
    E -->|canonical bytes| B[(Backend)]
```

Everything to the left of the Engine is attacker-influenced. The model's output is untrusted input. Tool descriptions are untrusted until they match an approved pin.

## Ranked threats

Severity is the impact in a deployment that uses this core, with the ease of the attack path. Each row names the control, where it is enforced, the test that proves it, and the cheapest bypass considered.

| # | Threat | Severity | Control and where | Proof | Cheapest bypass considered; residual |
|---|---|---|---|---|---|
| T1 | Hijacked agent steered to move money or data (injection via Z3 content) | Critical | Taint rules: exfiltration (Z3 intake + sensitive data → external sink) and mutation (Z3 intake → any state change) hold the call for a person. `tatarus-dataflow/src/taint.rs`, applied in `engine.rs` `authorize`. | `engine.rs::exfiltration_rule_after_reading_untrusted_mail` | Launder the value through a Z2 channel. Argument provenance keeps the most trusted zone a value was seen in, so a Z3 value that the user retypes gains Z2. **Residual**, accepted by the spec; the tenant Z3 list covers values written to records. |
| T2 | Policy fails open on an evaluation error | Critical | Cedar silently skips an erroring policy (a `forbid` fails open). `compose.rs` checks the diagnostics before reading any decision and denies with `policy_error`. | `engine.rs::policy_errors_deny_and_advisor_outages_are_503_not_deny` | A type confusion in context. Covered by the same check. |
| T3 | Approval substitution: approve request A, send request B | Critical | `H` is recomputed over the request about to be sent, with the ticket's nonce and expiry, and compared in constant time. It covers arguments, target, tool pin, holding rules and bundle version. | `engine.rs::approval_covers_exactly_the_request_that_is_sent` | Change the request after gate 7. The Engine forwards only the canonical bytes it authorized. |
| T4 | Tool rug pull or poisoned description | High | Pins (`rfc8785-jcs-v2`). A drifted item is hidden and uncallable. The model sees the approved descriptor, never the live text. A listing older than `pinMaxAge` stops calls. | `pinning.rs`, `engine.rs::drifted_tool…` | A server that serves different listings to the gateway and to other clients. Out of scope: the gateway is the only path. |
| T5 | Parser differential: the gateway authorizes one meaning and the backend reads another | High | Strict parser: duplicate keys, lone surrogates, unsafe integers and trailing bytes are refused. The canonical bytes are what get forwarded. | `canon.rs`, `engine.rs::allowed_call_forwards_canonical_bytes…`, differential CI job | A backend that re-parses with different number semantics. Mitigated because integers beyond 2^53 are refused. |
| T6 | Duplicate execution of a high-impact call after a timeout | High | `outcome_unknown` (504) with the op id; never retried. The Token Service holds re-mints toward that target. | `engine.rs::no_answer_is_outcome_unknown…`, `held_mint…` | A client that retries with a new idempotency key. Caught as `PossibleDuplicate` by shape digest. |
| T7 | Evidence tampering or truncation | High | Hash chain plus Ed25519 signatures plus Merkle checkpoints. `tatarusctl receipts verify --checkpoint` detects edits and truncation. | `chain.rs`, `tatarusctl/tests/cli.rs` | The holder of the node key rewrites the tail before the next checkpoint. **Residual**: a window of up to 10 s, closed only when the Audit Ledger countersigns (WP-AU2). |
| T8 | Taint state lost or stale, so the tree looks clean | High | A missing, unsigned or older record counts as fully tainted. Read leases make sinks wait, then assume taint. A tree the Engine never opened counts as tainted. | `dataflow.rs`, `engine.rs::a_tree_without_a_taint_record…` | None found in the library. The authoritative watermark lives in the Token Service (WP-TS1). |
| T9 | Spotlight marker forgery: Z3 content closes its own block | Medium | Markers are an HMAC of a per-tree seed. Marker-shaped text is neutralised before marking. | `dataflow.rs::markers_are_stable_unforgeable…` | Spotlighting is hygiene, not a boundary. It is never the only control. |
| T10 | Revocation rollback or replay | High | Sequence numbers, equivocation detection, kill-wins, two-person lifts, snapshots never drop a held kill. | `revocation.rs` | Withhold heartbeats. The freshness ladder restricts, then denies. |
| T11 | Denial probing: map the policy from error text | Medium | Callers get a reason from a fixed list, the stage and a trace id. Rule ids stay in receipts. | `engine.rs::policy_denial_reveals_no_rule_text…` | Timing side channels. Not addressed (residual, low). |
| T12 | Approval fatigue or flooding | Medium | Throughput limits, duplicate joining, denial memory, suspension after 3 denials. | `approval.rs` | Many trees. The per-user and per-team hourly caps bound it. |
| T13 | Outage presented as a denial, or the reverse | Medium | Refusals, outages and unknown outcomes stay distinct all the way to the wire. | `engine.rs` | — |

## Findings in this code

These are open; each names its work package in [`work-packages.md`](work-packages.md).

**[Medium | High] The Engine fixes the agent's autonomy at L3.**
- Where: `crates/tatarus-engine/src/engine.rs`, `authorize` (`autonomy: Autonomy::L3`).
- Attack: today it is harmless. The only rule that reads autonomy is the mutation exemption, and that also needs `record_in_task_scope`, which the Engine hard-codes to `false`. Once task-scope checks land (WP-PO4), an L1 or L2 agent would get the additive-write exemption meant for L3+.
- Fix: carry the autonomy level from the verified token or the Registry into `Caller`, and add a test that an L2 agent writing in-scope records is held. This must land with or before WP-PO4.

**[Low | High] The dispatch intent records `revocation_list_seq: 0`.**
- Where: `engine.rs`, `dispatch`.
- Impact: reconciliation cannot prove which revocation list was in force at dispatch.
- Fix: pass the enforcement point's held list sequence in `ToolCall` (WP-EN1).

**[Medium | Medium] Taint holds name the subject (the user) as approver.**
- Where: `engine.rs` (`RULE_TAINT_EXFILTRATION`, `RULE_TAINT_MUTATION`).
- Attack: a user who is being socially engineered approves their own data leaving.
- The specification does not name the approver for taint holds. This is ledger question Q-3.

**[Low | High] Engine state is in memory.**
- Where: trees, provenance indexes and the in-process `ChainWal`.
- Impact: a restart loses taint (it then fails safe to "tainted") and needs a durable WAL for high-impact calls.
- Fix: WP-AU1 and WP-TS1.

**[Low | High] A re-encoded host escapes the tenant Z3 list.**
- Where: `crates/tatarus-dataflow/src/provenance.rs`, `normalize_url` and `is_host`.
- Attack:
  - A Z3 source writes a URL into a record, and the tenant Z3 list holds the URL's keyed hash.
  - Later, a tree that has taken in no Z3 content reads that record. Its fallback zone is therefore Z2.
  - Injected text in the record tells the model to send data to the same host, written another way: with a trailing dot, as a numeric IPv4 form (`0x7f000001`, `2130706433`, `127.1`), with percent-encoding, or as a non-ASCII host.
  - The rewritten value matches nothing, so it gets the Z2 fallback.
- Evidence: I verified this by reading the code, not with a test. `normalize_url` only lowercases, strips the default port and tidies the path. This is the cheap case of residual T1, where any transformation of a value defeats exact matching. A tree that has taken in Z3 content is unaffected, because an unmatched value then falls back to Z3 (`arg_zone`).
- Fix now:
  - Canonicalise the host before hashing: strip one trailing dot, decode percent-encoding, and parse every IPv4 literal form to dotted-quad, as WHATWG URL host parsing does.
  - Refuse non-ASCII hosts.
  - Add regression tests for each form.
- Structural fix: an egress allowlist at the sink that compares the resolved address, not the string.
- Owner: `tatarus-dataflow`, once the per-crate split (item B in #1) is agreed.

**[Low | Medium] The CI interop job installs Symbiote's Python dependencies without hashes.**
- Where: `.github/workflows/ci.yml`, job `interop`. The Symbiote commit is pinned; its dependencies resolve within version ranges.
- Impact: the job has a read-only token and no secrets, so a compromised dependency could only fake a pass on that job.
- Fix: install from Symbiote's hash-locked requirements file once it publishes one for this use.

## Residual risk accepted by the specification

- Pasted text stays Z2 by default (`pastedContent: keep`).
- Spotlighting and classifiers are probabilistic.
- The tamper window before a checkpoint.
- A Z3 value retyped by a user gains Z2.

## Open questions that would change this model

See [`work-packages.md`](work-packages.md):
- Q-3: approver for taint holds.
- Q-4: JSON-RPC code for outages.
- Q-5: whether gate 8 withholding should be 403 or 502.
