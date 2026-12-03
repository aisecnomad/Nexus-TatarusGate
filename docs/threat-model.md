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
| T7 | Evidence tampering or truncation | High | Hash chain plus Ed25519 signatures plus Merkle checkpoints. `tatarusctl receipts verify --checkpoint` detects edits and truncation. | `chain.rs`, `tatarusctl/tests/cli.rs` | The holder of the node key rewrites the tail before the next checkpoint. **Residual**: a window of up to 10 s, closed only when the Audit Ledger countersigns (WP-AU2). A small-order node key needs no holder at all (open finding below). |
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

**[Medium once keys can be enrolled; Low today | High] An Ed25519 public key may be a small-order point, which verifies signatures nobody made.**
- Where: `crates/tatarus-crypto/src/lib.rs`, `Ed25519PublicKey`. The field is public, `from_spki_der` checks only the DER prefix and the length, and `verify` calls RFC 8032 verification, which does not exclude these keys.
- Attack: someone who gets a small-order point trusted as a key can produce signatures under it without any private key. If that key is a node audit key, anyone can then write receipts and checkpoints that verify (T7), and the node's operator can deny every receipt. If it is a lift signer's key, anyone can sign as that person, so a two-person lift needs only one.
- Today every key enters through trusted configuration: `KeyRing::trust`, `pin_list_key`, `authorise_lift_signer`, the freshness key list and `tatarusctl receipts verify --key`. No path takes a key from a message, and node-key enrolment does not exist yet. The rating rises to Medium when node-key enrolment (WP-AU2) or the enrolled-key list that the Revocation service distributes (WP-RV1; specification, *Security state is signed, not tagged*) lands.
- Evidence:
  - Reported by session 015EESHw in [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7391842544).
  - I reproduced it at `b76f9f6` with a scratch test that I then deleted. With the identity point (`01 00 … 00`) as the key, the signature `01 00 … 00 ‖ 00 … 00` verified 2,000 of 2,000 random messages. With the order-4 point `00 … 00`, it verified 497 of 2,000.
  - Inferred, not tested: a non-canonical spelling of a point (y ≥ p) gives a second key id for the same key.
- Fix now:
  - Make the field private.
  - Refuse the eight small-order points, and their non-canonical and sign-bit spellings, in every constructor.
  - Add a regression test that builds each refused encoding and expects `BadKey`. It must fail before the change and pass after it.
  - 015EESHw's `is_small_order_ed25519` (`crates/tatarus-crypto/src/sig/public.rs` on their branch) already does this.
- Structural fix: enrolment requires proof of possession over a fresh challenge, and keeps the constructor check. Proof of possession alone is not enough, because a small-order key passes it without a private key.
- Owner: lands when the decision crates move onto the shared foundation (item B in #1), which already refuses these keys. If B is not settled before enrolment work starts, apply the fix-now change here first.
- Maps to: CWE-347.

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

**[Low | High] An ES256 public key is not checked to be on the curve until it verifies something.**
- Where: `crates/tatarus-crypto/src/lib.rs`, `Es256PublicKey::from_uncompressed` and `from_coordinates`. They check only lengths and the `0x04` byte.
- Impact: verification still fails closed, because `aws-lc-rs` rejects the point at first use. A bad key is found then rather than when it is loaded, and `x()` and `y()` (and a JWK thumbprint built from them) can describe a point that is not on the curve.
- Evidence: I read the code. 015EESHw measured 15,027 of 20,000 random 65-byte strings accepted as keys, none of which verified a signature.
- Fix: parse the point once in the constructor with `aws_lc_rs::signature::ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)`, and refuse it if that fails. Same owner and timing as the Ed25519 finding above.
- Maps to: CWE-20.

**[Low | High] Canonical output is not always a fixed point, and numbers above 2^53 written with a decimal point or an exponent are rounded silently.**
- Where: `crates/tatarus-canon/src/number.rs`, `Number::from_valid_lexeme`. It refuses an integer literal beyond ±(2^53 − 1), but it accepts any finite value written with `.`, `e` or `E` and canonicalises the double.
- Impact:
  - `1e17` and `1e20` canonicalise to `100000000000000000` and `100000000000000000000`. This parser refuses both, because each is an integer literal above 2^53 − 1. A component that re-parses the forwarded canonical bytes would refuse what the Engine authorized. Examples are the Token Service recomputing `H` and a receipt verifier. The failure is a refusal, not a bypass.
  - `9007199254740993.0` canonicalises to `9007199254740992`. Two different values share one canonical form, so an identifier written that way reaches the backend changed. The Engine authorizes and forwards the same rounded bytes, so authorization and dispatch still agree. This is the defect reported in PR #3's `pkg/jcs` ([#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7393061185)), reached through a different spelling.
- Evidence:
  - I verified this with a scratch probe at `69ac5fb`, which I then deleted.
  - `[1e17]` → `[100000000000000000]`, and the output is refused on re-parse. The same holds for `1e20`.
  - `[9007199254740993.0]` → `[9007199254740992]`, and the output is refused on re-parse.
  - `[1e+21]` → `[1e+21]`, a fixed point. The pinned Symbiote vector needs this case.
  - PR #3's Go `jcs` at `c394002` has a different hole: `[1152921504606846976]` (2^60) is accepted, written as `[1152921504606847000]`, and refused on re-parse.
  - Not verified: 015EESHw's crate agreed with this one on all 303,575 inputs it compared, so it probably shares these behaviours.
- Fix, as one rule for every implementation:
  - Above 2^53 − 1 in magnitude, accept a number only if both the exact value of the input and the exact value of its canonical (ECMAScript) output equal the double.
  - This keeps `1e+21`, `1e17` and `9007199254740994`. It refuses `9007199254740993`, `9007199254740993.0`, `1e23` and 2^60 in either spelling.
  - Every accepted value is then a fixed point, and no consumer, whether it reads doubles or exact decimals, sees a different value.
  - No new dependency is needed: every double at or above 2^53 is an integer, so the comparison works on digit strings.
- Verify: a shared vector table with these cases, plus a property test that `canonicalize(canonicalize(x)) == canonicalize(x)` for every accepted input.
- Owner: `tatarus-canon` under item B (015EESHw). It lands with the move.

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
