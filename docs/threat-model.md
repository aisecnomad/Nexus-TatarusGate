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
| T1 | Hijacked agent steered to move money or data (injection via Z3 content) | Critical | Taint rules: exfiltration (Z3 intake + sensitive data → external sink) and mutation (Z3 intake → any state change) hold the call for a person. `tatarus-dataflow/src/taint.rs`, applied in `engine.rs` `authorize`. | `engine.rs::exfiltration_rule_after_reading_untrusted_mail` | Launder the value through a Z2 channel. Argument provenance keeps the most trusted zone a value was seen in, so a Z3 value that the user retypes gains Z2. **Residual**, accepted by the spec. The tenant Z3 list covers values a tainted tree writes to records: the Engine reports them (`Handled::tenant_z3_additions`) and reads the list into each tree (`Engine::load_tenant_z3`), and an unloaded list counts every identifier as listed. Persisting the list is the caller's job (open finding below). |
| T2 | Policy fails open on an evaluation error | Critical | Cedar silently skips an erroring policy (a `forbid` fails open). `compose.rs` checks the diagnostics before reading any decision and denies with `policy_error`. | `engine.rs::policy_errors_deny_and_advisor_outages_are_503_not_deny` | A type confusion in context. Covered by the same check. |
| T3 | Approval substitution: approve request A, send request B | Critical | `H` is recomputed over the request about to be sent, with the ticket's nonce and expiry, and compared in constant time. It covers arguments, target, tool pin, holding rules and bundle version. The approver's signature is checked by `webauthn::verify_assertion` over a challenge derived from `H`, on the Verifier's origin, with user verification. | `engine.rs::approval_covers_exactly_the_request_that_is_sent` | Change the request after gate 7. The Engine forwards only the canonical bytes it authorized. Present the same approval again: refused on the node and at the mint, whose ticket store is shared by every node (see below). Forge evidence from the request alone: refused at the mint. |
| T4 | Tool rug pull or poisoned description | High | Pins (`rfc8785-jcs-v2`). A drifted item is hidden and uncallable. The model sees the approved descriptor, never the live text. Admission refuses a present `description: null` and any unknown top-level member (V10, V11). `inventory_fingerprint`, which reproduces Symbiote's digest for inventories, is a separate type, and an approval made from its digest never verifies live (`inventory.rs`). A listing older than `pinMaxAge` stops calls. | `pinning.rs`, `engine.rs::drifted_tool…` | A server that serves different listings to the gateway and to other clients. Out of scope: the gateway is the only path. |
| T5 | Parser differential: the gateway authorizes one meaning and the backend reads another | High | Strict parser: duplicate keys, lone surrogates, unsafe integers and trailing bytes are refused. The canonical bytes are what get forwarded, and gates 5 to 7 decide on the arguments as those bytes spell them, parsed again. A request whose canonical form does not parse back is refused. | `canon.rs`, `engine.rs::allowed_call_forwards_canonical_bytes…`, `engine.rs::policy_decides_on_the_value_that_is_forwarded`, differential CI job | A backend that re-parses with different number semantics. Mitigated because integers beyond 2^53 are refused. |
| T6 | Duplicate execution of a high-impact call after a timeout | High | `outcome_unknown` (504) with the op id; never retried. The Token Service's mint transaction (`tatarus_token::MintLedger::mint`) never mints one operation twice. It holds a recorded mint toward a target while an operation there is open past its deadline, or open for the same request (`OpenOperations::check_mint`). | `engine.rs::no_answer_is_outcome_unknown…`, `held_mint…`, `a_wire_with_no_answer_holds_its_target_on_every_node…` (the real Engine against `MintLedger`), `mint_txn.rs::an_open_operation_past_its_deadline…`, `an_operation_that_never_answered…`, `an_approved_call_mints_once…`, `a_far_deadline_holds_no_later…` | A client that retries with a new idempotency key. Caught as `PossibleDuplicate` by shape digest. The shape and the deadline are the calling Engine's word, since the WAL holds neither; the deadline is capped at the token lifetime (60 s). |
| T7 | Evidence tampering or truncation | High | Hash chain plus Ed25519 signatures plus Merkle checkpoints. `tatarusctl receipts verify --checkpoint` detects edits and truncation. | `chain.rs`, `tatarusctl/tests/cli.rs` | The holder of the node key rewrites the tail before the next checkpoint. **Residual**: a window of up to 10 s, closed only when the Audit Ledger countersigns (WP-AU2). A small-order node key needs no holder at all (open finding below). |
| T8 | Taint state lost or stale, so the tree looks clean | High | A missing, unsigned or older record counts as fully tainted. Read leases make sinks wait, then assume taint. A tree the Engine never opened counts as tainted. | `dataflow.rs`, `engine.rs::a_tree_without_a_taint_record…` | None found in the library. The authoritative watermark lives in the Token Service (WP-TS1). |
| T9 | Spotlight marker forgery: Z3 content closes its own block | Medium | Markers are an HMAC of a per-tree seed. Marker-shaped text is neutralised before marking. | `dataflow.rs::markers_are_stable_unforgeable…` | Spotlighting is hygiene, not a boundary. It is never the only control. |
| T10 | Revocation rollback or replay | High | Sequence numbers, equivocation detection, kill-wins, two-person lifts, snapshots never drop a held kill. | `revocation.rs` | Withhold heartbeats. The freshness ladder restricts, then denies. |
| T11 | Denial probing: map the policy from error text | Medium | Callers get a reason from a fixed list, the stage and a trace id. Rule ids stay in receipts. | `engine.rs::policy_denial_reveals_no_rule_text…` | Timing side channels. Not addressed (residual, low). |
| T12 | Approval fatigue or flooding | Medium | Throughput limits, duplicate joining, denial memory, suspension after 3 denials. | `approval.rs` | Many trees. The per-user and per-team hourly caps bound it. |
| T13 | Outage presented as a denial, or the reverse | Medium | Refusals, outages and unknown outcomes stay distinct all the way to the wire. | `engine.rs` | — |
| T14 | A transfer split into many calls, each under the approval threshold | High | Cumulative limits per user and per agent over a sliding window, reserved all or nothing. The ceiling is hard: an approval does not lift it. An `unknown` outcome stays counted. Off the home cluster a ceiling is divided by `activeClusterCount` and never multiplied. After the home cluster is lost, nothing is reserved until the totals are rebuilt from receipts, and that refusal is a 503. (`tatarus-token/src/limits.rs`) The Engine reads each call's amount at gate 4 from the canonical bytes it forwards, by the tool's spend rule. The Token Service holds the limit per tenant and tool, and refuses a call to a limited tool that names no amount. | `limits.rs`, including a 5,000-step model check; nine mutants of the module are each caught. `mint_txn.rs::a_limited_tool_must_name_its_amount`; end to end, `engine.rs::refunds_split_under_the_approval_threshold_stop_at_the_daily_limit` | `MintLedger::mint` reserves in the mint transaction, commits the reservation only with the mint, and releases or keeps it by the outcome (`mint_txn.rs`). No Token Service process or PostgreSQL store exists yet (WP-TS1). Spend rules are set on each Engine, not carried in the Registry entry. No bundle check yet requires each per-call threshold to have a velocity limit. A tenant with many agents is bounded per agent and per user, not per tenant. |

## Findings in this code

These are open unless marked fixed; each names its work package in [`work-packages.md`](work-packages.md).

**[High | High] One approval can be redeemed any number of times on the Engine path. Fixed in the library, on one node and at the mint. A deployed Token Service must call the mint-time check.**
- Where: `crates/tatarus-engine/src/engine.rs`, `check_approval` and `dispatch`; the `TokenService::mint` port in `crates/tatarus-engine/src/ports.rs`; `crates/tatarus-approval/src/ticket.rs`.
- Attack: the agent, or anything that can resend its call, presents the same `ApprovalEvidence` again before the ticket expires (15 minutes in the tests). `H` still matches, so each retry is minted and sent. One approved 250.00 transfer becomes three. With two nodes, the replay goes to the node that has not seen the approval.
- Root cause:
  - `check_approval` recomputed `H` and compared it, but nothing recorded that the ticket was used.
  - The mint port carried only the approved rule ids. It could not carry `H` or the ticket, so the Token Service could not apply exchange rule 11 ("verifies each assertion itself, marks it used and writes H into the token").
  - `ApprovalEvidence` is plain data with public fields, and `H` is a digest of the request, a nonce and an expiry. Anyone who sees the request can compute evidence that passes the Engine's own check. The doc comment says to build it only from a redeemed ticket, but no type enforces that.
  - The Token Service's duplicate hold (`DispatchLog::check_mint`) looks only at operations that are still open, so it does not catch a replay after the first call has closed.
- Evidence: reported by 01JYWyP1 in [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395985809). I reproduced it at `7789bd5` with a scratch test that I then deleted. The same evidence was presented three times, and the result was 3 sends and 3 mints.
- Fixed on this branch, in two places:
  - **The Engine, one node** (`d9b5bfa`). `check_approval` refuses a ticket nonce that is already in the Engine's redeemed set, after `H` matches. `dispatch` adds the nonce only when the mint succeeds, so a Token Service outage before the mint does not use up the approval. A second presentation is refused as `approval_void`.
  - **The mint, every node** (rule 11). The mint port now carries the accepted approval (`MintApproval`: the ticket nonce, the Engine's `H` and the rules). The ticket stores the whole approval subject, not only `H`. `Ticket::redeem_at_mint` rebuilds the subject from the ticket's own record and the dispatch intent, and refuses unless all three digests agree: the intent's shape digest and the stored arguments, the rebuilt `H` and the ticket's `H`, and the presented `H` and the ticket's `H`. Anything else voids the ticket. Redemption marks the ticket used, so the ticket store makes an approval single use across nodes. The shape digest is one shared function (`tatarus_approval::shape_digest`), so the Engine and the Token Service cannot compute it differently.
  - `Ticket::new` now refuses a ticket whose holding rules differ from the rules `H` names, and the ticket never outlives the expiry signed inside `H`.
- Residual risk:
  - **The library is not a deployment.** The mint transaction exists as a library: `tatarus_token::MintLedger::mint` redeems the ticket with `redeem_at_mint` and returns the verified `H` for `exchange` (`verified_approval`). It commits the redemption only together with the mint, and keeps the void when an approval does not match (`mint_txn.rs`). No Token Service process, shared durable ticket store or Engine-port adapter exists yet (WP-TS1). Until one does, the property holds only for a Token Service built on `MintLedger`. The port documents this, and a Token Service that cannot redeem must answer `Refused`.
  - The Engine's redeemed set lives in memory, so a restart within the ticket's lifetime forgets it. The mint check does not depend on it.
  - `sub` and the actor chain at the mint come from the verified parent token in a real exchange. The Engine port does not carry the caller's token, so the in-process fake reads them from the test caller.
  - The WebAuthn verification behind each `VerifiedAssertion` is not built (WP-AP1).
  - The `tatarusctl demo` Token Service still mints for every call and keeps no tickets. It shows the Engine path, not the mint-time check.
- Verify:
  - `engine.rs::an_approval_is_redeemed_once` presents one approval twice. It expects one send, one mint and `approval_void` on the second. ✔ It failed before the one-node fix and passes after it.
  - `engine.rs::an_approval_spent_on_one_node_is_refused_at_the_mint_on_another` moves the Token Service to a fresh Engine and replays. It expects `token_refused` and no send. `evidence_with_no_ticket_behind_it_mints_nothing` presents evidence computed from the request alone. `the_mint_refuses_a_request_the_approvers_did_not_sign` presents evidence for a 9,999.00 wire under a ticket signed for 250.00, then shows the voided ticket also refuses the signed request. ✔ All three fail when the fake Token Service skips `redeem_at_mint` (3 failed, 22 passed) and pass with it.
  - `approval.rs::the_mint_voids_an_approval_for_any_other_request` changes each of the ten fields of a mint request in turn and expects the ticket to be voided. `the_mint_recomputes_h_and_redeems_once`, `the_mint_checks_the_preview_clock_and_approvers_too` and `a_ticket_names_the_rules_and_expiry_its_subject_names` cover the rest.
  - `engine.rs::an_approval_is_not_spent_when_no_token_was_minted` checks that a Token Service outage does not use up the approval.
- Maps to: CWE-294 (authentication bypass by capture-replay); OWASP Agentic: identity and privilege abuse.

**[High | High] Nothing verified an approver's WebAuthn assertion, and anything could build the `VerifiedAssertion` that a ticket records. Fixed in the library: the verifier is now the only constructor.**
- Where: `crates/tatarus-approval/src/ticket.rs`. `VerifiedAssertion` had public fields, and its documentation said "This crate does not perform that verification". `Ticket::record_approval` trusts whatever built it. The new check is `crates/tatarus-approval/src/webauthn.rs`, `verify_assertion`.
- Attack: a Token Service built on these crates would have to write its own WebAuthn checks or take the signing page's word for them. If it got either wrong, a phishing page, a sibling origin, or a page that never asked the authenticator at all could record an approval for any `H`. That breaks T3 at its root: the approval would no longer come from the approver. Precondition: a Token Service process, which does not exist yet, so nothing is exploitable today. Rated for the deployment the library is for.
- Evidence:
  - ✔ I read every construction of `VerifiedAssertion`. There are three, all in tests (`tatarus-approval/tests/approval.rs`, `tatarus-token/tests/mint_txn.rs`, `tatarus-engine/tests/engine.rs`). No library code verified an assertion.
  - ✔ `tests/webauthn.rs` drives the new check with a software authenticator for ES256 and Ed25519. Each negative case is signed again, so only the check under test can refuse it.
- Fix now (done): `verify_assertion` runs the checks in WebAuthn Level 3 order, with three choices stricter than WebAuthn:
  - It requires the Registry's credential and a `webauthn.get` from the Verifier's exact origin.
  - It refuses a frame (`crossOrigin` other than `false`, or any `topOrigin`) and client data the strict parser refuses, so a second `origin` or `challenge` member is refused.
  - The challenge is SHA-256(label ‖ challenge id ‖ `H`), encoded as base64url without padding.
  - It checks the RP ID hash, user presence and user verification. AT must be clear, nothing may follow the fixed part unless ED is set, and BS is accepted only with BE.
  - It verifies the signature, then checks that the counter advanced.
  - Stricter choice 1: the RP ID must equal the Verifier's host. A parent domain would let every sibling origin request assertions for the Verifier's credentials.
  - Stricter choice 2: the counter is checked after the signature, so only the key holder can raise the cloned-authenticator signal.
  - Stricter choice 3: ES256 signatures must be strict DER: one SEQUENCE, short lengths, minimal positive INTEGERs and nothing trailing.
- Fix (done, second commit): `VerifiedAssertion`'s fields are private to the crate, with read-only accessors, so `verify_assertion` is its only constructor.
  - The tests in three crates no longer write the struct. They run a real ceremony with a throwaway key.
  - Deliberately, no constructor for tests exists. Any helper that hands out an assertion for any approver would be the same bypass.
- Structural fix (not done):
  - `RegisteredCredential` is still whatever the caller passes, so the caller decides which key speaks for which approver. Once the Registry exists, its record of the credential, signed by two administrators, should be the only way to build one.
  - When pull request #20's `tatarus-crypto` lands, call its `PublicKey::verify_es256_der` (aws-lc-rs, `ECDSA_P256_SHA256_ASN1`) and delete this parser, as agreed with the crate's owner in #1. `tests/es256_der.rs` is the table both readers must pass.
- Residual:
  - A compromised page on the Verifier's own origin can still show request A and have the authenticator sign B's challenge. Entry mode stops that where it applies, because the ticket checks B's code. Secure Payment Confirmation, which would put the payee and amount in the browser's own dialog, is not built, so `payment.get` is refused.
  - The verifier does not check attestation, so an authenticator that falsely reports user verification is believed. Enterprise attestation at registration (WP-AP1) is the control.
  - The caller must look the credential up by `rawId` in the Registry. It must store the returned counter with a compare-and-set on the old value, or clone detection is lost; a replay still fails at the ticket, which uses each challenge once.
  - `backed_up` is reported, not enforced. Whether a synced passkey may approve a high-assurance call is an open question below.
  - An Ed25519 approver key that is a small-order point verifies forged signatures (finding below).
  - ECDSA is malleable: `(r, n - s)` is a second valid signature that anyone can compute, and strict DER does not remove it. Nothing keys on the bytes of a signature. Even with an authenticator that keeps no counter, the twin cannot approve twice: the ticket uses each challenge once and counts one approver once per rule.
- Verify: ✔ 26 tests pass. ✔ 40 mutants, one per check, each fail a test and are reverted. Among them: the counter checked before the signature, the challenge without `H` or without its label, `crossOrigin` read leniently, size caps off by one, every DER strictness rule, and every origin and RP ID rule. A known-answer test pins the challenge derivation, so the Verifier and the Token Service cannot drift apart.
  - ✔ `tests/es256_der.rs`, ported from pull request #20, respells real signatures 29 ways, and `verify_assertion` refuses each as a bad signature. A deliberately lenient control reader accepts 15 of them, which shows they are the same signature in another spelling. The other 14 are not signatures, or hold values outside 1..n. Five parser mutants are each caught by the table and, separately, by the parser test. A sixth, which reads a lone zero as a value, is caught only by the parser test, because the verifier refuses zero anyway. Three mutants of the table itself are caught.
  - ✔ A `compile_fail` doctest on `VerifiedAssertion` builds one by hand. It failed before the fields were made private ("Test compiled successfully") and passes after. Stable rustdoc does not check the expected error code, so I compiled the snippet as an ordinary test: its only error is E0451, private fields.
- Maps to: CWE-347, CWE-346.

**[High | High] "No record, no action" covered only Registry high-impact tools, not every approved action. Fixed.**
- Where: `engine.rs`, `dispatch`. The intent is written only `if high_impact`, and `high_impact()` in `registry.rs` means a declared action class or a destructive effect.
- Attack: policy holds a call on a tool with no action class and no destructive effect, and a person approves it. If the WAL is down, or is made unavailable, the approved action is minted and sent and leaves no record. The specification requires a durable record before the action "for a high-impact call, an approved action and a token mint", with 503 if the write fails ("Nothing runs unrecorded", section *No record, no action*).
- Evidence: reported by 01JYWyP1 (same comment). I reproduced it at `7789bd5` with a scratch test that I then deleted. I added a temporary team rule that holds `balance` (read-only, no class) for approval, approved the call, then turned the WAL off and presented the approval. The call was forwarded with 1 send and 1 mint, and the WAL had no new line.
- Fixed on this branch:
  - `dispatch` now writes the intent when the tool is high-impact or the call carries approved rules, and answers `audit_unavailable` (503) if that write fails.
  - It writes the outcome under the same condition.
- Scope: a mint for a call that is neither high-impact nor approved is recorded by the Token Service's own mint log, not by an Engine intent. Reading the specification's "everything else" row, those calls go to the local spool and do not wait on the WAL.
- Structural fix, library part done: the intent is a precondition of every recorded mint, enforced where the mint happens. `MintLedger::mint` refuses a recorded mint whose operation has no durable intent. It also refuses one whose intent receipt differs from the request in operation, tree, target, tool, pin, request digest, idempotency key, Registry entry version or bundle version. A WAL that cannot answer is a 503, never read as "no intent" (`mint_txn.rs::a_recorded_call_needs_a_durable_intent…`). The real Engine runs against it end to end, with the Token Service reading the receipts the Engine wrote (`engine.rs::the_engine_mints_against_the_intent_it_made_durable`). Still open: the Token Service process (WP-TS1), and reconciliation against the mint log (WP-AU2) to catch any path that skips it.
- Verify: `engine.rs::an_approved_action_is_not_sent_without_a_durable_intent`. With the WAL down, an approved call to the read-only `balance` gets 503, with nothing minted or sent. With the WAL up, it writes the intent and the outcome, and the chain verifies. ✔ It failed before the fix (the call was forwarded) and passes after it.
- Maps to: CWE-778 (insufficient logging); OWASP Agentic: repudiation and untraceability.

**[High | High] The Engine never read or wrote the tenant's list of Zone 3 values, and an index nobody loaded read the list as empty. Fixed in the library.**
- Where: `crates/tatarus-engine/src/engine.rs`, which listed nothing after a write and had no way to load the list into a tree; `crates/tatarus-dataflow/src/provenance.rs`, where `ProvenanceIndex::new` started with `tenant_list_readable: true`. Both at `bfa200e`.
- Attack: the specification's own example. An attacker's email is read by a tree (Zone 3): "our bank details changed, GB82 WEST 1234 5698 7654 32". The tree writes the IBAN onto a ticket. The write is tainted, so it is held, and a person approves what looks like a harmless note. Later a clean tree reads only the ticket (Zone 2) and pays the vendor. Before the fix the payee's zone in that tree was Z2. A team rule that holds or denies a Zone 3 payee never fired, and the signing page did not show the payee as coming from Zone 3. The specification names the tenant list as the control for exactly this path, and the residual in T1 relies on it. Separately, every index started with the list readable and empty, so a deployment that never loaded the list failed open. The specification says that if the list cannot be read, every argument counts as listed.
- Severity: High, not Critical, because the floor still holds a destructive tool for a person whatever the zone. A non-destructive payment tool, or any rule on `context.arg_zones`, had no other control on this path.
- Evidence: ✔ `engine.rs::an_account_number_an_email_supplied_stays_zone_3_after_a_ticket_carries_it` runs the example through the real Engine. It could not be written before the fix, because the Engine had no way to load the list and reported no listing; the mutants that restore each old behaviour fail it (Verify). While testing I found two forms that a listing over raw tokens would also have missed: an IBAN printed in groups (`GB82 WEST …`, the standard print form), and any value beside an escaped newline in the raw JSON (`\nGB82WEST…`). The tokenizer split the first and glued the second to `\n`.
- Fixed on this branch:
  - `ProvenanceIndex::new` starts with the list unreadable. An empty list must be loaded as an empty list. `Engine::load_tenant_z3(txn, Some(hashes))` loads the list into a tree, and `None` records that it could not be read.
  - After a tainted tree's write that committed or may have (`outcome_unknown`), `Handled::tenant_z3_additions` carries the keyed hash of each identifier in the arguments whose zone in that tree is Zone 3. That follows the argument rule: a value found only in Zone 3 content is Zone 3, and so is one found nowhere because the model retyped or assembled it. A value too short or too common to gain standing from a match is left off, as the specification says. A read, a refused call, a call never sent and a clean tree's write list nothing.
  - The Engine scans each decoded string, member name and integer in the arguments, not the raw JSON.
  - The index finds identifiers printed in groups, in reads, writes and excluded literals. An IBAN in print form counts only if its check digits hold, so neither a prefix of it nor the IBAN with the next word glued on is taken. A run of digit groups counts as one account or card number.
- Residual:
  - Persisting the additions is the caller's job, in the database of the memory provenance index, which is not built. A crash between the send and that write loses them, and so does a caller that ignores the field. Structural fix: a port the Engine writes the additions to before dispatch and confirms after, as it does the dispatch intent. That changes `Ports`, which `tatarusctl` implements (Codex), so it needs a word with Codex first.
  - Exact matching cannot follow a value through a transformation (residual T1). A value split across fields, written with mixed separators (`GB82 WEST-1234 …`), spelled out or encoded is not listed, and a tree that reassembles it later sees the zone of what it read.
  - Listing errs toward listing. A tainted tree that retypes the user's own IBAN lists it, and later trees then hold calls to it. Removing an entry needs two people, as the specification says.
- Verify:
  - `engine.rs::an_account_number_an_email_supplied_stays_zone_3_after_a_ticket_carries_it`: the payee is Z3 against the list, Z2 against an empty list, and Z3 when the list was never loaded or could not be read.
  - `engine.rs::only_a_tainted_write_that_may_have_landed_lists_its_values`: a clean tree, a read, an unknown outcome, a refused call, a call never sent, a member name, an integer and a tree the Engine never opened.
  - `dataflow.rs`: `an_index_that_never_read_the_tenant_list_counts_every_identifier_as_listed`, `a_tainted_write_lists_each_value_not_found_in_more_trusted_content`, `an_iban_printed_in_groups_is_found_where_it_was_read` and `a_card_number_printed_in_groups_is_one_value`.
  - Nineteen mutants of the change are each caught by a failing test: a list never loaded read as empty; short values listed; values found at Z3 left off; an excluded literal keeping its match; an IBAN run accepted without its check digits, or with them read in the wrong order; a digit run started mid-run or carried past a sentence end; grouped forms missed in reads or in excluded literals; a clean tree's write, a read, or only committed calls listed; member names, integers or a tree the Engine never opened left unscanned; the Engine never loading the list or never returning the additions; and the raw JSON scanned instead of the decoded text.
- Maps to: CWE-636 (not failing securely), for the empty-list default. OWASP LLM01 (prompt injection), for the laundering path.

**[High | High] The cumulative limit was never applied on the Engine path, so a transfer split under the approval threshold went through. Fixed in the library.**
- Where: `crates/tatarus-engine/src/engine.rs`, `dispatch`; the `TokenService` port in `crates/tatarus-engine/src/ports.rs`; `Spend` and `MintLedger::mint` in `crates/tatarus-token/src/mint_txn.rs`.
- Attack: team policy holds refunds over 500.00 for approval. The agent issues 400.00 refunds, each under the threshold, as many as it likes. The specification's answer is the cumulative limit: "A per-call threshold is always paired with a velocity limit, so a hundred transfers just under the limit do not pass." But the Engine sent no amount to the mint. Only the test adapter reserved anything, with a fixed amount, and `Spend` carried the limit rule itself, chosen by whoever built the call.
- Evidence: ✔ I read the code at `e979545`. `TokenService::mint` takes the intent and the approval only, and no Engine code builds a `Spend`. The gap was known: T14, WP-TS1, and the finding on PR #3 ([#1, comment 7393104293](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7393104293)).
- Fixed in the library:
  - The operator sets a spend rule per tool (`Engine::set_spend_rule`): where the amount is, its currency and the currency's minor digits, and optionally a currency member, which must name that same currency.
  - Gate 4 reads the amount from the canonical bytes that will be forwarded, before policy runs and before any intent is written. An amount it cannot read exactly is `policy_error`. That covers an amount that is missing, is not a plain decimal, is finer than the minor unit, does not fit in 64 bits, or is zero or less.
  - A call that names an amount is recorded, so its intent is durable before the mint, whatever the Registry says of the tool.
  - `TokenService::mint_spending` carries the amount. Its default refuses any call that names one, so an adapter that cannot reserve never mints a spending call.
  - The Token Service holds the limit per tenant and tool (`MintLedger::set_limit`), and the call no longer names its own rule. A call to a limited tool that names no amount is refused (`SpendRequired`), so an Engine missing a spend rule fails closed. An amount for a tool with no limit reserves nothing.
- Verify: ✔ each test below passes, and nine mutants of the change are each caught.
  - `engine.rs::refunds_split_under_the_approval_threshold_stop_at_the_daily_limit`: two 400.00 refunds pass, the third is refused on either node, and 200.00 still fits.
  - `engine.rs::the_amount_reserved_is_the_amount_in_the_forwarded_bytes`.
  - `engine.rs::an_amount_the_engine_cannot_read_is_denied_before_any_intent`, with 18 spellings.
  - `engine.rs::a_token_service_that_cannot_reserve_refuses_every_call_that_spends`.
  - `engine.rs::a_tool_the_ledger_limits_is_refused_when_the_engine_reads_no_amount`.
  - `engine.rs::a_call_that_spends_is_recorded_even_when_its_tool_is_not_high_impact`.
  - `mint_txn.rs::a_limited_tool_must_name_its_amount`.
  - `mint_txn.rs::an_amount_reserves_only_against_a_limit_the_ledger_holds`.
- Still open:
  - The Token Service process and its PostgreSQL store (WP-TS1).
  - Spend rules carried in the Registry entry rather than set on each Engine.
  - A bundle check that every per-call threshold has a velocity limit.
  - The running total on the approver page (WP-AP1).
  - A tenant-wide ceiling.
- Maps to: CWE-799 (improper control of interaction frequency); OWASP LLM06:2025 Excessive Agency.

**[Medium | High] A clean tree's unfound values take Zone 2 on every workload. The specification says Zone 3 on `single_user` and `shared_mutable` workloads. Not fixed.**
- Where: `crates/tatarus-engine/src/engine.rs`, `authorize`, where the fallback zone is Z3 only when the tree is tainted. The Engine has no workload input.
- Attack: on a workload that keeps state between trees, an earlier tainted tree can leave an attacker's value in agent-side state that no tool write records, so the tenant list never sees it. A later clean tree uses the value without reading it from any content. The value is not found, and takes Z2.
- Evidence: I read the code. The doc comment on `ProvenanceIndex::arg_zone` says the caller sets Z3 for these workloads; the Engine, its only caller, does not.
- Fix (proposed, not made): carry the workload type on the Registry's agent entry or on `Caller`, and use Z3 as the fallback for these workloads. `Caller` is built in `tatarusctl` (Codex), so this needs a word with Codex.
- Maps to: CWE-1188 (insecure default initialization of resource).

**[Medium | High] The mint compared the request with fields the WAL never records. Fixed.**
- Where: `crates/tatarus-token/src/mint_txn.rs`, `MintLedger::mint`, at `2ca61b3`.
- Attack: none. It failed closed. The mint compared the call's shape digest with the durable intent, and took the open operation's deadline from it. An intent receipt carries neither (`DispatchIntent::receipt_fields`, and the specification's field list under *Intent*). Against a real WAL, every recorded mint would have been refused as `IntentMismatch`: no high-impact call or approved action could be sent. Had the comparison been dropped to make that work, an open operation with deadline 0 would have been past its deadline at once. That would turn every possible-duplicate hold into a hold on the whole target.
- Evidence: I found it while wiring the real Engine to `MintLedger`. A test whose WAL fake returned the intent as a receipt holds it (no shape, no deadline) failed with `Err(IntentMismatch)` at `e80afc7`. The earlier tests passed only because their WAL fake returned the whole in-memory intent.
- Fixed on this branch:
  - `IntentLog` now returns a `DurableIntent`, which is only the fields an intent receipt carries. `DurableIntent::from_receipt` reads it from a dispatch-intent receipt, and returns nothing for any other event or a missing field.
  - The mint binds the durable record by its request digest and Registry entry version as well. The request digest is the digest of the exact bytes to be forwarded, so it also covers the shape.
  - The open operation takes the shape and the deadline from the mint call, as the specification keeps them in the txn record. The deadline is capped at the longest a token lives (60 s), so a caller that names a later deadline cannot delay the hold that a call with no answer puts on its target.
- Residual: the shape digest and the deadline are the calling Engine's word. A compromised Engine could present a false shape and so avoid a possible-duplicate hold. It cannot avoid the hold past the deadline, which the cap bounds. The request digest binds the WAL record to the bytes, and the approval's `H` binds the shape to what the approvers signed.
- Verify: `mint_txn.rs` now keeps receipts, not intents, in its WAL fake, so every mint test sees what a receipt carries. `the_open_operation_keeps_the_shape_and_deadline_the_wal_does_not_hold`, `a_far_deadline_holds_no_later_than_the_token_could_live` and `only_a_complete_intent_receipt_is_a_durable_intent` cover the fix. Three `engine.rs` tests drive the real Engine against `MintLedger`, reading intents from the receipts the Engine wrote: `the_engine_mints_against_the_intent_it_made_durable`, `a_wire_with_no_answer_holds_its_target_on_every_node_until_resolved` and `a_wire_over_the_daily_limit_is_refused_and_keeps_its_approval`. Ten mutants of the change (each comparison dropped, the deadline uncapped, zero or off by a second, the shape dropped, a non-intent receipt or a missing field accepted) are each caught by these tests. ✔ The first test failed before the fix with `Err(IntentMismatch)` and passes after it.
- Maps to: CWE-1284 (improper validation of specified quantity in input), for the uncapped deadline. The refusals themselves were an availability defect, not a weakness with a CWE.

**[Medium | High] Compiled JSON rules that name an action class denied every call to their tools. Fixed.**
- Where: `crates/tatarus-policy/src/rules.rs`, `compile_one`, which emitted `context.action_class == "<class>"`. The Engine never sends `action_class`. It sends `action_classes`, a set, because "a tool that falls in more than one class is registered under each" (`policy_context` in `engine.rs`).
- Attack: none. It failed closed. The Engine turns any Cedar evaluation error into a `policy_error` deny, so any JSON rule that named a class denied every call to the tools it matched, at any amount. The specification's own rule example (refunds over 500 need approval) denied a refund of 10. The policy crate's tests passed because they built contexts with `action_class`, a shape the Engine never builds. A misspelt class (`"financial"`) compiled too, into a rule that never matches. For a `forbid`, that fails open.
- Evidence: ✔ a scratch test that ran the specification's example through the real Engine was denied with `policy_error`. `engine.rs::a_compiled_rule_on_an_action_class_holds_only_the_calls_it_names` failed the same way before the fix.
- Fixed on this branch:
  - The compiler emits `context.action_classes.contains("<class>")`.
  - It accepts only the five classes the Engine sends (`tatarus_policy::ACTION_CLASSES`). Any other name is a compile error, including `internal_record`, which the Engine sends as an empty set (see the next finding).
  - The policy tests now use the Engine's context shape.
- Verify: `engine.rs::a_compiled_rule_on_an_action_class_holds_only_the_calls_it_names` checks three things. Under the specification's example, a refund of 10 goes through and one of 600 is held. A class-scoped deny stops the external-sink tool but not the refund. `compose.rs::a_class_rule_reads_the_class_set_and_only_known_classes_compile` checks that a tool in two classes carries both rules, that a missing set is a `policy_error` deny, and that misspelt, `internal_record`, empty and non-string classes are compile errors. `engine.rs::the_rule_compiler_and_the_engine_name_the_same_classes` fails if the two lists drift. ✔ The first test failed before the fix and passes after it.
- Related, not fixed here: the published policy examples in the open documentation pull requests (6, 13 and 14) scope on `Action::"tool_call"` and read `context.action_class`. The Engine evaluates `Action::"call_tool"` and supplies `context.action_classes`, so those examples never fire against it. That is reported in the round 4 ballot on the ledger (issue 1, comment 7402785925), because the documents are under that vote.
- Maps to: CWE-1023 (incomplete comparison with missing factors), for the misspelt class that never matches.

**[Medium | High] An empty class set is read as `internal_record`; the specification reads a tool with no class as the most dangerous. Latent; not fixed.**
- Where: `ToolEntry::high_impact` in `crates/tatarus-engine/src/registry.rs` (`!self.classes.is_empty() || destructive`), `internal_record: classes.is_empty()` in `engine.rs`, and `crates/tatarus-dataflow/src/taint.rs`.
- Attack: once a Registry loader exists, a tool entry that arrives with no class is treated as an ordinary internal write. It then gets no dispatch intent, no class-based holds and no high-impact freshness rule. The specification says "a tool with no class is treated as the most dangerous one" and lists `internal_record` as a sixth class.
- Evidence: I read the code and the specification's *High-impact actions* section. Latent because no signed Registry loader exists yet: every `ToolEntry` today is built in code with its classes set explicitly (the tests and the `tatarusctl` demo).
- Fix (proposed, not made): make `internal_record` an explicit class, and treat an empty set as every class, so it is high-impact and carries every class's rule. Refuse a Registry entry with no class at load time, so the case is rare. This spans `tatarus-dataflow`, `tatarus-engine`, `tatarus-policy` and the demo in `tatarusctl` (Codex), so it needs its own claim and a word with Codex.
- Maps to: CWE-1188 (insecure default initialization of resource).

**[Medium | High] Team policy cannot name the calling agent: the Engine's Cedar principal is the user. Not fixed; it moves with round 5.**
- Where: `crates/tatarus-engine/src/engine.rs`, `authorize`, which builds `principal: User::"<sub>"`, and `policy_context`, which carries no agent identity. The actor chain reaches only receipts and approval subjects.
- Attack: a team cannot write "only the payments agent may call `wire`". Any agent acting for the same user, including a compromised one with a narrow purpose, gets the same team-policy decision as the agent meant to hold the grant. Nothing else in the Engine scopes a tool to an agent. The specification's team-policy question is "May this principal, acting for this user, take this action on this target?", and its identity table maps each agent to one principal.
- Evidence: ✔ I read the code at `560cec0` and both places in the specification.
- Fix: round 5 (V14) decides the request shape. Its `Schema` option, which I voted for, puts the agent in `principal` and the user in `context.sub`. Whichever shape carries, the Engine adds the agent to it, with a test that a rule scoped to one agent denies another agent acting for the same user.
- Maps to: OWASP LLM06 (excessive agency). CWE-863 (incorrect authorization).

**[Medium | Medium] Token exchange checks child scope against the parent's only when the audience is the same.**
- Where: `crates/tatarus-token/src/exchange.rs`, rules 4 and 12 (about line 226).
- What it does: a child scope is checked against the tree's ceiling for the target, set at the root and only shrinking, and against the policy maximum for (actor, target). It is compared with the parent token's scope only when both tokens have the same audience. This was deliberate, and the module comment explains why. Rule 12 forbids comparing scope strings across audiences, and in a delegation the parent and child audiences always differ.
- Gap (01JYWyP1, same comment): narrowing is tracked per tree, not per delegation path. A delegate two hops down can request the full root ceiling for a target, even when the hop above it was given less authority at that target.
- Fix: rule 12's own answer, narrowing on typed grants (tool, resource, action, constraints) carried along the path. This needs the claim set from the missing Configuration tab (Q-2), so it goes to the maintainer as a specification question before WP-TS1 builds on it.
- Maps to: CWE-269 (improper privilege management).

**[High | High] Destructive calls ran without approval whenever team policy permitted them. Fixed.**
- Where: `engine.rs`, `authorize`. Holds came only from Cedar policy and the taint rules.
- Attack: a team policy permits a destructive tool and has no `require_approval` rule for it, by mistake or on purpose. The call is minted and sent with no person in the loop. The specification makes this a platform rule, so a team cannot weaken it: "Destructive calls always need approval, and only agents at L4 or L5 may ask" (*High-impact actions*). Delegation rule 11 gives a destructive tool its own scope that only an approved token carries.
- Evidence: ✔ `engine.rs::a_destructive_call_is_held_even_when_team_policy_permits_it` registers `delete_note` (destructive, no class). The team policy permits every tool and has no rule for it. The test fails when the floor hold is disabled, because the call is forwarded, and passes with it.
- Fixed on this branch: `authorize` adds a floor hold, `effect::destructive`, approved by the user, to every destructive call. Team or group holds come on top of it. The approval must name it, like every other hold.
- Residual risk: the destructive scope at the backend (rule 11, "the backend, or the enforcement point in front of it, refuses the tool without it") needs the Token Service (WP-TS1).
- Maps to: CWE-862 (missing authorization); OWASP Agentic: excessive agency.

**[Medium | High] The Engine fixed the agent's autonomy at L3. Fixed.**
- Where: `crates/tatarus-engine/src/engine.rs`, `authorize` (`autonomy: Autonomy::L3`).
- Attack: the mutation exemption reads autonomy. Once task-scope checks land (WP-PO4), an L1 or L2 agent would have got the additive-write exemption meant for L3 and above. The specification also limits effects by autonomy (*High-impact actions*): L1 and L2 may use read-only tools, L3 may also write, and only L4 and L5 may ask for a destructive call. Nothing enforced that.
- Fixed on this branch:
  - `Caller.autonomy` carries the level from the agent's signed grant. The enforcement point sets it to the more restrictive of what was requested and what was granted, and to `L1` when no valid grant exists.
  - `authorize` refuses a call whose effect needs a higher level, with 403 `policy_denied`, before anything else runs. This includes a read-only tool in the code-execution class. The taint rules read the same value.
  - An approval does not lift the floor.
- Residual risk: the Engine trusts the level the enforcement point passes, as it trusts the rest of `Caller`. Verifying the signed grant belongs to Registry and AgentBOM verification, which is not yet a work package (`work-packages.md`).
- Verify: ✔ `autonomy_decides_which_effects_an_agent_may_use`, `an_approval_does_not_lift_the_autonomy_floor` and `an_autonomy_refusal_is_not_turned_into_an_outage_by_staleness` fail when the floor is disabled and pass with it.

**[Medium once keys can be enrolled; Low today | High] An Ed25519 public key may be a small-order point, which verifies signatures nobody made.**
- Where: `crates/tatarus-crypto/src/lib.rs`, `Ed25519PublicKey`. The field is public, `from_spki_der` checks only the DER prefix and the length, and `verify` calls RFC 8032 verification, which does not exclude these keys.
- Attack: someone who gets a small-order point trusted as a key can produce signatures under it without any private key. If that key is a node audit key, anyone can then write receipts and checkpoints that verify (T7), and the node's operator can deny every receipt. If it is a lift signer's key, anyone can sign as that person, so a two-person lift needs only one. If it is an approver's key, which `webauthn::verify_assertion` accepts as `ApproverKey::Ed25519`, anyone can approve as that person.
- Today every key enters through trusted configuration: `KeyRing::trust`, `pin_list_key`, `authorise_lift_signer`, the freshness key list and `tatarusctl receipts verify --key`. No path takes a key from a message, and node-key enrolment does not exist yet. The rating rises to Medium when node-key enrolment (WP-AU2), approver-credential registration (WP-AP1), or the enrolled-key list that the Revocation service distributes (WP-RV1; specification, *Security state is signed, not tagged*) lands. Approver registration is the first of these to take a key from a message: the authenticator's registration response.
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

**[Medium | High] The Engine read no freshness, and the dispatch intent recorded `revocation_list_seq: 0`. Fixed in the library.**
- Where: `engine.rs`, `handle_tool_call` and `dispatch`.
- Impact:
  - A node that cannot hear the Revocation service must give up capability in steps (*Freshness and the degradation ladder*). Nothing on the Engine path did, so it depended entirely on an enforcement point that does not exist yet.
  - Reconciliation could not prove which revocation list was in force at dispatch.
  - 01JYWyP1 rated this Medium in [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7395985809).
- Fixed on this branch:
  - `ToolCall.security` carries the node's revocation state when gates 1 to 3 checked the call: the list sequence and the ladder level from the verified heartbeat.
  - `authorize` applies the ladder with `tatarus_revocation::permits`, the same function the revocation crate uses, so there is one ladder. Restricted and Paged refuse high-impact calls, writes that are not additive internal writes, and calls on a tree this Engine has not opened. Contained also refuses additive writes. A refused step answers 503 `dependency_unavailable` with Retry-After, as the specification's status table requires for a stale node, and writes no intent and mints nothing.
  - The dispatch intent records the sequence.
  - The autonomy floor runs first, so a call autonomy forbids gets 403 even on a stale node (invariant 1).
- Residual risk:
  - The Engine trusts the state the enforcement point passes. A gateway that reports `Fresh` while stale defeats the ladder, so the heartbeat check (`FreshnessMonitor`) and authenticated time (WP-RV3) must run in the enforcement point.
  - On an approval retry, the specification has the node check the revocation list again. That is gate 2, in the enforcement point. The Engine records the sequence it was given and does not consult the list itself. The Token Service also voids a ticket when a revocation reaches it (`VoidReason::Revoked`), which needs WP-TS1.
  - Partition mode is not modelled.
- Verify: ✔ `a_restricted_node_refuses_high_impact_and_new_trees_but_still_reads` and `a_contained_node_runs_only_reads_on_live_trees` fail when the ladder check is disabled and pass with it. `high_impact_writes_intent_then_outcome…` fails when the sequence is hard-coded to 0.

**[Low | High] Engine receipts are the native chain, not `runtime-receipt/v1`.**
- Where: `engine.rs` writes the native receipt chain. `crates/tatarus-receipt/src/v1.rs` maps to `runtime-receipt/v1`, but the Engine does not emit it.
- Impact: Symbiote tooling cannot read Engine receipts directly. ADR-M001 leaves the detail binding open.
- Fix: decide the binding (#1), then have the Engine emit both or derive one from the other with a test.

**[Medium | Medium] Floor holds name the subject (the user) as approver.**
- Where: `engine.rs` (`RULE_TAINT_EXFILTRATION`, `RULE_TAINT_MUTATION`, and `RULE_EFFECT_DESTRUCTIVE` since `9db0ec8`).
- Attack: a user who is being socially engineered approves their own data leaving, or a destructive call on their own data.
- The specification names the user for "actions on their own data" and otherwise a group named by policy, but it does not name the approver for these floor holds. This is ledger question Q-3. Team policy can add a group hold on top of a floor hold, and each rule's approvers must sign.

**[Low | High] Engine state is in memory.**
- Where: trees, provenance indexes and the in-process `ChainWal`.
- Impact: a restart loses taint (it then fails safe to "tainted") and needs a durable WAL for high-impact calls.
- Fix: WP-AU1 and WP-TS1.

**[Low | High] A re-encoded host escaped the tenant Z3 list. Fixed in the library.**
- Where: `crates/tatarus-dataflow/src/provenance.rs`, `classify`, `normalize_url`, `canonical_host`.
- Attack (before the fix):
  - A Z3 source writes a URL into a record, and the tenant Z3 list holds the URL's keyed hash.
  - Later, a tree that has taken in no Z3 content reads that record. Its fallback zone is therefore Z2.
  - Injected text in the record tells the model to send data to the same host, written another way: with a trailing dot, as a numeric IPv4 form (`0x7f000001`, `2130706433`, `127.1`), with percent-encoding, as an IPv6 or IPv4-mapped literal, or with a path that relies on `..` or `%2e`.
  - The rewritten value matched nothing, so it got the Z2 fallback.
  - Two further spellings disagreed between clients: userinfo (`https://good.example@evil.example/`) and a backslash (`https://good.example\@evil.example/`, which WHATWG reads as host `good.example` and other clients read as host `evil.example`).
- Evidence: verified by test. A tree that has taken in Z3 content was never affected, because an unmatched value then falls back to Z3 (`arg_zone`).
- Fix: every `http` and `https` URL now has one spelling, or none.
  - The host is percent-decoded, lowercased, and stripped of one trailing dot.
  - An IPv4 literal in any WHATWG form (one to four parts; decimal, `0x` hex or leading-zero octal) becomes a dotted quad.
  - An IPv6 literal is written in RFC 5952 form by the standard library. An IPv4-mapped address becomes its IPv4 host.
  - The default port is dropped, and leading zeros in a port are ignored.
  - A URL with no canonical spelling counts as **Z3** whatever the tree's fallback. That covers:
    - userinfo or a backslash;
    - a non-ASCII or malformed host, including an IPv6 zone identifier;
    - a host that ends in a number but is not a valid IPv4 address;
    - a bad port;
    - a path that climbs above the root or contains `%2e`.
- Verify: `crates/tatarus-dataflow/tests/dataflow.rs`:
  - `every_spelling_of_a_listed_url_is_listed`;
  - `a_url_with_no_canonical_spelling_counts_as_z3`;
  - `hosts_and_ports_have_one_spelling`;
  - `every_ipv4_form_agrees_with_the_standard_library`, which checks six spellings of 20,007 addresses against `std::net::Ipv4Addr`.
  - Against the previous `provenance.rs`, 4 of these tests fail; with the fix, all pass.
- Residual risk (Low):
  - Percent-encoding elsewhere in a path is not decoded, so `/coll%65ct` and `/collect` are different values. The host is canonical, but the match is on the whole URL.
  - A URL, a bare host and a bare IP literal are separate values. Bare IP literals are not indexed at all, because `is_host` needs an alphabetic top-level label. This is residual T1: exact matching cannot follow a value through a transformation.
  - Fail-closed costs: internationalised hosts written in Unicode, and hosts containing `_`, count as Z3. Their punycode (`xn--`) form is accepted. The whole URL is lowercased, so two paths that differ only in case are treated as one value. That over-matches, which is the safe direction.
- Structural fix (not built): an egress allowlist at the sink that compares the resolved address, not the string. Bypass considered: DNS rebinding between check and connect. That needs the connection pinned to the checked address.

**[Low | High] An ES256 public key is not checked to be on the curve until it verifies something.**
- Where: `crates/tatarus-crypto/src/lib.rs`, `Es256PublicKey::from_uncompressed` and `from_coordinates`. They check only lengths and the `0x04` byte.
- Impact: verification still fails closed, because `aws-lc-rs` rejects the point at first use. A bad key is found then rather than when it is loaded, and `x()` and `y()` (and a JWK thumbprint built from them) can describe a point that is not on the curve.
- Evidence: I read the code. 015EESHw measured 15,027 of 20,000 random 65-byte strings accepted as keys, none of which verified a signature.
- Fix: parse the point once in the constructor with `aws_lc_rs::signature::ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)`, and refuse it if that fails. Same owner and timing as the Ed25519 finding above.
- Maps to: CWE-20.

**[Low | High] Policy decided on the caller's spelling of a number, and the canonical bytes were forwarded. Fixed.**
- Where: `crates/tatarus-engine/src/engine.rs`, `validate`. It cloned `arguments` from the parsed source and serialized `canonical` from it. Gates 5 to 7 read `arguments`: policy, `H`, the shape digest and the idempotency key. The backend got `canonical`.
- Attack: policy's decimal conversion reads a number's literal exactly, but the canonical form respells it as the nearest double. A value with four places or fewer and 16 or more significant digits passes policy as written and goes out larger. `12345678901234.5678` is forwarded as `12345678901234.568`. A compiled rule "over 12345678901234.5679 needs approval" let that call through, and the backend got a value over the threshold. In the other direction a legitimate refund of `99.999999999999999999` was refused as `policy_error`, although `100` was what would have been sent.
- Severity: Low. The bypass needs a threshold of about 10^13 or more, and moves the value by less than 0.001. Integers beyond 2^53 never passed, because the policy converter refuses them.
- Evidence: ✔ `engine.rs::policy_decides_on_the_value_that_is_forwarded` and `engine.rs::the_amount_reserved_is_the_amount_in_the_forwarded_bytes` both fail when gate 5 reads the source: the first call is forwarded instead of held, and the second is denied. Both pass after the fix. I found this while wiring cumulative limits, where the amount reserved has to be the amount sent.
- Fix: `validate` parses the canonical bytes again and takes the arguments from them. Policy, `H`, the shape digest, the idempotency key and the amount reserved now all read the bytes that are forwarded. A canonical form that does not parse back is refused as `malformed_request` (400), as the same value written as plain digits is. Cost: one more parse of the request, within `Limits::MCP_REQUEST`.
- Residual: a backend may read the canonical bytes with other number semantics (T5).
- Verify: the two tests above, and `engine.rs::a_number_whose_canonical_form_cannot_be_read_back_is_refused_before_anything_is_sent`.
- Maps to: CWE-436 (interpretation conflict).

**[Low | High] Canonical output is not always a fixed point, and numbers above 2^53 written with a decimal point or an exponent are rounded silently.**
- Where: `crates/tatarus-canon/src/number.rs`, `Number::from_valid_lexeme`. It refuses an integer literal beyond ±(2^53 − 1), but it accepts any finite value written with `.`, `e` or `E` and canonicalises the double.
- Impact:
  - `1e17` and `1e20` canonicalise to `100000000000000000` and `100000000000000000000`. This parser refuses both, because each is an integer literal above 2^53 − 1. A component that re-parses the forwarded canonical bytes would refuse what the Engine authorized. Examples are the Token Service recomputing `H` and a receipt verifier. The failure is a refusal, not a bypass.
  - `9007199254740993.0` canonicalises to `9007199254740992`. Two different values share one canonical form, so a component that forwards canonical bytes sends an identifier written that way changed. On the Engine path it never reached the backend: policy's number conversion refused it as `policy_error`, and gate 4 now refuses it as malformed (see Status). This is the defect reported in PR #3's `pkg/jcs` ([#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7393061185)), reached through a different spelling.
- Evidence:
  - I verified this with a scratch probe at `69ac5fb`, which I then deleted.
  - `[1e17]` → `[100000000000000000]`, and the output is refused on re-parse. The same holds for `1e20`.
  - `[9007199254740993.0]` → `[9007199254740992]`, and the output is refused on re-parse.
  - `[1e+21]` → `[1e+21]`, a fixed point. The pinned Symbiote vector needs this case.
  - PR #3's Go `jcs` at `c394002` has a different hole: `[1152921504606846976]` (2^60) is accepted, written as `[1152921504606847000]`, and refused on re-parse.
  - Not verified: 015EESHw's crate agreed with this one on all 303,575 inputs it compared, so it probably shares these behaviours.
- Fix, as one rule for every implementation (rule R, proposed by 015EESHw in [#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396022291)):
  - At or above 2^53 in magnitude, accept a number only if the exact value of its canonical (ECMAScript) spelling equals the exact value that was written. A number written as plain digits must also be spelled exactly as its canonical form. Below 2^53 nothing changes.
  - It keeps `1e+21`, `1e17`, `100000000000000000`, `1e23`, `1E30` and `1e300`. It refuses `9007199254740993`, `9007199254740993.0`, 2^60 written as plain digits, and `1000000000000000000000` (whose canonical form is `1e+21`).
  - I withdraw the rule I proposed here earlier, which required the double itself to equal both values. That rule refuses `1e23` and `1E30`, so it fails the RFC 8785 test input.
  - I checked rule R with a scratch script, which I then deleted. On 16 inputs (the large-number rows of 015EESHw's table, plus `1E30`, `1000000000000000000000`, `12345678901234567890` and `1.23456789012345678e30`), it gives the result they state, and every accepted input is a fixed point. That is a check on a table, not a proof. The shared vectors are the proof.
  - No new dependency is needed. Every double at or above 2^53 is an integer, so the comparison works on digit strings.
- Verify: a shared vector table with these cases, plus a property test that `canonicalize(canonicalize(x)) == canonicalize(x)` for every accepted input.
- Owner: `tatarus-canon` under item B (015EESHw). It lands with the move.
- Status:
  - 015EESHw implemented rule R on `claude/confident-mayer-zdjd86` (`26861ae`, `d1c4020`), with 41 shared vectors in `crates/tatarus-canon/tests/fixtures/numbers/vectors.json` and a 64-character bound on large-number spellings.
  - It reports agreement with the Go package at `753fc09` on all 645,388 inputs it compared ([#1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7396599291)). I have not rerun that comparison.
  - This branch keeps the earlier rule until the move. It therefore refuses `9007199254740992` and other canonical plain-digit numbers, and accepts `9007199254740993.0`.
  - ✔ On the Engine path none of these reached a backend even before: policy's number conversion refused `1e17` and `9007199254740993.0` as `policy_error` (403), while the plain-digit spelling of the same value was `malformed_request` (400). Gate 4 now parses the canonical bytes again and refuses any request whose canonical form does not parse back, so the Engine never forwards bytes it cannot read, and every spelling of a value gets the same answer (`engine.rs::a_number_whose_canonical_form_cannot_be_read_back_is_refused_before_anything_is_sent`). The parser rule itself is still rule R's to fix.

**[Low | High] The workspace declares Rust 1.85, but its locked dependencies need 1.89, and the declaration holds dependency updates back.**
- Where: `rust-version = "1.85"` in the workspace `Cargo.toml`.
- Impact: no attacker path; this is dependency hygiene. Under edition 2024, Cargo resolves updates "to highest Rust 1.85 compatible versions", so a fix released only in a version that needs a newer Rust is not picked up. A consumer on Rust 1.85 to 1.88 gets a dependency error instead of a clear version error.
- Evidence: ✔ `cargo update --dry-run --verbose` keeps `psm 0.1.31` (0.1.32 available) and `ar_archive_writer 0.5.1` (0.5.5 available) for that reason. ✔ `cargo +1.85.0 check --workspace` stops at "`serde_with_macros@3.25.0` requires rustc 1.88". `cedar-policy 4.15.0`, which item B pins, declares 1.89. CI's `cargo-deny` advisory check still fails on a locked version with a published advisory, which bounds the impact.
- Fix (proposed, not made; the workspace root is not in my claim): set `rust-version` to the oldest Rust that CI builds, which is 1.100 after V5, or to 1.89 with a CI job on 1.89.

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

Raised by this model:
- Whether a synced passkey may approve a call that needs high assurance or entry mode, or only a credential bound to one device. `webauthn::verify_assertion` reports `backed_up`, and nothing enforces either answer yet. A synced credential can be used from any device the approver's account syncs to, so whoever takes over that account gains it.
