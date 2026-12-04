# Specification traceability

This maps each section of [`spec/Architecture.md`](spec/Architecture.md) to the code and tests that implement it, and says plainly what does not exist yet. Section names follow the specification's headings. "WP" names a work package defined in [`work-packages.md`](work-packages.md); ownership is in the [Coordination Merge Ledger, issue #1](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1).

Status values:

- **Done (library)**: implemented and tested as a library, but not yet wired into a running enforcement point.
- **Partial**: some rules are implemented; the gaps are listed.
- **Not started**: no code.

Last reviewed against the code: 2026-12-04.

## Request lifecycle (gates 1–8)

| Spec item | Status | Code | Tests | Gaps |
|---|---|---|---|---|
| Gate 1 authenticate (mTLS / SPIFFE, OIDC at the edge, header stripping) | Not started | — | — | WP-EP1, WP-ID1 |
| Gate 2 verify tokens (`at+jwt`, signature, `iss`, single `aud`, `exp`, key binding) | Done (library) | `tatarus-token/src/jws.rs`, `binding.rs` | `tatarus-token/tests/profile.rs` | Request-bound proofs (DPoP / RFC 9421) on high-assurance routes; wiring (WP-EP1) |
| Gate 2 revocation lookup | Done (library) | `tatarus-revocation/src/list.rs` (`is_revoked`) | `tatarus-revocation/tests/revocation.rs` | Push stream and service (WP-RV1) |
| Gate 3 admit (bulkheads, rate limits, budgets, CEL) | Not started | — | — | WP-AD1 |
| Gate 4 strict parse, size tiers, canonical form | Done (library) | `tatarus-canon` | `tatarus-canon/tests/canon.rs`, differential job | JSON Schema 2020-12 argument check (WP-EN2) |
| Gate 4 header / body agreement (`Mcp-Method`, `Mcp-Name`) | Done (library) | `tatarus-engine/src/engine.rs` (`validate`) | `engine.rs::malformed_oversize_and_mismatched…` | `Origin` check and protocol-version header (WP-EP2) |
| Gate 4 tool / prompt / instruction pins, `pinMaxAge` | Done (library). Round 3 in #1: admission refuses a present `description: null` (V10 `Split`) and an unknown top-level member (V11 `Refuse`); `inventory_fingerprint` is a distinct type that reproduces Symbiote's digest for inventories, including the explicit null | `tatarus-pin` (`tool_pin`, `inventory_fingerprint`, `PinVerifier`) | `symbiote_vectors.rs`, `pinning.rs`, `inventory.rs` (the 27-case #12 contract through both functions; 5 of 5 mutants caught), `engine.rs::drifted_tool…` | Agent Card JWS verification (WP-A2A1). The contract is a copy of #12's fixture until #12 merges |
| Gate 5 Cedar floor → team → advisor, holds, errors deny | Done (library) | `tatarus-policy/src/compose.rs` | `tatarus-policy/tests/compose.rs`, `engine.rs::policy_errors_deny…` | JSON rule form; SMT floor proofs; advisor deadlines (WP-PO1–3) |
| JSON rules compiled to Cedar: namespaced ids, guarded optional attributes, decimals, money with currency; an action class read from the Engine's class set and only known classes accepted | Done (library) | `tatarus-policy/src/rules.rs` (`compile_rules`, `ACTION_CLASSES`) | `rules.rs` unit tests, `compose.rs::compiled_…`, `a_class_rule_reads_the_class_set…`, `engine.rs::a_compiled_rule_on_an_action_class…` (through the real Engine) | YAML form; the rule schema fixed in the policy phase; `internal_record` as an explicit class (threat model, latent finding); bundle check that each per-call threshold has a velocity limit |
| Gate 5 autonomy floor (L1–L2 read, L3 write, L4–L5 may ask for destructive) and the destructive approval floor | Done (library) | `engine.rs` (`authorize`), `Caller.autonomy` | `engine.rs::autonomy_decides…`, `an_approval_does_not_lift…`, `a_destructive_call_is_held…` | Verifying the signed autonomy grant (Registry and AgentBOM verification, not yet a package); destructive scope at the backend (WP-TS1) |
| Freshness ladder applied to each call; list sequence in the dispatch intent | Done (library); inputs come from the enforcement point | `engine.rs` (`authorize`, `ladder_class`), `ToolCall.security`, `tatarus-revocation::permits` | `engine.rs::a_restricted_node…`, `a_contained_node…`, `a_fresh_or_warning_node…`, `high_impact_writes_intent…` | Heartbeat check in the enforcement point (WP-EP1); authenticated time (WP-RV3); partition mode (WP-RV1) |
| Gate 5 argument zones and taint rules | Done (library); every `http`/`https` URL has one canonical spelling, and a URL with none counts as Z3. The tenant list of Zone 3 values is read into each tree (`Engine::load_tenant_z3`; a list never loaded or unreadable counts every identifier as listed) and added to after a tainted tree's write (`Handled::tenant_z3_additions`). Identifiers printed in groups (an IBAN in print form, a card number) are found | `tatarus-dataflow` (`provenance.rs`), `engine.rs` (`authorize`, `dispatch`) | `dataflow.rs` (incl. `every_spelling_of_a_listed_url…`, `a_url_with_no_canonical_spelling…`, `every_ipv4_form_agrees…`, `a_tainted_write_lists_each_value…`, `an_iban_printed_in_groups…`), `engine.rs::exfiltration_rule…`, `engine.rs::an_account_number_an_email_supplied_stays_zone_3…`, `engine.rs::only_a_tainted_write_that_may_have_landed…` | Relationship / task-scope check (WP-PO4); egress allowlist on the resolved address (not yet a package); persisting the tenant list (memory provenance index database); Z3 fallback for `single_user` and `shared_mutable` workloads |
| Gate 6 fast path: block, unsure, redact, absent | Done (library), behind the `FastPath` trait | `engine.rs` | `engine.rs::inspection_block_unsure…` | The classifiers themselves (WP-IN1); deep path (WP-IN2) |
| Gate 6 spotlighting | Done (library) | `tatarus-dataflow/src/spotlight.rs` | `dataflow.rs` | Applied to model requests on `/v1` (WP-LLM1) |
| Gate 7 approval check over `H`, single use | Done (library): `H` is checked at gate 7, and the Token Service side recomputes it from its own ticket and the dispatch intent and redeems the ticket once (rule 11) | `engine.rs` (`check_approval`, `dispatch`), `ports.rs` (`MintApproval`), `tatarus-approval/src/ticket.rs` (`redeem_at_mint`), `digest.rs` (`shape_digest`) | `engine.rs::approval_covers_exactly…`, `an_approval_is_redeemed_once`, `an_approval_spent_on_one_node…`, `evidence_with_no_ticket…`, `the_mint_refuses_a_request…`, `an_approval_is_not_spent…`, `approval.rs::the_mint_*` | Token Service process with durable shared tickets (WP-TS1); Approval Verifier page and WebAuthn (WP-AP1) |
| Gate 7 dispatch order (intent → mint → forward canonical bytes) | Done (library): the intent is written for high-impact and approved calls | `engine.rs` (`dispatch`), `tatarus-receipt/src/dispatch.rs` | `engine.rs::high_impact_*`, `an_approved_action_is_not_sent…`, `no_answer…`, `held_mint…` | Vault credential release (WP-VA1); durable WAL (WP-AU1); intent required at mint: library done (`tatarus-token/src/mint_txn.rs`), Token Service process not built (WP-TS1) |
| Gate 8 response inspection, taint raise, receipt | Done (library) | `engine.rs` (`inspect_response`) | `engine.rs::withheld_response…`, `engine.rs::exfiltration_rule…` | Streaming hold-back; link / image stripping (WP-LLM1) |
| Status codes and JSON-RPC codes | Done (library) | `tatarus-engine/src/error.rs` | `engine.rs` | JSON-RPC code for outages not fixed by the spec (ledger Q-4) |
| Long-lived streams re-authorized every 60 s | Not started | — | — | WP-EP1 |

## Identity and delegation

| Spec item | Status | Code | Tests | Gaps |
|---|---|---|---|---|
| Token profile (claims, ES256, lifetime ≤ 60 s, 8 KiB cap) | Done (library) | `tatarus-token/src/claims.rs`, `jws.rs` | `profile.rs` | RS256 deliberately not implemented |
| Key binding (`cnf`: `jkt`, `x5t#S256`) | Done (library) | `tatarus-token/src/binding.rs` | `profile.rs` | — |
| RFC 8693 exchange rules, hops (default 2, ceiling 3), `callsPerTxn` | Done (library); per-path narrowing across audiences is open (Medium finding in `threat-model.md`) | `tatarus-token/src/exchange.rs`, `txn.rs` | `profile.rs` | Token Service process, HA and storage (WP-TS1) |
| Cumulative limits per user, agent and window; shares divided by `activeClusterCount`; rebuild from receipts before serving | Done (library, reference model of the PostgreSQL records) | `tatarus-token/src/limits.rs`; the amount read by `tatarus-engine/src/spend.rs` (`SpendRule`) from the canonical request at gate 4, the limit held by `MintLedger::set_limit` per tenant and tool | `limits.rs`; `mint_txn.rs::a_limited_tool_must_name_its_amount`; `engine.rs::refunds_split_under_the_approval_threshold_stop_at_the_daily_limit` and the other cumulative-limit tests | PostgreSQL storage behind `MintLedger` (WP-TS1); spend rules carried in the Registry entry; bundle check that each per-call threshold has a velocity limit; running total on the approver page (WP-AP1) |
| Token Service mint transaction: one mint per operation, durable intent for the same request (read from the intent receipt: `DurableIntent`), holds by open operations with a deadline capped at the token lifetime, approval redemption (rule 11), cumulative limits, all or nothing | Done (library, reference model) | `tatarus-token/src/mint_txn.rs` (`MintLedger`), with `tatarus-receipt::OpenOperations` and `tatarus-approval::Ticket` | `mint_txn.rs`; `engine.rs` runs the real Engine against `MintLedger` through a test adapter on the `TokenService` port | Token Service process, PostgreSQL storage and fenced failover; the production adapter from the `TokenService` port and the WAL's intent index; signing the token after the mint (WP-TS1) |
| SPIFFE / SPIRE workload identity | Not started | — | — | WP-ID1 |
| IdP adapters (Keycloak, Entra, Okta, cloud STS) | Not started | — | — | WP-ID2 |

## Human approval

| Spec item | Status | Code | Tests | Gaps |
|---|---|---|---|---|
| `H` over a fixed canonical subject | Done (library) | `tatarus-approval/src/digest.rs` | `approval.rs` | — |
| Entry codes (8 characters, keyed per tenant per day) | Done (library) | `code.rs` | `approval.rs` | — |
| Tickets: clocks (15/30 min), challenge (5 min), single-use redemption | Done (library) | `ticket.rs` | `approval.rs` | Persistence format (WP-AP2) |
| Throughput (3/12/60/10), lanes, duplicate joining | Done (library) | `throughput.rs` | `approval.rs` | — |
| WebAuthn ceremony, Verifier origin, SPC, Broker, rota, independent notices | Partial (library): the Token Service's check of an approver's assertion. It requires the Verifier's exact origin, not framed, and an RP ID equal to the Verifier's host; user presence and verification; a challenge derived from the challenge id and `H`; client data read by the strict parser; an ES256 (strict DER) or Ed25519 signature under the Registry's key; then a counter that moved forward. It returns the `VerifiedAssertion` that the ticket records | `tatarus-approval/src/webauthn.rs` (`verify_assertion`, `RelyingParty`, `webauthn_challenge`, `der_signature_to_fixed`) | `webauthn.rs` (26 tests against a software authenticator, including a real ticket end to end; 40 of 40 mutants caught); `es256_der.rs` (29 respellings of real signatures refused, ported from pull request #20; the malleable twin cannot approve twice); the `ticket.rs` doctest: a hand-built `VerifiedAssertion` does not compile | The caller supplies `RegisteredCredential` until the Registry signs credential records. Registration and attestation; the Verifier page; SPC (`payment.get` is refused until the payee and amount are checked); storing the counter; Broker, rota, independent notices. WP-AP1, WP-AP3 |

## Revocation and kill switch

| Spec item | Status | Code | Tests | Gaps |
|---|---|---|---|---|
| Signed numbered list, kill-wins, two-person lift, protected identities | Done (library) | `tatarus-revocation/src/entry.rs`, `list.rs` | `revocation.rs` | Break-glass for protected identities (WP-RV2) |
| Snapshots, gap buffering, equivocation detection, partition merge | Done (library) | `list.rs` | `revocation.rs` | Global tier service (WP-RV1) |
| Freshness heartbeat and ladder (2.5 s / 5 s / 30 s / 15 min) | Done (library) | `freshness.rs` | `revocation.rs` | Authenticated time (NTS) (WP-RV3) |
| Kill fan-out (vault grants, `CancelTask`, sandboxes, SPIRE), kill drill | Not started | — | — | WP-RV4 |

## Observability and audit

| Spec item | Status | Code | Tests | Gaps |
|---|---|---|---|---|
| Receipt body, hash chain, Ed25519 signatures | Done (library) | `tatarus-receipt/src/body.rs`, `chain.rs` | `chain.rs` | — |
| Merkle checkpoints (RFC 6962) | Done (library) | `merkle.rs`, `checkpoint.rs` | `chain.rs`, `tatarusctl/tests/cli.rs` | 10 s scheduler and Ledger countersignature (WP-AU2) |
| Compatibility with `nexus-symbiote/runtime-receipt/v1` | Done (library) | `v1.rs` | `symbiote_interop.rs` (CI job `interop`) | — |
| Dispatch intents, outcomes, reconciliation | Done (library) | `dispatch.rs` | `chain.rs`, `engine.rs` | Durable regional WAL (WP-AU1) |
| OTel spans with `tatarus.*` attributes, OCSF export | Not started | — | — | WP-OB1 |

## Not started at all

Each belongs to a phase lane in issue #1:
- model routing and budgets;
- A2A mediation;
- persistent memory guard;
- sandboxed execution and operation templates;
- the Registry and its lifecycle;
- AgentBOM verification;
- PAP: bundle signing, two signers, shadow and canary;
- key management integration;
- the deep-path auditor;
- DLP, tokenisation and MNPI;
- multimodal conversion;
- the cooperative modes (middleware, hooks);
- deployment (Helm, conformance matrix);
- admin console;
- compliance mappings.

## Inputs the specification references but does not contain

- The **Control matrix** tab: acceptance tests per control.
- The **Configuration reference** tab: the full claim and txn-record field lists.
- The **Fork decision record** tab.
- The **Open questions** section.

Code that depends on them states the assumption it made, and [`work-packages.md`](work-packages.md) lists them as owner questions.
