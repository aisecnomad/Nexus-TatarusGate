# Production invariants

Twenty properties that must hold in every production deployment of TatarusGate. Each one is falsifiable: it says what observation would break it, which attack it stops, where the code that enforces it lives, which test fails if that code stops enforcing it, and which register requirements it subsumes. A breach of any of them is a release blocker. Team policy may strengthen them and never weaken them.

This page replaces the ten-row list that was in [`docs/security-invariants.md`](../security-invariants.md) (now a pointer here). INV-01 to INV-10 keep their numbers and their meaning, so references in code comments and in [`docs/security-invariants-expanded.md`](../security-invariants-expanded.md) still resolve; their wording is now written from the code on this branch. INV-11 to INV-20 are new and come from fixes on this branch (named per entry). The [control matrix](control-matrix.md) shows which guarantee each invariant serves.

**How to read the test cell.** Names are `<crate>::<test target>::<function>`, checked on 9 December 2026 against an index of the `#[test]` functions under `crates/`; a Go test is named with its file. `MISSING` means no test in this repository fails when that clause breaks, usually because the component that would enforce it is not built ([coverage](../traceability/coverage.md)). A named test shows the mechanism in a library with in-process ports; no invariant is shown on a running gateway, because none is built.

## Summary

| ID | Invariant | Test | Matrix row |
| --- | --- | --- | --- |
| INV-01 | Only a Cedar permit allows; nothing else can grant | named | 1 |
| INV-02 | Authority only narrows, and no token outlives 60 s | named | 2 |
| INV-03 | Egress sends exactly the bytes that were decided | named | 6 |
| INV-04 | An outage is never an allow, a refusal never an outage | named | 1 |
| INV-05 | An approval covers one exact request, once, for one rule | named | 4 |
| INV-06 | No credential reaches the workload | named; sandbox clause **MISSING** | 4, 5 |
| INV-07 | No record, no action | named | 6 |
| INV-08 | A killed tree is not forwarded | named; 1 s p99 clause **MISSING** | 5 |
| INV-09 | Nothing runs unpinned | named; AgentBOM clause **MISSING** | 3 |
| INV-10 | Only Zones 1 and 2 instruct, and the Engine decides the zone | named | 3 |
| INV-11 | The deceived user is never the approver | named | 3, 4 |
| INV-12 | Every mint reads the tree as it is now | named | 2, 5 |
| INV-13 | An acknowledged record survives, or the log refuses to open | named | 6 |
| INV-14 | A kill holds to its bound, and the journal cannot be filled | named | 5 |
| INV-15 | One receipt format, and two verifiers agree on it | named | 6 |
| INV-16 | One freshness policy at every credential clock check | named | 2 |
| INV-17 | A key signs only for the caller it was bound to, under attested custody | named; hardware clause **MISSING** | 6 |
| INV-18 | Labels only rise | named | 3 |
| INV-19 | Team policy cannot weaken the platform floor | named | 1 |
| INV-20 | Egress dials only the addresses it vetted | named | 5, 6 |

Twenty invariants. Every one has at least one named test. Four have a clause marked `MISSING` (INV-06, INV-08, INV-09, INV-17), each because the code for that clause is not built.

## The invariants

### INV-01. Only a Cedar permit allows; nothing else can grant

- **Invariant.** A call is allowed only when Cedar evaluation of the platform floor and team policy permits it and no hold remains. An external advisor reply, a classifier or auditor verdict, an inspection result or a caller hint can deny, hold or raise taint, and cannot turn a deny or a hold into an allow.
- **Falsified by.** Any allowed call whose Cedar evaluation was a deny, or a hold that no matching approval lifted; any advisor reply that widens a Cedar decision.
- **Attack prevented.** A hijacked agent that talks a model-based component into vouching for an action; a compromised or misconfigured OPA advisor that grants.
- **Enforced in.** `crates/tatarus-policy/src/evaluate.rs` (`evaluate`); `crates/tatarus-engine/src/advisor.rs` (`PolicyAdvisorPort`, restrict-only); `crates/tatarus-pap/src/advisor.rs`.
- **Test that fails if it breaks.** `tatarus-pap::advisor_and_properties::prop_advisor_never_widens_any_cedar_decision`; `tatarus-pap::advisor_and_properties::advisor_is_strictly_restrict_only_never_called_on_cedar_deny_and_enforces_deadlines`; `tatarus-engine::engine_conformance::engine_enforces_floor_cedar_and_json_rules_typed_values_advisor_and_errors_deny`; `tatarus-inspection::lib::the_reader_records_markers_and_advisory_and_only_raises`.
- **Subsumes.** PRIN-002, PRIN-047, PRIN-048, PRIN-049, PRIN-050, ARCH-186, POL-023, INS-003, INS-130, THR-027.
- **Limits.** No auditor model and no open-weight classifier is in the tree, so for those two the clause holds because they do not exist. P1, P2 ([known limits](../kernel/known-limits.md)).

### INV-02. Authority only narrows, and no token outlives 60 s

- **Invariant.** Every token the Token Service mints names exactly one audience, carries a scope that is a subset of its parent's and of the policy maximum, is bound to the caller's key, and expires no later than the earliest of its parent's expiry, the tree's end and 60 s after issue. Only a token's audience can exchange it.
- **Falsified by.** A minted child whose scope is not a subset of its parent's; a child whose `exp` is later than that minimum; a successful exchange by a caller that is not the presented token's audience; an issued token with no key binding.
- **Attack prevented.** Scope widening along a delegation chain; a token replayed at another audience; a stolen token used by a workload that does not hold the key.
- **Enforced in.** `crates/tatarus-token/src/exchange.rs` (`exchange`); `crates/tatarus-token/src/scope.rs`; `crates/tatarus-token/src/limits.rs`.
- **Test that fails if it breaks.** `tatarus-token::exchange_rules::authority_only_narrows_along_any_chain`; `tatarus-token::exchange_rules::a_token_lives_sixty_seconds_at_most`; `tatarus-token::exchange_rules::only_the_audience_exchanges`; `tatarus-token::exchange_rules::an_unbound_token_is_never_issued`; `tatarus-token::exchange_rules::a_round_trip_through_another_audience_never_widens_scope`.
- **Subsumes.** PRIN-019, PRIN-021, PRIN-022, PRIN-023, ARCH-069, DEL-001, DEL-041, DEL-043, DEL-045, IDN-024.
- **Limits.** TS5: `renew` gives a successor up to 60 s whatever the renewed token had left (open decision CCA-025). TS2.

### INV-03. Egress sends exactly the bytes that were decided

- **Invariant.** A `Forward` is bound to the SHA-256 of the payload the Engine allowed and to the sequence number of its WAL record, and egress refuses a body whose digest is not the bound digest. The bytes are the RFC 8785 canonical form under the V9 range rule: below 2^53 in magnitude a number is the nearest IEEE-754 double; from 2^53 inclusive to 1e21 exclusive it is refused; at or above 1e21 it is accepted only when the canonical spelling of that double means exactly the decimal written (`[1e17]` refused, `[1E30]` accepted, `9007199254740994` refused). Rule R is superseded.
- **Falsified by.** A body sent whose SHA-256 differs from the binding the hook produced; a number accepted outside the range rule, so that two parsers read different approved values.
- **Attack prevented.** A proxy, adapter or library that rewrites the body after the decision; a number spelling that one component reads as another value.
- **Enforced in.** `crates/tatarus-pep/src/verdict.rs` (`Forward::bind`); `crates/tatarus-egress/src/gateway.rs` (`EgressRequest::forward`, refusal `EgressDenyReason::BodyNotAuthorised`); `crates/tatarus-canon`.
- **Test that fails if it breaks.** `tatarus-pep::bound::the_binding_digests_exactly_the_bytes_that_are_dispatched`; `tatarus-egress::egress_security::a_body_that_is_not_the_bound_body_is_refused_before_approval`; `tatarus-canon::differential::integers_beyond_two_to_the_53_are_refused_unless_they_are_the_canonical_spelling`; `tatarus-canon::contract_vectors::the_shared_jcs_contract_vectors_and_number_spelling_bounds_hold`.
- **Subsumes.** LIFE-038, LIFE-092, LIFE-132, APR-037, APR-042, INS-179, THR-143.
- **Limits.** EG2: one approval can send the same authorised bytes more than once. Some code comments in `crates/tatarus-envoy` cite `INV-03` for writing the WAL intent before the token exchange; that ordering is INV-07 on this page.

### INV-04. An outage is never an allow, and a refusal is never an outage

- **Invariant.** A dependency that is down, late or unreadable (the token verifier, the Engine, the revocation copy, the WAL, the tree-state lookup) stops the call with 503 and `Retry-After` and no downstream call. A policy refusal is 403. Neither is reported as the other. Any policy evaluation error, malformed advisor reply or unconvertible value is a deny with `policy_error`.
- **Falsified by.** A call forwarded while a dependency it needs did not answer; a 503 for a policy deny; a 403 for an outage; an evaluation error that ends in an allow.
- **Attack prevented.** Inducing a dependency failure to slip a call through (fail-open); a client led to retry a refusal until something lets it through.
- **Enforced in.** `crates/tatarus-core/src/outcome.rs`, `crates/tatarus-core/src/refusal.rs`; `crates/tatarus-pep/src/pipeline.rs`; `crates/tatarus-policy/src/evaluate.rs`.
- **Test that fails if it breaks.** `tatarus-pep::fail_closed::a_503_is_given_for_an_outage_and_for_nothing_else`; `tatarus-pep::fail_closed::an_engine_that_is_down_or_late_is_an_outage_and_an_unusable_answer_is_a_deny`; `tatarus-core::lib::a_refusal_is_never_reported_as_an_outage`; `tatarus-core::lib::a_policy_error_is_a_refusal`; `tatarus-policy::errors_deny::an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches`.
- **Subsumes.** PRIN-018, PRIN-083, PRIN-084, PRIN-085, LIFE-096, LIFE-117, LIFE-118, LIFE-120, POL-016, THR-141.

### INV-05. An approval covers one exact request, once, for one rule

- **Invariant.** An approval counts only as a WebAuthn Level 2 assertion over a challenge derived from H, the SHA-256 of the RFC 8785 canonical request including the preview digest and the ticket nonce; it is used once, within 5 minutes, and only for the rule it was issued for. The vault releases a held credential only when the digest it recomputes equals H.
- **Falsified by.** An approval accepted for a request that differs in any field from the one approved; a second use; a use after 5 minutes; one rule's approval lifting another rule's hold; a vault release whose recomputed digest is not H.
- **Attack prevented.** Approving one request and executing another; replaying an approval; reusing an approval across rules.
- **Enforced in.** `crates/tatarus-approval/src/digest.rs`, `crates/tatarus-approval/src/ticket.rs`, `crates/tatarus-approval/src/webauthn.rs`; `crates/tatarus-vault/src/broker.rs`.
- **Test that fails if it breaks.** `tatarus-approval::digest_and_codes::changing_any_single_field_of_subject_changes_h`; `tatarus-approval::ticket_lifecycle_and_e2e::challenge_single_use_and_five_minute_boundary_are_enforced`; `tatarus-approval::cross_rule_approval::challenge_issued_for_one_rule_is_refused_for_another`; `tatarus-approval::webauthn_and_der::webauthn_level2_accepts_valid_es256_and_ed25519_and_enforces_every_check`; `tatarus-vault::vault_per_call_approval::a_pinned_digest_also_requires_the_recomputed_digest_to_match_the_pin`.
- **Subsumes.** PRIN-026, PRIN-027, PRIN-028, PRIN-030, PRIN-031, APR-003, APR-032, APR-042, APR-052, APR-053, APR-089, POL-046, IDN-130, IDN-131.
- **Limits.** PRIN-029 (a display the broker cannot alter) is not built beyond the template. ENG-3: when a label refuses a sink, any approval present is taken as the declassification for every argument. THR-210 stands: a human can approve an accurately shown harmful request.

### INV-06. No credential reaches the workload

- **Invariant.** A governed workload never receives a third-party credential. The vault releases one only against a valid token or call handle; egress injects it on the outbound connection only, toward the origin pinned for it, and a break-glass bypass cannot widen that origin. Inside a sandbox there are no ambient credentials, no cloud metadata endpoint and no long-lived keys.
- **Falsified by.** A credential, or its canary, visible in anything returned to the agent; an injection toward any origin but the pinned one; a release without a valid proof; (sandbox) a credential, metadata response or key readable inside a sandboxed process.
- **Attack prevented.** An agent, or content that instructs it, reading and exfiltrating a credential; an SSRF that carries a credential to an attacker's origin.
- **Enforced in.** `crates/tatarus-vault/src/broker.rs`; `crates/tatarus-egress/src/gateway.rs` (`PinnedEgressCredential`). Sandbox and shim: not built.
- **Test that fails if it breaks.** `tatarus-vault::vault_broker_security::agent_never_reads_third_party_credential_and_canary_is_scrubbed`; `tatarus-vault::vault_broker_security::releases_credential_only_for_valid_token_or_call_handle_and_blocks_all_invalid_proofs`; `tatarus-egress::egress_security::pinned_origin_credential_injection_emits_exactly_one_receipt_and_bypass_cannot_widen_origin`. Sandbox clause: **MISSING** (`sandbox` and `shim` have no code).
- **Subsumes.** PRIN-133, ARCH-072, ARCH-176, IDN-127, IDN-129, THR-081, SBX-029, SBX-030, SBX-053.
- **Limits.** IDN-141: a killed provider credential stays valid at the provider until it expires.

### INV-07. No record, no action

- **Invariant.** The payload of a high-impact call is released only after its dispatch intent is durable at a Receipt WAL quorum, and its outcome is recorded after. A WAL that is unavailable or short of quorum refuses the dispatch with 503. A credentialed egress call that finds the receipt ring full is refused before the credential is injected.
- **Falsified by.** Any released high-impact payload with no durable intent before it; a dispatch that proceeds on a quorum shortfall; a credential injected with nowhere to record it.
- **Attack prevented.** An action with no record of it (repudiation, or exfiltration hidden under load); a crash between dispatch and record that leaves no trace.
- **Enforced in.** `crates/tatarus-dispatch-record/src/recorder.rs` (`DispatchRecorder`); `crates/tatarus-wal`; `crates/tatarus-egress/src/gateway.rs`.
- **Test that fails if it breaks.** `tatarus-dispatch-record::dispatch_record::high_impact_call_writes_quorum_intent_before_payload_and_outcome_after_with_clean_reconcile`; `tatarus-dispatch-record::dispatch_record::wal_quorum_shortfall_refuses_dispatch_and_close_record_clears_minority_intent`; `tatarus-dispatch-record::dispatch_record::wal_unavailable_refuses_with_503_record_unavailable_and_never_dispatches`; `tatarus-egress::egress_security::a_credentialed_call_with_the_receipt_ring_full_is_refused_and_an_uncredentialed_one_is_not`.
- **Subsumes.** PRIN-038, PRIN-039, PRIN-040, ARCH-190, ARCH-191, LIFE-005, LIFE-136, OBS-046, OBS-049, DEP-056, DEP-058.
- **Limits.** W3: whether a Mint is high-impact depends on a field the writer sets. W6: the 15 ms write deadline was never measured on real storage.

### INV-08. A killed tree is not forwarded

- **Invariant.** A call whose tree, workload or tenant is on the verified revocation copy is refused at gate 2, and again at the second look after the Engine replies, whatever the copy's freshness; a copy that cannot be read again stops the call; a kill is acknowledged only once it is durable. At every connected gateway this holds within 1 s at the 99th percentile of the durable commit.
- **Falsified by.** A forward of a listed call; a kill acknowledged and then lost; (bound) a gateway that forwards a call for a killed tree more than 1 s after the commit at p99.
- **Attack prevented.** A hijacked tree that keeps acting after the operator kills it, including a kill that lands while the Engine is deciding.
- **Enforced in.** `crates/tatarus-pep/src/pipeline.rs` (`revocation` at gate 2 and at the second look); `crates/tatarus-pep/src/freshness.rs`; `crates/tatarus-revocation-state/src/revocation.rs`; `crates/tatarus-egress` (kill at egress).
- **Test that fails if it breaks.** `tatarus-pep::fail_closed::a_listed_call_is_revoked_whatever_the_freshness`; `tatarus-pep::steps::a_kill_that_arrived_while_the_engine_worked_stops_the_call`; `tatarus-pep::steps::a_copy_that_cannot_be_read_again_stops_the_call`; `tatarus-revocation-state::foundations::kill_acknowledgment_authenticates_the_request_and_the_durable_record`. The 1 s p99 clause: **MISSING** (no gateway is built; the drills in the [control matrix](control-matrix.md) row 5 are same-host or two watchers on kind).
- **Subsumes.** PRIN-032, PRIN-033, PRIN-035, PRIN-079, ARCH-259, LIFE-200, REV-007, REV-009, REV-096.
- **Limits.** RS1, N5; no stream is reset by a kill, because no gateway holds one.

### INV-09. Nothing runs unpinned

- **Invariant.** A tool is listed and callable only while the RFC 8785 digest of its covered definition members equals the pin in a registry file signed by two distinct registry reviewers, and while its backend is not quarantined by a lapsed review. A change to any covered member hides that tool and refuses calls to it. Models, prompts and skills are admitted only from a signed AgentBOM.
- **Falsified by.** A drifted tool listed or called; a registry file with fewer than two distinct reviewer signatures loaded; a quarantined backend's tool served; (AgentBOM) a component admitted without a signed bill of materials.
- **Attack prevented.** A rug-pull change to a tool definition after review; a poisoned tool description; a registry edit by one insider.
- **Enforced in.** `crates/tatarus-registry/src/drift.rs` (`Registry::check_tools_list_at`), `crates/tatarus-registry/src/pin.rs`, `crates/tatarus-registry/src/sign.rs`; `crates/tatarus-mcp/src/toollist.rs` (`filter_tools_list`). The gateway composition is in `crates/tatarus-dataplane-diff/src/pin_gate.rs`. AgentBOM admission: not built (`agentbom-compiler` and `controller` have no code).
- **Test that fails if it breaks.** `tatarus-registry::suite::a_tool_that_changed_any_covered_member_is_hidden`; `tatarus-registry::suite::one_signature_is_refused`; `tatarus-registry::suite::two_signatures_by_one_person_are_refused`; `tatarus-dataplane-diff::pin_gate_quarantine::a_quarantined_remote_saas_mcp_server_serves_and_runs_nothing_from_its_review_date`. AgentBOM clause: **MISSING**.
- **Subsumes.** PRIN-069, PRIN-070, PRIN-072, ARCH-091, ARCH-092, ARCH-132, LIFE-041, LIFE-047, MED-026, MED-066.

### INV-10. Only Zones 1 and 2 instruct, and the Engine decides the zone

- **Invariant.** The Engine derives each argument's zone from the tree's provenance index; a zone the caller supplies may only be the derived zone or a less trusted one, and anything looser is a deny. A Zone 3 value never satisfies a rule that requires Zone 1 or 2. A zone label written inside content is ignored, and forged spotlighting markers are stripped.
- **Falsified by.** An allowed call in which an argument whose derived zone is 3 met a rule requiring Zone 2 or better; a caller zone looser than the derived one accepted; content that names itself Zone 1 and is treated so.
- **Attack prevented.** An adapter that launders Zone 3 content into a trusted argument; a web page or tool result that carries an instruction; marker forgery.
- **Enforced in.** `crates/tatarus-engine/src/engine.rs` (`derive_arg_zones`); `crates/tatarus-core/src/zone.rs`; `crates/tatarus-inspection` (zones and spotlighting).
- **Test that fails if it breaks.** `tatarus-engine::arg_zone_derivation::caller_zones_looser_than_the_derived_zone_are_refused_with_policy_error`; `tatarus-engine::eight_gate_slice::derived_arg_zones_allow_trusted_zone2_memo_and_deny_untrusted_zone3_memo`; `tatarus-core::lib::only_zones_one_and_two_may_instruct`; `tatarus-inspection::adversarial_security::zone_labels_in_content_are_ignored_and_tampered_blocks_drop_to_zone3`; `tatarus-inspection::lib::nested_and_split_marker_forgery_is_stripped_to_fixed_point`.
- **Subsumes.** PRIN-024, PRIN-064, ARCH-034, INS-025, INS-041, INS-045, INS-084.
- **Limits.** INS-3: the injection detector is a fixed phrase list and advisory. INS-057: tool-hook mode cannot stop repository rule files from instructing the agent.

### INV-11. The deceived user is never the approver

- **Invariant.** While a tree's effective taint has `untrusted_content` set, or its taint record cannot be read, a hold whose only approver is the user in `sub` is a deny (`policy_error`, `DenialDetail::SelfApprovalUnderUntrustedContent`, naming the rule), and that user's own approval fact is not read. An advisor hold for the self user on such a tree, or for a subject that is not a user, is refused the same way, by `tatarus-pap` and by the Engine (`policy_error` at Authorize, before anyone is asked). Holds for a group are routed to the group. The tree's taint is the one read from its record, whatever a bundle's `PerValueWhenTrusted` opt-in ([ADR-0028](../adr/0028-provenance-per-value.md), CR-20) lets the rules read: the opt-in clears `untrusted_content` only in the `context.tree` attribute the Cedar rules see, never in the decision input, the permit, the advisor's input or this check. On such a tree a verified approval releases an argument's label to a sink only when the Engine can show that a group gave it (the store's or the advisor's hold names a group); a self-approval, or one for a rule the Engine cannot place, releases nothing.
- **Falsified by.** A call on such a tree allowed on the requesting user's own approval, including through an advisor hold, a bundle that relaxes the coarse flag, or the release of a refused sink.
- **Attack prevented.** Indirect prompt injection that makes the agent ask its own user to approve the exfiltration the content asked for.
- **Enforced in.** `crates/tatarus-policy/src/evaluate.rs` (`evaluate`, `evaluate_with_rule_taint`, `RuleTaint`: the self-approval check reads `context.tree`, not the view the rules read), `crates/tatarus-policy/src/decision.rs`; `crates/tatarus-pap/src/advisor.rs`; `crates/tatarus-engine/src/engine.rs` (`DecisionEngine::evaluate_call`: the policy input keeps `tree_taint`, the advisor `RestrictHold` arm refuses a self hold, and the sink-release filter keeps only group approvals on such a tree). Commits c900b2f and b88f78a (ledger CR-07); the Engine and relaxation parts are the 2026-12-09 fixes recorded in [ADR-0028](../adr/0028-provenance-per-value.md).
- **Test that fails if it breaks.** `tatarus-policy::permit_binding::a_self_approval_hold_on_a_tree_with_untrusted_content_is_a_deny`; `tatarus-policy::permit_binding::a_self_approval_hold_stays_a_deny_when_the_rules_read_untrusted_content_cleared`; `tatarus-pap::advisor_and_properties::advisor_is_strictly_restrict_only_never_called_on_cedar_deny_and_enforces_deadlines` (step 8); `tatarus-engine::advisor_hold::advisor_self_hold_on_a_tree_with_untrusted_content_is_a_policy_error`; `tatarus-engine::advisor_hold::advisor_self_hold_for_a_subject_that_is_not_a_user_is_a_policy_error`; `tatarus-engine::advisor_hold::on_a_tainted_tree_only_a_group_approval_releases_an_untrusted_argument_to_a_sink`; `tatarus-engine::provenance_labels::a_self_hold_on_a_tainted_tree_is_refused_even_when_the_bundle_relaxes_the_coarse_flag`.
- **Subsumes.** PRIN-026 (for tainted trees), POL-102; it narrows the residual risk THR-210. No register entry states the rule itself: it is the fail-closed default for [open question](open-questions.md) C-5, whose owner decision (which group approves) is still open.

### INV-12. Every mint reads the tree as it is now

- **Invariant.** Every exchange and renewal reads the tree's revocation, taint and destructive set from the installed `TreeStateLookup`. A tree the lookup reports revoked is refused; a lookup that does not answer, or no lookup at all, refuses every exchange and renewal; an external sink is refused for a tree with exfiltration-risk taint; a destructive scope is refused without an approval.
- **Falsified by.** A token minted for a revoked tree, or while the lookup is absent or silent.
- **Attack prevented.** A killed or tainted tree that keeps minting through a node whose copy is stale; a mint that assumes the tree is clean.
- **Enforced in.** `crates/tatarus-token-service/src/service.rs` (`TreeStateLookup`). Commit 282cc41.
- **Test that fails if it breaks.** `tatarus-token-service::audit_remediation::a_tree_the_lookup_reports_revoked_is_refused_at_exchange_and_renewal`; `tatarus-token-service::audit_remediation::a_lookup_that_does_not_answer_refuses_every_exchange_and_renewal`; `tatarus-token-service::audit_remediation::an_external_sink_is_refused_for_a_tree_with_exfiltration_risk_taint`; `tatarus-token-service::audit_remediation::a_destructive_scope_is_refused_without_an_approval`.
- **Subsumes.** PRIN-034, DEL-053, DEL-068, REV-012, REV-014, REV-102, THR-101.
- **Limits.** The lookup is a port the caller installs ([open question](open-questions.md) C-14). TS2, TS4.

### INV-13. An acknowledged record survives, or the log refuses to open

- **Invariant.** The Receipt WAL, the persistent Audit Ledger and the signed revocation journal acknowledge an append only after it is synced. At open, the bytes after the last verifying frame are truncated only when no frame verifies anywhere after them and they are no longer than one frame (trailing zeros aside); damage before a good frame, or in any segment but the last, refuses to open and leaves the file as it is. A failed journal write poisons the handle.
- **Falsified by.** An open that succeeds after dropping a record that a verifying record follows; an acknowledged record missing after a clean reopen; a handle that accepts writes after a failed one.
- **Attack prevented.** Corrupting the middle of a log to delete evidence while the node keeps running; silent loss of acknowledged records after a crash.
- **Enforced in.** `crates/tatarus-wal/src/framed.rs` (`open`); `crates/tatarus-audit-ledger/src/store.rs` (`open`); `crates/tatarus-revocation-state/src/signed.rs`. Commits 7ecb5d3 and c806a93.
- **Test that fails if it breaks.** `tatarus-wal::suite::garbage_longer_than_one_frame_after_the_last_good_frame_refuses_to_open`; `tatarus-wal::suite::a_flipped_byte_before_a_good_frame_refuses_to_open_and_leaves_the_file`; `tatarus-wal::suite::every_cut_within_the_last_frame_is_a_torn_tail_that_is_repaired`; `tatarus-audit-ledger::persistence::a_failed_journal_write_poisons_the_handle_and_nothing_unacknowledged_survives`; `tatarus-audit-ledger::persistence::damage_before_a_good_record_refuses_to_open_and_leaves_the_file`; `tatarus-revocation-state::lib::open_refuses_anything_but_one_unterminated_final_line`.
- **Subsumes.** REV-004, REV-096, OBS-047, OBS-048, DEP-058, DEP-073.
- **Limits.** W8, AL2: damage confined to the very last frame cannot be told from a torn write and is repaired, losing at most that one acknowledged record.

### INV-14. A kill holds to its bound, and the journal cannot be filled

- **Invariant.** A persistent kill never expires. A tree kill and a session cutoff stay in the effective set until their bound and not after. Capacity counts only entries in force and recovers after expiry, so expired entries cannot make the authority refuse a new kill. Compaction keeps the chain verifiable; a replica resumes only from a snapshot that verifies; partition mode never lifts a kill.
- **Falsified by.** A persistent kill missing from the effective set at any time; a bounded kill gone before its bound; a new kill refused for capacity while expired entries are counted; a tampered snapshot installed.
- **Attack prevented.** Filling the journal with automated events so that the operator's kill is refused; a stale or forged snapshot that drops a kill; a partition used to lift one.
- **Enforced in.** `crates/tatarus-revocation-state/src/revocation.rs` (`effective_until_unix_ms`, `compact`); `crates/tatarus-revocation-api`; `crates/tatarus-revocation-global`. Commit dd86f95.
- **Test that fails if it breaks.** `tatarus-revocation-state::lifecycle::a_tree_kill_expires_at_its_bound_and_a_persistent_kill_never_does`; `tatarus-revocation-state::lifecycle::capacity_counts_entries_in_force_and_recovers_after_expiry`; `tatarus-revocation-state::lifecycle::a_snapshot_verifies_standalone_and_a_tampered_one_is_refused`; `tatarus-revocation-api::pull::a_replica_the_authority_rejected_resumes_from_a_verified_snapshot`; `tatarus-revocation-global::partition_freshness::partition_mode_restores_local_trees_only_and_never_lifts_a_kill`.
- **Subsumes.** REV-054, REV-092, REV-130, REV-132.
- **Limits.** RS2, RS4, RS6; RS7: there is no lift at all, so REV-132's two-person lift is not built.

### INV-15. One receipt format, and two verifiers agree on it

- **Invariant.** Every receipt is a DSSE envelope over RFC 8785 canonical JSON, with a link hash over the payload and a contiguous sequence, chained into an RFC 6962 Merkle tree whose node-signed checkpoints the ledger root countersigns. The Rust ledger and the Go verifier give the same verdict on every case of the shared corpus. Reconciliation of WAL intents, receipts and the mint log flags every orphan and forgery.
- **Falsified by.** A corpus case on which the two verifiers disagree; a chain with a gap, a reordered record or an altered payload that verifies; a mint with no receipt that reconciliation passes.
- **Attack prevented.** Dropping or editing a receipt; a parser differential that lets one verifier accept what the other refuses.
- **Enforced in.** `crates/tatarus-audit-ledger/src/chain.rs`, `crates/tatarus-audit-ledger/src/merkle.rs`; `controller/internal/receipts/ledger.go`. Commit c806a93.
- **Test that fails if it breaks.** `tatarus-audit-ledger::wire_fixtures::the_shared_receipt_corpus_is_what_the_seeds_make_and_verifies_as_the_manifest_says`; `tatarus-audit-ledger::wire_fixtures::the_accepted_corpus_names_the_refusals_a_verifier_must_make`; Go: `TestCorpusVerdictsMatchTheManifest` and `TestLocalMutationsOfTheReferenceCaseAreRefused` in `controller/internal/receipts/ledger_test.go`; `tatarus-audit-ledger::reconciliation::three_way_completeness_reconciliation_catches_orphan_tokens_missing_receipts_open_intents_and_forged_records`.
- **Subsumes.** PRIN-003, ARCH-044, ARCH-216, LIFE-140, OBS-001, OBS-067, OBS-073, OBS-074, OBS-075.
- **Limits.** AL3: the Go verifier is for exported chains only. W10, W11.

### INV-16. One freshness policy at every credential clock check

- **Invariant.** Every judgement of a credential's time (a delegation token's `iat` and `exp`, an exchange proof, a federated token, an edge access token) goes through `tatarus_core::freshness::FreshnessPolicy`. By default a timestamp more than one second ahead of the verifier's clock is not yet valid, and a credential is expired from the millisecond its issuer named, with no leeway. No policy can allow more than five minutes ahead or thirty seconds past expiry.
- **Falsified by.** A verifier that accepts a credential at or after its `exp` under the default policy, or a timestamp more than the policy's skew ahead; a policy built outside the caps.
- **Attack prevented.** Replaying an expired credential through the most lenient gate; a token fresh at one gate and stale at the next; a clock pushed ahead to stretch a lifetime.
- **Enforced in.** `crates/tatarus-core/src/freshness.rs` (`FreshnessPolicy`), used by `crates/tatarus-token/src/signed.rs`, `crates/tatarus-exchange-proof/src/lib.rs`, `crates/tatarus-federation/src/adapters.rs` and `crates/tatarus-edge-auth/src/config.rs`. Commit f78bbc8.
- **Test that fails if it breaks.** `tatarus-core::lib::a_timestamp_is_not_yet_valid_one_millisecond_past_the_skew`; `tatarus-core::lib::a_credential_is_expired_at_the_millisecond_its_issuer_named`; `tatarus-core::lib::the_caps_refuse_one_millisecond_too_much`; `tatarus-federation::federation_matrix::an_adapter_judges_time_by_its_freshness_policy_and_can_be_tightened`; `tatarus-edge-auth::suite::the_leeways_are_one_freshness_policy_with_the_crate_caps`; `tatarus-exchange-proof::exchange::bounded_future_clock_skew_within_500ms_is_admitted_and_over_bound_is_rejected`.
- **Subsumes.** LIFE-022, DEL-029, DEL-053, DEL-100.
- **Limits.** Nine other time constants are staleness bounds, not credential rules, and do not go through the policy (commit f78bbc8 classifies them). TS4: every call takes its time from the caller.

### INV-17. A key signs only for the caller it was bound to, under attested custody

- **Invariant.** Signing and derivation go through a `KeyHandle` bound to one workload when the process is wired, and a handle signs as that workload and no other. Custody is a `CustodyAttestation` under the pinned root; the software store can attest only evaluation custody, and a hardware claim over it is refused. A high-impact WAL statement under evaluation custody is refused. A store run as root, or holding files another user owns, refuses to open by default. Root keys in production are generated in a hardware module and cannot be exported.
- **Falsified by.** A signature made for a caller other than the handle's; a hardware custody claim accepted for the software store; a high-impact statement accepted under evaluation custody; (hardware) a root key exported.
- **Attack prevented.** In-process code that names another caller to get its signature; a forged hardware claim to pass the high-impact gate; key files planted or read by another user.
- **Enforced in.** `crates/tatarus-crypto/src/keymanager.rs` (`KeyHandle`, `CustodyAttestation`), `crates/tatarus-crypto/src/keystore.rs`; `crates/tatarus-wal` (high-impact gate). Commit 5a57abd (ledger CR-23).
- **Test that fails if it breaks.** `tatarus-crypto::custody_handles::a_handle_is_bound_once_and_application_code_names_no_caller`; `tatarus-crypto::custody_handles::the_software_store_attests_evaluation_and_a_hardware_claim_over_it_is_refused`; `tatarus-crypto::custody_handles::a_store_is_opened_under_a_policy_and_root_is_refused_by_default`; `tatarus-crypto::lib::sign_with_root_refuses_the_wrong_caller`; `tatarus-wal::suite::a_high_impact_statement_under_evaluation_custody_is_refused`. Hardware clause: **MISSING** (no KMS or HSM backend).
- **Subsumes.** KEY-003, KEY-012, KEY-013, KEY-016, KEY-038.
- **Limits.** C2: application code can still name an arbitrary caller on the older per-call path. C3: the issuer does not yet demand the attestation.

### INV-18. Labels only rise

- **Invariant.** Every value carries a provenance label set from its origin. Joining labels never lowers a zone and never clears a flag; a label is lowered only by an explicit declassification recorded in the label. A missing or unreadable taint record is fully tainted. Under a bundle that sets a `SinkPolicy`, an untrusted argument is denied at a sink its label refuses.
- **Falsified by.** A join less restrictive than either input; a value whose label fell with no recorded declassification; an unknown taint view treated as clean; an untrusted argument reaching a refused sink under an opted-in policy.
- **Attack prevented.** Laundering a label by combining values; read-then-send exfiltration; deleting a taint record to look clean.
- **Enforced in.** `crates/tatarus-core/src/provenance.rs` (`join`, `SinkPolicy`); `crates/tatarus-core/src/taint.rs` (`TaintView::Unknown`); `crates/tatarus-engine/src/provenance.rs`. Commit 4e0bf60.
- **Test that fails if it breaks.** `tatarus-core::lib::join_is_monotone_commutative_idempotent_and_never_lowers`; `tatarus-core::lib::join_never_clears_a_flag`; `tatarus-core::lib::declassification_is_recorded_in_the_label_and_returned`; `tatarus-core::lib::a_missing_record_is_fully_tainted`; `tatarus-engine::provenance_labels::an_untrusted_argument_to_a_disallowed_sink_is_denied_with_the_fixed_reason`.
- **Subsumes.** PRIN-077, ARCH-037, DAT-122, DEP-065, DEP-156, KEY-104.
- **Limits.** ENG-1: under the default `SinkPolicy::cedar_only()` the label check denies nothing. ENG-2: the opt-in is a per-request field the adapter sets, not part of the signed bundle.

### INV-19. Team policy cannot weaken the platform floor

- **Invariant.** The platform floor holds only forbid and hold rules, and a matching floor forbid is a deny that no team permit lifts. A floor change that loosens a prior deny or hold is refused at publish unless both signers name it, and the Engine refuses at reload any bundle that weakens the floor it recorded on disk, including after the record is edited by hand.
- **Falsified by.** A call the previous floor denied that is allowed after a bundle change two signers did not name.
- **Attack prevented.** A team or one insider that quietly weakens the floor through a bundle, a retyped scope or an edited floor record.
- **Enforced in.** `crates/tatarus-pap/src/proofs.rs` (proof 2), `crates/tatarus-pap/src/bundle.rs` (`engine_floor_record_path`, floor record at load); `crates/tatarus-policy/src/evaluate.rs` (forbid precedence).
- **Test that fails if it breaks.** `tatarus-pap::proofs_and_lint::floor_monotonicity_blocks_quiet_weakening_and_enforces_two_signer_exceptions`; `tatarus-pap::engine_floor_record::a_floor_record_edited_by_hand_cannot_weaken_the_floor`; `tatarus-pap::floor_scope_retype::a_floor_forbid_retyped_to_a_type_no_request_carries_fails_proof_2`; `tatarus-engine::eight_gate_slice::the_platform_floor_denies_above_the_ceiling`.
- **Subsumes.** PRIN-017, POL-039, POL-040, POL-062, POL-064, POL-066, POL-121.
- **Limits.** P7: a floor rule that can never match loads with a warning and stops nobody.

### INV-20. Egress dials only the addresses it vetted

- **Invariant.** An allowed external egress request carries the set of resolved addresses it vetted (globally routable; no private, loopback, link-local or cloud-metadata address, in any form including IPv4-mapped and NAT64), and the transport dials only those. A redirect is resolved and vetted again or refused; caller authorisation and internal headers are stripped.
- **Falsified by.** A connection opened to an address outside the approval's vetted set, or to a blocked range on an external route.
- **Attack prevented.** SSRF to cloud metadata or internal services; DNS rebinding between the check and the connect; a redirect to an internal address.
- **Enforced in.** `crates/tatarus-net/src/egress.rs`; `crates/tatarus-egress/src/origin.rs`; `crates/tatarus-egress/src/gateway.rs` (`ApprovedEgressRequest::vetted_ips`). Commit 7fb91d9.
- **Test that fails if it breaks.** `tatarus-egress::egress_security::an_allowed_request_binds_its_vetted_addresses_and_refuses_any_other_dial`; `tatarus-egress::lib::blocks_all_ssrf_ip_ranges_including_ipv4_mapped_and_nat64`; `tatarus-egress::property_invariants::private_and_metadata_ipv4_never_routable_even_when_ipv6_wrapped`; `tatarus-net::lib::dialling_a_refused_address_opens_no_connection`; `tatarus-egress::egress_security::uncredentialed_external_egress_strips_caller_auth_internal_headers_and_blocks_rebound_redirect`.
- **Subsumes.** IDN-128, MED-097, MED-098, MED-099, MED-101, MED-102.
- **Limits.** The deployer's half, egress denied by default for governed workloads (PRIN-011), has no test here.

## What changed from the earlier list

| Earlier | Now | Change |
| --- | --- | --- |
| INV-01 Rules decide, models only advise | INV-01 | Same property; the "differential tests" verification is replaced by the named tests. |
| INV-02 Authority only narrows | INV-02 | Adds key binding and the audience rule. |
| INV-03 Byte-exact authorization | INV-03 | Same, with the forward binding and egress refusal named; the V9 range rule is kept word for word in substance. |
| INV-04 Fail-closed on any trust dependency | INV-04 | Adds that a refusal is never reported as an outage. |
| INV-05 Human approval bound to exact request | INV-05 | Adds single use, the 5-minute window and the one-rule binding. "Re-verified at mint" is INV-12's mint-time read plus APR-052. |
| INV-06 No credentials in sandbox | INV-06 | Widened to the workload; the sandbox clause is `MISSING` because no sandbox exists. |
| INV-07 Evidence before effect | INV-07 | Same, with the quorum and the receipt-ring refusal. |
| INV-08 Kill-switch ≤ 1 s p99 | INV-08 | The functional half is tested; the 1 s p99 bound is `MISSING`. The earlier row read as met. |
| INV-09 Supply-chain pin | INV-09 | Tool pins and two-reviewer signing are tested; the AgentBOM clause is `MISSING`. |
| INV-10 Data zones respected | INV-10 | Adds that the Engine, not the caller, derives the zone. The exfiltration clause (Zone 3 plus sensitive data needs approval) is POL-102, partly INV-11 and INV-18. |

`docs/security-invariants-expanded.md` keeps its test vectors for INV-01 to INV-10 and is not changed by this page.

## Residual risks that no invariant removes

- Adaptive prompt injection that stays within allowed tool calls. Behaviour profiling (`behaviour-detector`) is not built.
- Provider-hosted tools that cannot be spotlighted ([open question](open-questions.md) C-12).
- Quantum-resistant algorithms are not required; no hybrid mode is built.
- A human who approves an accurately shown harmful request (THR-210).
- Every row in the [known limits](../kernel/known-limits.md) that the entries above point to.

## Keeping this page honest

- A test named here must exist under that name. When a test is renamed or removed, change this page in the same commit.
- Replace a `MISSING` only with a test whose body you have read and that fails when the clause breaks.
- Do not add a twenty-first invariant. Merge, or retire one with a reason.
- Before a control is claimed as supported, record its passing test and the checked revision in `Verified CI`, and have an independent review reproduce it (the earlier list's operational rules, which still apply).
