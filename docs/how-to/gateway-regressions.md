# Review Release 1a gateway regressions

Use this index to check what CI exercised for buffered MCP calls through Envoy.
At [72e769bf](https://github.com/aisecnomad/Nexus-TatarusGate/commit/72e769bf25fecf0de18ad4dafc6d0933e75137c1)
the [Rust job](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/53078766886/job/164363322780)
reported the component and integration cases below as passing. The separate
[Envoy job](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/53078767031/job/164363260353)
ran the three cases marked **stock Envoy**. These run on one host and are
ignored by a default Cargo test run. Links follow the current source. Check
the matching logs again for the candidate revision.

## Failure handling

**Processing server unavailable.** After a successful control call, the
stock Envoy fixture returns 503 and the backend sees no request. This stops
the shared server. A failure confined to `ext_proc` after a successful
`ext_authz` check still needs separate deployment evidence.

- **Stock Envoy** [`when_the_server_is_gone_the_call_fails_closed_with_a_503`](../../crates/tatarus-envoy-grpc/src/path/tests/wire/envoy_live.rs)

**Envoy timeout.** The binary refuses a configuration with insufficient
time for exchange. A gRPC fixture checks that a missing backend response
ends at the shorter deadline and the reservation stays held. Neither test
observes stock Envoy's own message timer expiring during a deployed write.

- [`the_binary_refuses_a_message_timeout_that_leaves_no_room_for_the_exchange`](../../crates/tatarus-extproc-server/tests/service_binary.rs)
- [`the_deadline_envoy_sends_is_kept_and_the_servers_own_is_a_cap`](../../crates/tatarus-envoy-grpc/src/path/tests/wire.rs)

**Stale revocation heartbeat.** The enforcement library refuses writes with
503 before spending budget. The processor's read check accepts a heartbeat
aged 4,999 ms and refuses one aged 5,000 ms, even for a live tree. These
controlled clock checks cannot measure when the last backend call arrived.

- [`a_node_with_a_stale_heartbeat_writes_nothing_however_small`](../../crates/tatarus-pep/tests/fail_closed.rs)
- [`release_reads_require_a_current_heartbeat_even_on_a_live_tree`](../../crates/tatarus-extproc-server/src/deployment/ports.rs)

**Write-ahead log (WAL) failure.** A failed grant or intent append returns
503 before the backend changes. After commit the caller can receive 200 with
`x-tatarus-outcome-record: unrecorded`. Recovery checks the original signed
outcome and a single backend effect. The fixture uses in-process WAL
transport. A successful reply alone cannot establish durability or prove
that every replica blocks dependent writes. Follow the
[recovery procedure](recover-dispatch-outcomes.md).

- **Stock Envoy** [`an_approved_write_through_stock_envoy_commits_once`](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)
- **Stock Envoy** [`an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome`](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)

**Duplicate delivery and lost response.** The connector recognizes a repeated
dispatch. After a lost response it reports 504 with `outcome_unknown` until
it can resolve the original commit without another dispatch. Separately,
the gateway fixture records `Unknown` for an unreadable reply after commit.

- [`the_write_is_made_once_and_the_retry_of_the_same_dispatch_is_the_same_write`](../../crates/tatarus-connector/tests/connector_path.rs)
- [`a_lost_write_response_is_resolved_from_the_commit_without_redispatch`](../../crates/tatarus-connector/tests/connector_path.rs)
- [`an_unreadable_write_reply_is_unknown_even_when_the_resource_committed`](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs)

## MCP request and credential checks

**Tool definitions.** The server fixture hides a drifted definition during
listing. The differential test checks both listing and refusal at call time
against a changed definition. A live change between discovery and dispatch
on the same deployed route remains unverified here.

- [`a_tool_whose_definition_drifted_from_its_pin_is_not_listed`](../../crates/tatarus-extproc-server/tests/deployment_path.rs)
- [`changed_tool_definition_at_server_is_caught_on_list_and_call`](../../crates/tatarus-dataplane-diff/tests/phase2_exit_gates.rs)

**Arguments.** The MCP parser rejects duplicate members and oversized
bodies. The schema validator bounds recursive evaluation and the policy
adapter denies undeclared arguments. These tests exercise separate layers.
The whole-body limit differs from a per-argument limit. The cases do not
establish a gateway response for every type mismatch or nesting limit.

- [`duplicate_members_are_refused_at_every_depth`](../../crates/tatarus-mcp/src/jsonrpc.rs)
- [`a_body_over_the_limit_is_too_large`](../../crates/tatarus-mcp/src/jsonrpc.rs)
- [`a_deeply_nested_instance_against_a_recursive_schema_is_checked_to_the_limit_and_no_further`](../../crates/tatarus-schema/tests/bounded.rs)
- [`an_argument_the_schema_does_not_declare_is_a_deny`](../../crates/tatarus-policy/tests/errors_deny.rs)

**Workload, hops and audience.** The gateway checks pod and certificate
binding. The connector refuses the gateway credential from the agent over
mutual TLS. Separate gateway adapter and token service tests cover hop
spending and audience mismatch. Credential binding alone cannot establish
backend isolation or default-deny egress.

- [`a_credential_for_another_pod_or_another_certificate_is_refused_at_check`](../../crates/tatarus-extproc-server/tests/deployment_path.rs)
- [`the_gateway_reaches_the_connector_over_mutual_tls_and_the_agent_cannot_use_its_credential`](../../crates/tatarus-connector/tests/mtls_path.rs)
- [`a_hop_budget_the_engine_target_cannot_spend_is_refused_before_the_intent`](../../crates/tatarus-envoy/tests/differential_replay.rs)
- [`hop_budget`](../../crates/tatarus-token-service/tests/phase1_attack_matrix.rs)
- [`audience_replay`](../../crates/tatarus-token-service/tests/phase1_attack_matrix.rs)

## Own-origin approval

The HTTP fixture requires the page's origin for state changes. The WebAuthn
verifier separately refuses an assertion from another origin. Shared vectors
check the canonical approval digest `H`.

- [`state_changing_requests_need_the_pages_own_origin`](../../crates/tatarus-approval-verifier/tests/origin_http.rs)
- [`an_assertion_from_another_origin_or_an_unknown_credential_is_refused_and_counted`](../../crates/tatarus-approval-verifier/tests/ceremony.rs)
- [`approval_digest_h_matches_shared_cross_language_known_answer_vectors`](../../crates/tatarus-approval/tests/digest_and_codes.rs)

A team permit alone cannot mint the pilot write. The multi-service fixture
checks that the same `H` reaches intent, approval use, mint and backend
commit, and that the approval cannot be reused. It uses a test authenticator
on loopback. It does not prove that every high-impact route requires a
human using a retained key on the deployed origin.

- [`the_pilot_refuses_even_a_team_permitted_write_before_minting`](../../crates/tatarus-extproc-server/tests/token_exchange.rs)
- [`deployed_write_path_end_to_end_across_separate_mtls_services`](../../crates/tatarus-extproc-server/tests/deployed_write_path.rs)

Use the [engineering checker](check-engineering-claims.md) for its selected
local cases. Keep [cluster qualification](qualify-release-1a.md) separate.
A release decision still requires evidence from the candidate deployment
and independent review.
