"""Exact, non-ignored Rust regressions for the thirteen architecture rows.

These are repeatable engineering checks. They cannot qualify a deployment.
Each entry names the crate, Cargo integration target (None for lib) and test.
"""

INSPECTION = ("tatarus-inspection", "adversarial_security")
GOVERNANCE = ("tatarus-governance", "contracts")
MATRIX = {
    1: ("Spotlighting", [
        (*INSPECTION, "spotlighting_strips_deeply_nested_and_cross_syntax_marker_forgeries"),
        ("tatarus-inspection", None, "spotlight::tests::markers_are_cache_stable_for_same_block_and_distinct_across_blocks"),
    ]),
    2: ("Fast path", [
        (*INSPECTION, "fast_path_is_strictly_restrict_only_and_detects_homoglyph_and_tag_smuggling"),
        (*INSPECTION, "window_cache_isolates_tenants_policy_digests_pins_and_zones"),
    ]),
    3: ("Alignment auditor", [
        (*INSPECTION, "auditor_contract_rejects_malformed_json_same_family_and_ungrounded_partner_runs"),
        (*INSPECTION, "pending_audit_ticket_transitions_and_deep_path_outage_never_pass_high_impact"),
    ]),
    4: ("High-impact Cedar rules", [
        ("tatarus-token-service", "approval_redemption", "a_protected_payment_refuses_an_ordinary_approved_ticket_without_charging"),
        ("tatarus-token-service", "approval_redemption", "payment_approval_is_verified_against_the_service_route_and_redeemed_once"),
        ("tatarus-token-service", "approval_redemption", "protected_payment_backend_cannot_be_detached_or_reached_by_root"),
        ("tatarus-token-service", "approval_redemption", "a_token_minted_before_payment_activation_cannot_be_renewed_afterward"),
        ("tatarus-policy", "shipped_floor", "a_financial_transaction_is_held_for_the_user_until_approved"),
        ("tatarus-policy", "shipped_floor", "an_approval_of_another_rule_does_not_release_the_hold"),
    ]),
    5: ("Risk routing", [
        (*INSPECTION, "router_escalates_on_every_trigger_and_unknown_taint_always_escalates"),
        ("tatarus-inspection", None, "router::tests::runtime_action_class_and_policy_audit_override_a_fast_only_route"),
    ]),
    6: ("Multimodal conversion", [
        ("tatarus-inspection", "media", "preserves_zone_and_blocks_sensitive_content_in_every_recorded_mode"),
        ("tatarus-inspection", "media", "only_the_authorized_domain_receives_bytes_and_realtime_never_converts"),
    ]),
    7: ("Personal data and MNPI", [
        (*INSPECTION, "fast_path_fails_closed_on_stale_compliance_list_and_blocks_restricted_mnpi"),
        (*INSPECTION, "watch_matches_and_store_failures_stay_outside_the_fast_path"),
        (*INSPECTION, "processing_domain_failover_cloud_guardrail_and_information_barrier_enforce_boundaries"),
        ("tatarus-inspection", None, "fast_path::tests::personal_data_is_recognized_in_folded_text_and_query_values"),
    ]),
    8: ("Trace propagation and receipt reconciliation", [
        ("tatarus-audit-ledger", "reconciliation", "journal_mtls::mtls_union_survives_audit_restart_and_rejects_stale_or_replaced_wal_history"),
        ("tatarus-mcp", None, "trace::tests::malformed_traceparents_are_refused"),
        ("tatarus-mcp", None, "forward::tests::external_upstream_strips_w3c_baggage_from_outbound_meta"),
        ("tatarus-audit-ledger", "reconciliation", "three_way_completeness_reconciliation_catches_orphan_tokens_missing_receipts_open_intents_and_forged_records"),
    ]),
    9: ("Workload identity and federation", [
        ("tatarus-registry", "phase2_rmp051", "spire_registrations_carry_oci_image_digest_exclude_remote_and_block_lapsed_deployments"),
        ("tatarus-federation", "federation_matrix", "federation_router_isolates_multiple_tenants_and_rejects_silent_overwrite"),
    ]),
    10: ("Delegated token exchange", [
        ("tatarus-extproc-server", "token_exchange", "live::exact_task_requires_all_roles_and_the_same_authenticated_actor_and_body"),
        ("tatarus-token-service", "phase1_attack_matrix", "audience_replay"),
        ("tatarus-token-service", "phase1_attack_matrix", "hop_budget"),
    ]),
    11: ("Data planes", [
        ("tatarus-shim", "approved_egress", "tests::only_the_decided_bytes_and_origin_reach_the_credential_adapter"),
        ("tatarus-shim", "approved_egress", "tests::ambiguous_effect_and_restart_never_refund_the_operation_or_handle"),
        ("tatarus-dataplane-diff", "phase2_exit_gates", "differential_replay_across_fork_and_plain_envoy_passes_and_fails_on_injected_divergence"),
        ("tatarus-envoy", "differential_replay", "misconfigured_envoy_stream_injects_zero_credentials_and_never_calls_token_service"),
    ]),
    12: ("Enforcement modes", [
        ("tatarus-vault", "native_vault", "only_boundary_egress_can_unwrap_and_spend_a_single_use_proof"),
        ("tatarus-middleware", "managed_hooks", "native_deny_responses_are_explicit_even_for_invalid_input"),
        ("tatarus-policy", "shipped_floor", "a_call_outside_gateway_mode_is_forbidden_before_anything_else"),
        ("tatarus-sidecar", None, "boundary::tests::exhaustive_boundary_combinations"),
        ("tatarus-hook-daemon", None, "verdict::tests::headless_promotes_ask_to_deny"),
        ("tatarus-middleware", None, "tests::checks_a_real_peer_and_correlates_exactly_one_before_and_after"),
        ("tatarus-middleware", None, "tests::binds_each_supported_wire_name_to_the_registration_and_rejects_unknowns"),
        ("tatarus-middleware", None, "tests::approval_outage_and_expiry_never_create_a_post_check_permission"),
    ]),
    13: ("Persistent memory", [
        ("tatarus-memory", "guard", "session_cannot_select_another_store_even_with_the_same_tenant_domain_and_owner"),
        ("tatarus-memory", "guard", "only_the_enforcement_point_for_this_memory_path_can_reach_storage"),
        ("tatarus-memory-guard", None, "guard::tests::tombstone_by_digest_blocks_read"),
        ("tatarus-memory", "guard", "tenant_domain_and_personal_scope_are_checked_before_storage"),
        ("tatarus-memory", "erasure", "erasure_waits_for_a_direct_read_from_every_provider"),
        ("tatarus-memory", "erasure", "legal_holds_and_missing_durable_tombstones_prevent_provider_mutation"),
    ]),
}

# Supplier and discovery checks are additional obligations, not a 14th capability.
GATES = {
    "governance": [
        ("tatarus-governance", "admission", "sandbox::paired_admission_and_replacement_over_authenticated_http"),
        ("tatarus-agentbom", None, "manifest::tests::all_requests_no_grants_yields_safe_defaults"),
        ("tatarus-agentbom", None, "manifest::tests::request_wider_than_grant_is_capped"),
        ("tatarus-discovery", None, "response::tests::inside_mesh_classified_gets_auto_hold"),
        (*GOVERNANCE, "signed_shadow_scan_contract_uses_the_controller_mesh_as_its_authority"),
        (*GOVERNANCE, "captured_native_bom_compiles_without_granting_workload_authority"),
        (*GOVERNANCE, "compiled_workloads_bind_the_exact_identity_and_image"),
        (*GOVERNANCE, "signed_claims_cannot_hold_unattested_platform_or_over_budget_identities"),
        (*GOVERNANCE, "dry_run_and_replay_never_create_or_extend_holds"),
    ],
}


def manifest() -> dict:
    if set(MATRIX) != set(range(1, 14)):
        raise ValueError("require each of the thirteen capabilities")
    groups = {str(key): cases for key, (_, cases) in MATRIX.items()}
    if set(GATES) != {"governance"}:
        raise ValueError("require a separate governance group")
    groups.update(GATES)
    result = {}
    for row, cases in groups.items():
        if not cases:
            raise ValueError(f"empty row {row}")
        for case in cases:
            if case in result:
                raise ValueError(f"duplicate matrix case {case}")
            result[case] = row
    return result
