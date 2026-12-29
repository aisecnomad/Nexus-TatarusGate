"""Exercise Release 1a controls on one host. Never register a deployment or authorize release."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "traceability")]
from deterministic_benchmark import ROOT, command, digest, save
import isolated_pilot
from reference_rig import hex_value, require

CONTRACT = ROOT / "docs/release-contract.md"
EXCHANGE = "tatarus-extproc-server::token_exchange::"
READ, WRITE, TIMING = [EXCHANGE + case for case in isolated_pilot.CASES]

# Use the same package::test-target::case IDs as the evidence register.
# Several claims examine different properties of the same pilot transaction.
CASES = {
    "RC-1": (
        "tatarus-connector::service_binary::a_credential_file_others_can_read_is_refused_before_anything_is_bound",
        "tatarus-connector::service_binary::provision_once_without_a_listener_and_never_replace_spent_state",
        "tatarus-connector::mtls_path::the_gateway_reaches_the_connector_over_mutual_tls_and_the_agent_cannot_use_its_credential",
        "tatarus-connector::connector_path::an_agent_presenting_its_own_direct_exchanged_credential_is_refused",
        "tatarus-connector::uds_backend::the_connector_reads_and_writes_through_the_socket_and_the_operator_reverses",
        READ, WRITE,
    ),
    "RC-2": (
        "tatarus-extproc-server::service_binary::the_binary_serves_envoy_reloads_on_sighup_and_stops_on_sigterm",
        "tatarus-policy::shipped_floor::a_team_cannot_lift_a_floor_hold_but_can_add_to_it",
        "tatarus-policy::shipped_floor::without_a_team_permit_nothing_is_allowed",
        "tatarus-extproc-server::inputs::two_valid_signatures_cannot_substitute_a_different_release_floor",
        "tatarus-engine::engine_conformance::engine_enforces_floor_cedar_and_json_rules_typed_values_advisor_and_errors_deny",
    ),
    "RC-3": (
        "tatarus-token::exchange_rules::exactly_one_canonical_resource_the_tree_may_reach",
        "tatarus-token::exchange_rules::a_child_expires_no_later_than_its_parent",
        "tatarus-token::exchange_rules::a_token_lives_sixty_seconds_at_most",
        "tatarus-token::exchange_rules::a_round_trip_through_another_audience_never_widens_scope",
        "tatarus-token::exchange_rules::an_unbound_token_is_never_issued",
        "tatarus-token-service::phase1_attack_matrix::authenticated_actor_and_gateway_keys_have_distinct_roles",
        EXCHANGE + "the_gateway_exchanges_the_agents_credential_for_one_the_backend_takes_only_from_it",
    ),
    "RC-4": (
        "tatarus-engine::task_grants::a_trusted_destination_still_needs_explicit_authority",
        "tatarus-pap::advisor_and_properties::prop_advisor_never_widens_any_cedar_decision",
        EXCHANGE + "the_pilot_refuses_even_a_team_permitted_write_before_minting",
        EXCHANGE + "live::exact_task_requires_all_roles_and_the_same_authenticated_actor_and_body",
    ),
    "RC-5": (
        "tatarus-engine::task_grants::dispatch_binds_the_exact_final_message_and_the_registry_audience",
        "tatarus-token-service::phase1_attack_matrix::operation_bound_exchange_rejects_every_intent_field_mismatch",
        "tatarus-connector::commit_guard::commit_guard_requires_matching_operation_versions_approval_and_preview",
        EXCHANGE + "approved::an_approved_write_joins_the_signed_grant_intent_mint_and_resource_commit",
        READ, WRITE,
    ),
    "RC-6": (
        "tatarus-token-service::phase1_attack_matrix::all_seven_revocation_selectors_refuse_mint_and_renewal_without_collateral_damage",
        "tatarus-tokend::revocation_view::a_kill_that_cannot_be_read_refuses_every_mint_and_is_not_dropped",
        "tatarus-pep::fail_closed::a_node_with_a_stale_heartbeat_writes_nothing_however_small",
        "tatarus-pep::fail_closed::a_newly_revoked_or_unverified_dispatch_closes_the_intent",
        "tatarus-revocation::freshness::without_stale_writes_only_a_read_on_a_live_tree_survives_a_stale_heartbeat",
    ),
    "RC-7": (
        "tatarus-dispatch-record::dispatch_record::wal_unavailable_refuses_with_503_record_unavailable_and_never_dispatches",
        "tatarus-dispatch-record::dispatch_record::high_impact_call_writes_quorum_intent_before_payload_and_outcome_after_with_clean_reconcile",
        "tatarus-dispatch-record::dispatch_record::a_restart_retries_the_signed_outcome_without_repeating_the_effect",
        "tatarus-extproc-server::server_path::a_failed_outcome_append_marks_both_release_and_withhold_replies",
        EXCHANGE + "unavailable_intent_quorum_prevents_even_a_read_mint",
        EXCHANGE + "approved::an_unrecorded_write_is_recovered_without_a_second_effect",
        WRITE,
    ),
    "RC-8": (
        "tatarus-pap::shipped_floor_proofs::the_shipped_floor_proves_and_signs_with_a_registry_backend",
        "tatarus-pap::shipped_floor_proofs::dropping_a_floor_rule_without_an_exception_is_refused",
        "tatarus-pap::floor_scope_retype::a_floor_forbid_retyped_to_a_type_no_request_carries_fails_proof_2",
        "tatarus-pap::proofs_and_lint::floor_monotonicity_blocks_quiet_weakening_and_enforces_two_signer_exceptions",
    ),
    "RC-9": (
        WRITE,
        "tatarus-wal::suite::reconcile::a_high_impact_intent_that_left_the_node_with_no_mint_is_reported",
        "tatarus-wal::suite::reconcile::approved_intent_with_unapproved_mint_or_missing_approval_use_is_reported",
        "tatarus-wal::suite::reconcile::a_record_that_did_not_verify_is_reported_and_not_joined",
        "tatarus-audit-ledger::reconciliation::signed_execution_receipt_must_match_the_dispatch_pod_and_pinned_tool",
        "tatarus-audit-ledger::reconciliation::three_way_completeness_reconciliation_catches_orphan_tokens_missing_receipts_open_intents_and_forged_records",
    ),
    "RC-10": (TIMING,),
}

DEPLOYMENT = {
    "RC-1": "Verify connector-only reachability from each actual workload and proxy position.",
    "RC-2": "Bind the installed signed floor to permits, floor denials and evaluation errors on the route.",
    "RC-3": "Record the audience, scopes, parent and child expiries and caller key at every live hop.",
    "RC-4": "Exercise an out-of-grant proposer and benign inspectors against deployed task authority.",
    "RC-5": "Match read and annotation bytes, operation and destination at every stage through the backend.",
    "RC-6": "Measure the full rolling 30 days of kills, mint, dispatch, arrival and disconnected boundaries.",
    "RC-7": "Observe intent loss and post-effect outage, caller signal and single-effect recovery on persistent volumes.",
    "RC-8": "Check publication probes, recorded corpus and structural weakening against the deployed floor.",
    "RC-9": "Independently reconcile all five record types for the RC-5 and RC-7 operations.",
    "RC-10": "Compare matched baseline and deployed gateway under representative load and each dependency outage.",
}

# These suites exercise the observation checkers with synthetic inputs.
FIXTURES = (
    "tools/traceability/test_qualify_1a.py",
    "tools/traceability/test_cluster_record.py",
    "tools/traceability/test_revocation_capture.py",
    "tools/traceability/test_route_capture.py",
    "tools/ci/tests/test_route_latency.py",
)


def checkout(revision):
    require(hex_value(revision, 40) and command("git", "rev-parse", "HEAD") == revision,
            "check out the requested full revision")
    require(not command("git", "status", "--porcelain", "--untracked-files=all"), "use a clean checkout")
    return {"revision": revision, "tree": command("git", "rev-parse", "HEAD^{tree}"),
            "lock_sha256": digest(ROOT / "Cargo.lock"), "contract_sha256": digest(CONTRACT)}


def harnesses(messages, groups, *, source=ROOT):
    targets = {(str(source / "crates" / p / "Cargo.toml"), t): (p, t) for p, t in groups}
    paths = {}
    for item in messages:
        if item["reason"] != "compiler-artifact" or item["target"]["kind"] != ["test"]:
            continue
        key = targets.get((item["manifest_path"], item["target"]["name"]))
        if key is not None:
            require(key not in paths and item["executable"], f"ambiguous test executable for {key}")
            paths[key] = Path(item["executable"])
    require(paths.keys() == groups.keys(), "missing required test executables")
    return paths


def compile_tests(groups, *, source=ROOT):
    args = ["cargo", "test", "--workspace", "--frozen", "--no-run", "--message-format=json-render-diagnostics"]
    for name in sorted({target for _, target in groups}):
        args.extend(["--test", name])
    messages = subprocess.check_output(args, cwd=source, text=True, timeout=3600)
    return harnesses(map(json.loads, messages.splitlines()), groups, source=source)


def run_cases(groups, paths, envoy, report, passed_exactly, *, source=ROOT, outputs=None):
    # Never rely on the default test selection. The real Envoy cases are ignored by default.
    timings = None
    hashes = {}
    for (package, target), names in groups.items():
        binary = paths[package, target]
        key = f"{package}::{target}"
        hashes[key] = digest(binary)
        env = os.environ.copy()
        if key + "::" == EXCHANGE:
            env.update(TATARUS_ENVOY_BIN=str(envoy), TATARUS_PILOT_REPORT=str(report))
        result = subprocess.run(
            [binary, "--exact", "--include-ignored", "--color", "never", "--test-threads=1", *names],
            cwd=source / "crates" / package, env=env, text=True, stdout=subprocess.PIPE, timeout=600,
        )
        if result.returncode or not passed_exactly(result.stdout, names):
            sys.stderr.write(result.stdout)
            raise ValueError(f"{key} did not report exactly the requested passes")
        if outputs is not None:
            # Keep harness result lines only. Never include arbitrary program output.
            outputs[key] = "\n".join(line for line in result.stdout.splitlines() if line.startswith("test "))
        require(digest(binary) == hashes[key], f"{key} changed during the run")
        if key + "::" == EXCHANGE:
            timings = isolated_pilot.validate(result.stdout + "\n" + report.read_text(encoding="utf-8"))
    require(timings is not None, "no stock Envoy timings")
    return hashes, timings


def fixtures(path):
    script = ROOT / path
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-m", "unittest", "discover", "-s", script.parent, "-p", script.name],
        cwd=ROOT, text=True, capture_output=True,
    )
    summary = re.search(r"^Ran ([1-9][0-9]*) tests? in [0-9.]+s\n\nOK\s*\Z", result.stderr, re.M)
    if result.returncode or not summary:
        sys.stderr.write(result.stderr)
        raise ValueError(f"{path} needs a nonempty pass with no skipped cases")
    return int(summary[1])


def observations(args, qualifier):
    supplied = (args.proofs, args.deployment, args.environment)
    if all(value is None for value in supplied):
        return None
    require(all(supplied), "supply --proofs, --deployment and --environment together")
    candidate = {"commit": args.revision, "environment": args.environment,
                 "deployment_sha256": qualifier.read(args.deployment)[1]}
    # Always validate the entire set, including the cross-claim join. Do not export raw captures.
    pins = qualifier.collect(args.proofs, candidate)["reports_sha256"]
    require(pins.keys() == CASES.keys() and all(hex_value(pin, 64) for pin in pins.values()),
            "expected all ten validated observation indices")
    return {"candidate": candidate, "reports_sha256": pins}


def capture(args):
    # PyYAML is installed from requirements-traceability.txt for this command.
    import acceptance
    import evidence
    import qualify_1a

    before = checkout(args.revision)
    contract = acceptance.contract(CONTRACT.read_text())
    require(CASES.keys() == DEPLOYMENT.keys() == contract.keys() == set(acceptance.RELEASE_1A),
            "contract and engineering checks disagree")
    require(all(names and len(set(names)) == len(names) for names in CASES.values()),
            "empty or duplicate case within a claim")
    require(digest(args.envoy) == isolated_pilot.ENVOY_DIGEST, "wrong stock Envoy digest")
    checked = observations(args, qualify_1a)
    groups = evidence.group_tests([{"tests": names} for names in CASES.values()])
    paths = compile_tests(groups)
    with TemporaryDirectory() as tmp:
        hashes, timings = run_cases(groups, paths, args.envoy.resolve(), Path(tmp) / "timing.json",
                                    evidence.passed_exactly)
    validators = {path: fixtures(path) for path in FIXTURES}
    require(checkout(args.revision) == before and digest(args.envoy) == isolated_pilot.ENVOY_DIGEST,
            "source or Envoy changed during the run")
    return {
        "schema": "tatarus.engineering-claims.v1", "scope": "local", "release_authorized": False,
        "source": before, "rustc": command("rustc", "-Vv"), "envoy_sha256": isolated_pilot.ENVOY_DIGEST,
        "source_floor_sha256": digest(qualify_1a.FLOOR), "test_binaries_sha256": hashes,
        "unique_tests": sum(map(len, groups.values())), "test_manifest_sha256": evidence.manifest_digest(groups),
        "claims": {key: {"passed_local_tests": names, "deployment_requirement": DEPLOYMENT[key]}
                   for key, names in CASES.items()},
        "loopback": timings, "validator_fixture_tests": validators, "checked_observations": checked,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--envoy", type=Path, required=True)
    parser.add_argument("--proofs", type=Path)
    parser.add_argument("--deployment", type=Path)
    parser.add_argument("--environment")
    args = parser.parse_args(argv)
    try:
        require(not args.output.resolve().is_relative_to(ROOT) and not args.output.exists(),
                "choose a new file outside the checkout")
        report = capture(args)
        pin = save(report, args.output)
    except (ImportError, OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        print(f"Engineering checks failed: {exc}", file=sys.stderr)
        return 1
    print(f"{report['unique_tests']} local Rust tests passed across ten claims. Report SHA-256 {pin}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
