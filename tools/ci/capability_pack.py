"""Check thirteen engineering rows and every functional fixture on the same build."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
import hashlib
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

if __package__:
    from . import capability_matrix
else:
    import capability_matrix

PARENTS = {
    "promotion": "9f43b82704318d6cf0ee631c9e19c1b3d335a900",
    "controller": "2d806c084ba0343c4e74e7236d206f6d90d77b96",
    "fips": "4b2199430fbfa64409eadfd9e6560bb9963f5883",
    "capability_matrix": "611875bb809da43554ad9bd7bbb6299c8c57ee69",
    "admission": "20ccba80c97810530bbf0e9c33c76cffae07393f",
    "frameworks": "32ebbbf384dbb9d60f18d148d2693ccd974dd7d5",
    "platform": "1fce23d15254ff1bbbfc92580a906230cb88ec33",
}

ENVOY_DIGEST = "1d64506e25c1844f146162ddb2ece7010fa4e784faddb40a079021491f1f03cc"
MODEL_DIGEST = "921e4cf8686fdd993dcd081a5da5b6c365bfde1162e72b08d75ac75289920b1f"
CONTROLLER = tuple(
    ("controller", "pkg/reconcile", name)
    for name in (
        "TestWorkloadReviewBeforeSnapshotAndRoute",
        "TestPerNamespaceInventoryPromotion",
        "TestInventoryTelemetryStartsAtConfirmedEnforcement",
        "TestInventoryHistoryIsDurableAndScoped",
        "TestInventoryBudgetHandlesLargeCounters",
        "TestDiscoveryPromotionCoverage",
        "TestDiscoveryRejectsInvalidEvidenceAndPreservesRecovery",
        "TestDiscoverySignedMaterialAndConcurrentRetry",
        "TestDiscoveryRejectsAmbiguousCoverage",
        "TestValidateAndEmitEnvoyRoute_FailClosedAdmission",
    )
)
DEVCONTAINER_IMAGE = "docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
SPIRE_DIGEST = "7bcf5e167151a1fc58293768462b44e155ba8784214582aefa6adf18c633d1d5"
SPIRE = (
    ("tatarus-net", "workload_api", "live_spire_socket_rotates_and_withdraws_the_selected_credential"),
    ("tatarus-net", "workload_api", "live_spire_outage_stops_serving_at_expiry_and_recovers_after_renewal"),
)
ADAPTER_DIGESTS = {
    "TATARUS_OPA_BIN": "2c0ccdbbe0b8e2a5d12d9c42d92f1f34f494ffb32d1f3c4ddc36101be637d66f",
    "TATARUS_OPENFGA_BIN": "af0ca4f72c868c1011efac696f3aadd2a13892feb842cc4311fc77e69fdf594d",
    "TATARUS_OTELCOL_BIN": "c729697d220edd302d4be1465092a5c8f6a4e72a9f7c42f1cf020a079f97feb1",
    "TATARUS_VAULT_BIN": "3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8",
}
# The stock Envoy qualification needs three network namespaces. The
# isolated-envoy workflow runs it. The MCP client run needs the pinned client
# packages of examples/mcp-client; the envoy-wire-server workflow runs it.
# The backend restart case requires the candidate service archive, kind and
# pinned Envoy. The engineering distribution workflow executes it in a Pod.
# This pack only classifies those separate harnesses.
SEPARATE_HARNESS = (
    (
        "tatarus-extproc-server",
        "isolated_qualification",
        "isolated_envoy_qualification",
    ),
    (
        "tatarus-extproc-server",
        "token_exchange",
        "live::an_unmodified_mcp_client_reads_through_stock_envoy",
    ),
    (
        "tatarus-extproc-server",
        "token_exchange",
        "approved::processes::approved_write_survives_a_backend_process_restart",
    ),
)

# These require release optimizations and an isolated host.
MEASUREMENTS = (
    ("tatarus-tokend", "forwarded_proof", "local_paired_exchange_cost"),
    ("tatarus-exchange-proof", "exchange", "high_assurance_cost"),
    ("tatarus-pep", "cost", "what_the_hook_costs_per_call"),
    ("tatarus-policy", "latency", "policy_evaluation_meets_the_release_gate"),
    ("tatarus-extproc-server", "token_exchange", "live::measure_buffered_read_response_times"),
    ("tatarus-extproc-server", "gateway_benchmark", "measure_added_latency_per_gate"),
    ("tatarus-extproc-server", "gateway_benchmark", "measure_false_denies_under_benign_traffic"),
    ("tatarus-extproc-server", "gateway_benchmark", "measure_receipt_log_failures"),
    ("tatarus-extproc-server", "gateway_benchmark", "measure_revocation_to_refusal"),
)

ENVOY_LIVE = (
    "a_call_with_two_credentials_is_refused_whichever_way_the_check_is_written",
    "a_call_without_a_body_is_released_by_its_headers_alone",
    "a_caller_header_in_envoys_own_namespace_is_stripped_and_the_call_still_goes_through",
    "a_check_the_gates_refuse_is_the_status_and_reason_the_client_sees",
    "a_credential_that_cannot_be_minted_is_a_503_with_a_retry_delay_and_no_call",
    "a_governed_call_goes_through_with_raw_headers_as_it_does_without",
    "a_governed_call_reaches_the_backend_as_decided_and_returns_as_gate_8_released_it",
    "a_header_value_that_is_not_text_never_reaches_the_backend_in_either_form",
    "a_repeated_header_reaches_the_check_joined_by_default_and_apart_when_raw",
    "a_response_gate_8_withholds_never_reaches_the_client",
    "a_server_at_capacity_turns_a_call_away_with_a_429_and_a_retry_delay",
    "an_engine_refusal_is_the_status_and_reason_the_client_sees",
    "bodies_of_hundreds_of_kilobytes_cross_every_hop_byte_for_byte",
    "concurrent_calls_each_get_their_own_claim_credential_and_answer",
    "when_the_server_is_gone_the_call_fails_closed_with_a_503",
)

MEDIA_CASE = ("tatarus-inspection", "media", "inspected_media_uses_the_real_conversion_executable")
POSTGRES_REPLAY_CASE = (
    "tatarus-tokend",
    None,
    "replay::replicated::postgres_nonce_survives_writer_restart_and_refuses_lost_session",
)
BACKEND_CASE = ("tatarus-connector", "engineering_backend", "approved_read_over_private_socket")
LOOPBACK_CASE = ("tatarus-extproc-server", "token_exchange", "live::timing::measure_loopback_reads")
MEDIA_FILES = tuple(
    f"{kind}.{extension}"
    for extension in ("png", "jpg", "wav", "mp4")
    for kind in ("recorded", "injected")
)

VAULT_DATABASE_TESTS = (
    "live_a_database_credential_is_released_with_its_lease_and_ends_with_it",
    "live_a_database_credential_ends_with_the_token_that_read_it",
    "live_gateway_policy_allows_revoking_an_undelivered_database_lease",
    "live_the_broker_conformance_suite_passes",
)

# (crate directory, integration-test target or None for lib, exact libtest name)
REQUIRED = (
    *(("tatarus-advisor-opa", "live_opa", name) for name in (
        "a_real_opa_answers_each_of_the_three_decisions_and_a_stopped_one_is_an_outage",
        "a_real_opa_asked_for_a_rule_it_does_not_define_denies_every_call",
        "a_real_opa_whose_policy_fails_to_evaluate_denies",
        "a_real_opa_whose_deny_rule_hits_a_builtin_error_denies_and_does_not_fall_through_to_allow",
    )),
    *(("tatarus-relationship-openfga", "live_openfga", name) for name in (
        "a_real_openfga_answers_both_questions_and_a_removed_tuple_denies_the_next_call",
        "a_real_openfga_refuses_what_its_model_does_not_define_and_the_adapter_says_so",
        "a_real_openfga_that_gives_up_on_a_deep_question_is_not_read_as_no_relationship",
        "a_real_openfga_answers_inside_the_deadline_and_a_stopped_one_is_an_outage",
    )),
    *(("tatarus-trace", "live_collector", name) for name in (
        "a_real_collector_reads_every_field_as_it_was_meant",
        "a_real_collector_that_stops_costs_spans_and_never_a_wait",
    )),
    *(("tatarus-vault-hashicorp", "live_vault", name) for name in (
        "live_a_value_vault_stores_is_never_released",
        "live_a_passthrough_lease_is_what_it_looks_like",
        "live_only_the_configured_identity_logs_in",
        "live_the_listener_must_prove_the_configured_identity",
        "live_a_revoked_token_is_replaced",
        "live_a_sealed_vault_is_an_outage",
        "live_reads_answer_inside_the_deadline",
        *VAULT_DATABASE_TESTS,
    )),
    (
        "tatarus-memory",
        None,
        "postgres_tests::tls_store_persists_encrypted_records_and_preserves_tombstones",
    ),
    (
        "tatarus-governance",
        "postgres",
        "scope_budget_and_replay_state_survive_new_sessions",
    ),
    (
        "tatarus-governance",
        "admission",
        "signed_discovery_changes_admission_over_mtls_without_holding_incomplete_findings",
    ),
    (
        "tatarus-watch-store",
        "postgres",
        "watch_store_requires_two_people_audits_reads_and_fences_expiry",
    ),
    MEDIA_CASE,
    BACKEND_CASE,
    LOOPBACK_CASE,
    ("tatarus-postgres-replay", "postgres", "native_postgres_exchange"),
    ("tatarus-exchange-proof", "exchange", "postgres::durable_nonce_consumption"),
    ("tatarus-exchange-proof", "exchange", "postgres::caller_expiry_cannot_steer_the_collection_cutoff"),
    ("tatarus-exchange-proof", "exchange", "postgres::collector_clock_cannot_move_the_watermark_past_the_database_clock"),
    ("tatarus-exchange-proof", "exchange", "postgres::a_collected_nonce_cannot_be_replayed"),
    ("tatarus-exchange-proof", "exchange", "postgres::the_documented_repair_lowers_a_raised_watermark"),
    *SPIRE,
    *(("tatarus-envoy-grpc", None, f"path::tests::wire::envoy_live::{name}") for name in ENVOY_LIVE),
    (
        "tatarus-envoy-grpc",
        None,
        "path::tests::wire::interop::grpc_go_runs_the_whole_surface_against_the_server_over_mutual_tls",
    ),
    *(("tatarus-extproc-server", "token_exchange", name) for name in (
        "live::concurrent_envoys_report_their_own_governed_listener",
        "live::one_read_through_stock_envoy_then_no_dispatch_without_quorum_or_exchange",
        "approved::an_approved_write_through_stock_envoy_commits_once",
        "approved::an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome",
        "live::devcontainer_relay_through_stock_envoy_with_mint_quorum_outage",
    )),
    ("tatarus-extproc-server", "devproxy", "isolated_workbench_read_reaches_the_engine"),
    ("tatarus-state-store", "live_taint", "media::upgrade_refuses_foreign_schema_and_table_owners_before_backfill"),
    ("tatarus-state-store", "live_taint", "media::hosted_dispatch_cannot_borrow_classes_from_prior_reads_or_siblings"),
    ("tatarus-state-store", "live_taint", "media::sensitive_writes_need_their_own_sensitive_class"),
    ("tatarus-state-store", "live_taint", "login::the_binding_admits_only_the_exact_login"),
    ("tatarus-state-store", "live_taint", "concurrent_read_and_commit_use_one_database_authority"),
    (
        "tatarus-state-store",
        "live_taint",
        "hosted_reads_bind_policy_and_commit_zone_three_before_releasing_text",
    ),
    ("tatarus-state-store", "live_taint", "unresolved_or_abandoned_reads_never_clear_the_tree"),
    (
        "tatarus-state-store",
        "live_taint",
        "media::conversion_and_release_each_require_policy_and_durable_taint",
    ),
    (
        "tatarus-state-store",
        "live_taint",
        "media::restricted_and_ambiguous_recordings_persist_mnpi_even_when_withheld",
    ),
    (
        "tatarus-state-store",
        "live_taint",
        "media::mismatched_late_and_unacknowledged_recordings_never_release",
    ),
    POSTGRES_REPLAY_CASE,
)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_model(environment: dict[str, str]) -> None:
    model = Path(environment.get("TATARUS_MEDIA_MODEL", ""))
    if (
        not model.is_absolute()
        or not model.is_file()
        or environment.get("TATARUS_MEDIA_MODEL_SHA256") != MODEL_DIGEST
        or digest(model) != MODEL_DIGEST
    ):
        raise ValueError("missing or unpinned TATARUS_MEDIA_MODEL")


def prerequisites(environment: dict[str, str]) -> dict[str, str]:
    """Check the external fixtures and return the initial media digest snapshot."""
    # The regular PostgreSQL test can run without Kubernetes. That would
    # silently skip the API-server assertions in a qualification run.
    for key in ("TATARUS_KUBE_FIXTURES", "TATARUS_MEDIA_FIXTURES"):
        if not environment.get(key) or not Path(environment[key]).is_absolute():
            raise ValueError(f"require an absolute path for {key}")
    for name in ("kube-apiserver", "etcd"):
        path = Path(environment["TATARUS_KUBE_FIXTURES"]) / name
        if not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"missing executable {name}")
    if environment.get("TATARUS_DEVCONTAINER_IMAGE") != DEVCONTAINER_IMAGE:
        raise ValueError("missing or unpinned TATARUS_DEVCONTAINER_IMAGE")
    envoy = Path(environment.get("TATARUS_ENVOY_BIN", ""))
    if (not envoy.is_absolute() or not envoy.is_file()
            or not os.access(envoy, os.X_OK) or digest(envoy) != ENVOY_DIGEST):
        raise ValueError("missing or unpinned TATARUS_ENVOY_BIN")
    if "TATARUS_VAULT_POSTGRES_URL" in environment:
        raise ValueError("the candidate must use a disposable Vault database")
    for key, expected in ADAPTER_DIGESTS.items():
        path = Path(environment.get(key, ""))
        if (not path.is_absolute() or not path.is_file()
                or not os.access(path, os.X_OK) or digest(path) != expected):
            raise ValueError(f"missing or unpinned {key}")
    archive = Path(environment.get("TATARUS_SPIRE_ARCHIVE", ""))
    if not archive.is_absolute() or not archive.is_file() or digest(archive) != SPIRE_DIGEST:
        raise ValueError("missing or unpinned TATARUS_SPIRE_ARCHIVE")
    if "TATARUS_REPLAY_INNER" in environment:
        raise ValueError("the candidate must launch the replay container itself")
    for key in ("PYTHON", "FFMPEG", "FFPROBE", "WHISPER", "TESSERACT"):
        path = Path(environment.get(f"TATARUS_MEDIA_{key}", ""))
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f"require executable TATARUS_MEDIA_{key}")
    check_model(environment)
    data = Path(environment.get("TATARUS_MEDIA_TESSDATA", ""))
    if not data.is_absolute() or not (data / "eng.traineddata").is_file():
        raise ValueError("require English data in TATARUS_MEDIA_TESSDATA")
    return media_inputs(Path(environment["TATARUS_MEDIA_FIXTURES"]))


def media_inputs(root: Path) -> dict[str, str]:
    """Require byte-distinct, non-empty control and denial samples for each codec."""
    checked = {}
    for name in MEDIA_FILES:
        path = root / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"missing or invalid {name}")
        checksum = digest(path)
        if checksum in checked.values():
            raise ValueError(f"duplicate media sample {name}")
        checked[name] = checksum
    return checked


def select(messages: list[dict], source: Path, required=REQUIRED) -> dict:
    selected = {}
    for message in messages:
        if message.get("reason") != "compiler-artifact":
            continue
        artifact = message["target"]
        for case in required:
            package, target, _ = case
            manifest = source / "crates" / package / "Cargo.toml"
            kind = "test" if target is not None else "lib"
            if (
                artifact["kind"] == [kind]
                and artifact["name"] == (target or package.replace("-", "_"))
                and Path(message["manifest_path"]) == manifest
                and (target is not None or message["profile"]["test"])
            ):
                if case in selected or not message["executable"]:
                    raise ValueError(f"ambiguous test artifact for {package}/{target}")
                selected[case] = Path(message["executable"])
    missing = set(required) - selected.keys()
    if missing:
        raise ValueError(f"missing test artifacts {sorted(missing, key=str)}")
    return selected


def connector_server(messages: list[dict], source: Path) -> Path:
    """Select the staged service binary, excluding its unit test harness."""
    manifest = source / "crates" / "tatarus-connector" / "Cargo.toml"
    matches = [m["executable"] for m in messages
               if m.get("reason") == "compiler-artifact" and Path(m["manifest_path"]) == manifest
               and m["target"]["kind"] == ["bin"] and m["target"]["name"] == "tatarus-connector"
               and m["profile"]["test"] is False]
    if len(matches) != 1 or not matches[0]:
        raise ValueError("expected one staged connector executable")
    return Path(matches[0])


def panic_location(output: str, package: str) -> str:
    """Only report a crate-relative Rust location. Captured fixture output stays private."""
    match = re.search(
        rf"panicked at (crates/{re.escape(package)}/(?:src|tests)/(?:[A-Za-z0-9_-]+/)*"
        r"[A-Za-z0-9_-]+[.]rs:[0-9]+:[0-9]+):$",
        output, re.MULTILINE,
    )
    return f" at {match[1]}" if match else ""


def require_one(output: str, name: str, *, execute: bool) -> None:
    expected = f"test {name} ... ok" if execute else f"{name}: test"
    if output.splitlines().count(expected) != 1:
        raise ValueError(f"missing, ignored or ambiguous test result for {name}")
    # Replay has one serial wrapper and one in-container test, both of
    # which must report success. The inner process emits the exact test line.
    summaries = 2 if name == "native_postgres_exchange" else 1
    if execute and output.count("test result: ok. 1 passed; 0 failed; 0 ignored;") != summaries:
        raise ValueError(f"missing or ambiguous successful harness result for {name}")


def check_ignored(target: tuple, output: str) -> None:
    expected = sorted(
        case[2]
        for case in (*REQUIRED, *MEASUREMENTS, *SEPARATE_HARNESS)
        if case[:2] == target
    )
    actual = sorted(line[:-6] for line in output.splitlines() if line.endswith(": test"))
    if expected != actual:
        raise ValueError(f"unclassified or missing ignored tests for {target}: {actual}")


def audit_ignored(messages: list[dict], source: Path, environment: dict[str, str]) -> None:
    # Ask the built harnesses so feature-gated and generated tests also count.
    for item in messages:
        if (item.get("reason") != "compiler-artifact" or not item["executable"]
                or not item["profile"]["test"]):
            continue
        manifest = Path(item["manifest_path"])
        package = manifest.parent.name
        target = item["target"]
        # A binary and a library can both have test harnesses in the same crate.
        # Unknown target kinds must have no ignored tests of their own.
        if target["kind"] == ["test"]:
            name = target["name"]
        elif target["kind"] == ["lib"]:
            name = None
        else:
            name = (tuple(target["kind"]), target["name"])
        output = subprocess.check_output(
            [item["executable"], "--list", "--ignored", "--color", "never"],
            cwd=manifest.parent, env=environment, text=True, timeout=30,
        )
        scope = package if manifest.parent.parent == source / "crates" else str(manifest)
        check_ignored((scope, name), output)


def check_spire(report: dict) -> None:
    if report != {
        "spire": "1.16.0", "archive_sha256": SPIRE_DIGEST, "identities_checked": 2,
        "mtls": "passed", "rotation": "passed", "withdrawal_before_expiry": "passed",
        "outage_expiry_refusal_and_recovery": "passed",
    }:
        raise ValueError("incomplete SPIRE lifecycle rehearsal")


def require_controller(output: str, name: str) -> None:
    lines = output.splitlines()
    # Go exits zero for a non-matching pattern and for skipped subtests.
    if (lines.count(f"=== RUN   {name}") != 1
            or sum(line.startswith(f"--- PASS: {name} (") for line in lines) != 1
            or any(line.lstrip().startswith(("--- SKIP:", "--- FAIL:")) for line in lines)
            or lines[-1:] != ["PASS"]):
        raise ValueError(f"missing, skipped or ambiguous controller result for {name}")


def check_controller(source: Path, environment: dict[str, str]) -> list[dict]:
    # Use the controller in the staged candidate, never a cached test result.
    # The Go binary is separate from the Rust FIPS build.
    with tempfile.TemporaryDirectory() as directory:
        binary = Path(directory) / "reconcile.test"
        root = source / "controller"
        env = {**environment, "GOWORK": "off", "GOTOOLCHAIN": "local"}
        subprocess.run(
            ["go", "test", "-c", "-race", "-mod=readonly", "-buildvcs=false",
             "-o", binary, "./pkg/reconcile"],
            cwd=root, env=env, check=True, timeout=300,
        )
        checksum = digest(binary)
        results = []
        for package, target, name in CONTROLLER:
            print(f"[governance] {package}/{target} {name}", flush=True)
            output = subprocess.check_output(
                [binary, "-test.v", "-test.run", f"^{re.escape(name)}$", "-test.timeout=60s"],
                cwd=root / target, env=env, text=True, timeout=90,
            )
            require_controller(output, name)
            if digest(binary) != checksum:
                raise ValueError(f"controller test binary changed during {name}")
            results.append(dict(package=package, target=target, test=name, row="governance",
                                sha256=checksum, result="passed"))
        return results


@contextmanager
def vault_database(environment: dict[str, str]):
    """Give one live adapter test a fresh, loopback-only PostgreSQL cluster."""
    with tempfile.TemporaryDirectory() as scratch:
        db = Path(scratch) / "data"
        password = secrets.token_hex(32)
        with tempfile.NamedTemporaryFile(mode="w", dir=scratch) as bootstrap:
            bootstrap.write(password + "\n")
            bootstrap.flush()
            subprocess.run(
                ["initdb", "-D", db, "-U", "postgres", "-A", "scram-sha-256",
                 "--pwfile", bootstrap.name, "--no-sync"],
                env=environment, check=True, timeout=60, stdout=subprocess.DEVNULL,
            )
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        # If another process took the port, pg_ctl fails before the test runs.
        control = ["pg_ctl", "-D", db, "-w", "-t", "30"]
        subprocess.run(
            [*control, "-l", Path(scratch) / "postgres.log", "-o",
             f"-h 127.0.0.1 -p {port} -c unix_socket_directories=", "start"],
            env=environment, check=True, timeout=45,
        )
        try:
            url = f"postgresql://postgres:{password}@127.0.0.1:{port}/postgres?sslmode=disable"
            yield dict(environment, TATARUS_VAULT_POSTGRES_URL=url)
        finally:
            subprocess.run([*control, "-m", "fast", "stop"], env=environment, check=True, timeout=45)


@contextmanager
def case_environment(
    case: tuple[str, str | None, str], environment: dict[str, str], *, run: bool, measurements: bool,
):
    package, target, name = case
    scratch = environment.get("TATARUS_FIPS_PG_TMPDIR")
    if run and target == "live_vault" and name in VAULT_DATABASE_TESTS:
        with vault_database(environment) as env:
            yield env
    elif run and not measurements and scratch and (
        case == POSTGRES_REPLAY_CASE
        or (package, target) in {("tatarus-governance", "postgres"), ("tatarus-state-store", "live_taint")}
    ):
        # Keep the production I/O budgets and PostgreSQL settings. These functional
        # checks cover process restarts and failover, not host power loss.
        with tempfile.TemporaryDirectory(dir=scratch, prefix="tatarus-pg-") as private:
            yield dict(environment, TMPDIR=private)
    else:
        yield environment


def inspect_pack(
    source: Path, cargo: list[str], environment: dict[str, str], *, execute: bool,
    measurements: bool = False,
) -> list[dict]:
    if execute:
        original = prerequisites(environment)
    raw = subprocess.check_output(
        [*cargo, "--no-run", "--message-format=json"],
        cwd=source,
        env=environment,
        text=True,
    )
    rows = capability_matrix.manifest()
    messages = [json.loads(line) for line in raw.splitlines()]
    cases = select(messages, source, (*rows, *REQUIRED, *MEASUREMENTS))
    audit_ignored(messages, source, environment)
    if measurements and (not execute or "--release" not in cargo):
        raise ValueError("timings require a release build and the full external pack")
    results = check_controller(source, environment)
    spire_hash = None
    for (package, target, name), binary in cases.items():
        argv = [
            str(binary),
            "--exact",
            name,
            "--format",
            "pretty",
            "--color",
            "never",
        ]
        case = package, target, name
        timing = case in MEASUREMENTS
        row = rows.get(case, "measurement" if timing else "external")
        run = case in rows or (measurements if timing else execute)
        if case not in rows:
            argv.append("--ignored")
            if not run or case in SPIRE or case == BACKEND_CASE:
                argv.append("--list")
            elif timing:
                argv.append("--show-output")
            elif name == "native_postgres_exchange":
                # The outer harness waits for the inner container's libtest.
                argv.append("--test-threads=1")
        checksum = digest(binary)
        print(f"[{row}] {package}/{target or 'lib'} {name}", flush=True)
        pilot = tempfile.TemporaryDirectory() if run and case == LOOPBACK_CASE else nullcontext()
        with case_environment(case, environment, run=run, measurements=measurements) as env, pilot as directory:
            if directory:
                report = Path(directory).resolve() / "reads.json"
                env = dict(env, TATARUS_PILOT_REPORT=str(report))
            completed = subprocess.run(
                argv, text=True, stdout=subprocess.PIPE, env=env,
                cwd=source / "crates" / package, timeout=300, check=False,
            )
            if directory and not completed.returncode:
                if not report.is_file() or report.is_symlink() or not report.stat().st_size:
                    raise ValueError("loopback fixture produced no timing report")
        if completed.returncode:
            raise RuntimeError(
                f"{package}/{target or 'lib'} {name} exited {completed.returncode}"
                f"{panic_location(completed.stdout, package)}"
            )
        require_one(completed.stdout, name, execute=run and case not in SPIRE and case != BACKEND_CASE)
        if run and case == BACKEND_CASE:
            if __package__:
                from . import engineering_backend
            else:
                import engineering_backend
            server = connector_server(messages, source)
            server_digest = digest(server)
            engineering_backend.run_staged(server, binary)
            if digest(server) != server_digest:
                raise ValueError("connector changed during the backend rehearsal")
        if run and case in SPIRE:
            if spire_hash is None:
                report = subprocess.check_output(
                    [sys.executable, "-B", source / "examples/spire-workload-api/rehearse.py",
                     environment["TATARUS_SPIRE_ARCHIVE"], binary],
                    env=environment, cwd=source, timeout=360, text=True,
                )
                check_spire(json.loads(report))
                spire_hash = checksum
            if checksum != spire_hash:
                raise ValueError("SPIRE cases require the same tested binary")
        if timing and run:
            print(completed.stdout, flush=True)
        if digest(binary) != checksum:
            raise ValueError(f"test binary changed during {name}")
        if timing and not run:
            continue
        results.append(
            {
                "row": row,
                "package": package,
                "target": target,
                "test": name,
                "sha256": checksum,
                "result": "passed" if run else "listed",
            }
        )
    if execute:
        if media_inputs(Path(environment["TATARUS_MEDIA_FIXTURES"])) != original:
            raise ValueError("media samples changed during qualification")
        for result in results:
            if (result["package"], result["target"], result["test"]) == MEDIA_CASE:
                result["fixture_sha256"] = original
    return results


def record(
    path: Path, root: Path, commit: str, target: str, binary: Path, results: list[dict],
    *, measurements: bool = False,
) -> None:
    expected = {**capability_matrix.manifest(), **dict.fromkeys(REQUIRED, "external")}
    expected.update(dict.fromkeys(CONTROLLER, "governance"))
    if measurements:
        expected.update(dict.fromkeys(MEASUREMENTS, "measurement"))
    seen = set()
    binaries = {}
    for result in results:
        case = (result["package"], result["target"], result["test"])
        checksum = result["sha256"]
        if (
            case in seen
            or case not in expected
            or result.get("row") != expected[case]
            or result["result"] != "passed"
            or not re.fullmatch("[0-9a-f]{64}", checksum)
            or binaries.setdefault(case[:2], checksum) != checksum
        ):
            raise ValueError("cannot record an incomplete or inconsistent capability run")
        if case == MEDIA_CASE:
            fixtures = result.get("fixture_sha256")
            if (
                not isinstance(fixtures, dict)
                or fixtures.keys() != set(MEDIA_FILES)
                or not all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v)
                           for v in fixtures.values())
                or len(set(fixtures.values())) != len(MEDIA_FILES)
            ):
                raise ValueError("incomplete or invalid media fixture digests")
        elif "fixture_sha256" in result:
            raise ValueError("media fixture digests on an unrelated test")
        seen.add(case)
    if seen != expected.keys():
        raise ValueError("cannot record an incomplete capability run")
    for parent in PARENTS.values():
        subprocess.run(
            ["git", "merge-base", "--is-ancestor", parent, commit], cwd=root, check=True
        )
    report = {
        "schema_version": 2,
        "scope": "engineering regressions and disposable integration fixtures",
        "release_measurements_pending": [] if measurements else list(MEASUREMENTS),
        "spire_archive_sha256": SPIRE_DIGEST,
        "envoy_sha256": ENVOY_DIGEST,
        "devcontainer_image": DEVCONTAINER_IMAGE,
        "adapter_sha256": ADAPTER_DIGESTS,
        "media_model_sha256": MODEL_DIGEST,
        "capabilities": {str(k): v[0] for k, v in capability_matrix.MATRIX.items()},
        "commit": commit,
        "parents": PARENTS,
        "target": target,
        "kernel": platform.release(),
        "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "cli_sha256": digest(binary),
        "tests": results,
    }
    # Never replace a previous run or expose a partially written success.
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        temporary = Path(directory) / "result"
        temporary.write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.link(temporary, path)
