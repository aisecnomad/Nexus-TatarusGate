# Pre-release 1a engineering verification

On 17 December 2026, the acceptance checker at `f935081e28c9c4a11650d9e62d6899223fa6d33e` reported **0 of 10 claims demonstrated on a deployment**. The contract covers one stock Envoy cluster, one connector, one read and one reversible write. The checks below establish which parts an operator can already reproduce and what evidence to collect from that candidate. [Release contract](../release-contract.md) · [Acceptance register](../traceability/acceptance.json)

The Rust CI job tested PR 433's merge commit `782b57cc182eb5df25ceb7789e7708e167f33a7f`. Its logs contain a passing line for every non-ignored Rust case in the command list below. The stock Envoy job separately passed the approved write and its recovery. The local rerun used a retained Linux test executable from `65c72bd2ae81242c7e03fb521ee5f6680ef81ef8`. The Rust crates, examples, Cargo manifest and lockfile, and Rust toolchain pin have identical tracked contents at that revision and the reviewed head. [Rust job](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50059994011/job/154328345850) · [Envoy job](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50059994002/job/154328018898)

| Claim | Engineering result | Evidence still needed from the deployed candidate |
| --- | --- | --- |
| **RC-1** Connector isolation | The connector read and wrote through its Unix socket, and the operator reversed the change. The stock Envoy pilot routed an authorized read to its connector. [Socket test](../../crates/tatarus-connector/tests/uds_backend.rs) · [Read pilot](../../crates/tatarus-extproc-server/tests/token_exchange/live.rs) | Verify the actual workload, proxy and connector network boundaries. Independent backend handler records must account for the allowed and refused cases in the contract. |
| **RC-2** External policy floor | In CI, a team permit could not lift the shipped floor's hold. An evaluation error in a floor rule denied a request even with a matching permit. [Floor tests](../../crates/tatarus-policy/tests/shipped_floor.rs) · [Error handling](../../crates/tatarus-policy/tests/errors_deny.rs) | Record the installed signed floor digest, permitted and denied decisions, and the evaluation-error result at the real dispatch boundary. |
| **RC-3** Narrowing at token exchange | The local gateway exchanged a credential, the backend verified it against the gateway certificate, and the token omitted the parent's write scope. [Exchange test](../../crates/tatarus-extproc-server/tests/token_exchange.rs) | Capture the root grant and each deployed hop's audience, scopes, issue time, expiry and sender-key binding. Check the 60-second ceiling and parent expiry. |
| **RC-4** Task and approval authority | The Engine required an explicit task grant for a trusted destination. The OPA advisor's allow could not lift a Cedar denial or hold. A local team-permitted write without approval stopped before minting. [Grant tests](../../crates/tatarus-engine/tests/task_grants.rs) · [Advisor tests](../../crates/tatarus-advisor-opa/tests/engine.rs) | Exercise the signed task, relationship lookup, shared counters and approval on the candidate. Retain dispatch outcomes for an authorized call and the contract's outside-grant and benign-advisor cases. |
| **RC-5** Decision bound to dispatch | The Engine checked the final message digest and Registry audience. The local approved-write fixture joined the signed grant, intent, mint and resource commit. Stock Envoy CI confirmed one committed note. [Decision binding](../../crates/tatarus-engine/tests/task_grants.rs) · [Approved write](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs) | Independently compare operation ID, audience and canonical body digest at decision, intent, mint, dispatch and backend for the deployed read and write. |
| **RC-6** Revocation | CI refused writes at the stale-heartbeat boundary. A same-host engineering observer recorded 90 consecutive minute slots from 12:24 through 13:53 UTC, with both CLI watchers reporting the signed revocation in every slot. Its signals measure watcher notification. [Freshness test](../../crates/tatarus-pep/tests/fail_closed.rs) · [Observer](../../examples/revocation_latency.py) | Collect the last mint, final dispatch and independent backend arrival for the deployed fleet, including connected, stale and unverified nodes. The required 30-day per-minute population and slowest gateway series remain outstanding. |
| **RC-7** Durable intent and recovery | The local pilot refused a read before minting when intent quorum was unavailable. After an approved write, the stock Envoy pilot returned an unrecorded-outcome signal and recovered the original signed outcome with one stored note. Hosted Kubernetes also preserved one note and its original commit across backend pod replacement. [Recorder](../../crates/tatarus-dispatch-record/tests/dispatch_record.rs) · [Recovery pilot](../../crates/tatarus-extproc-server/tests/token_exchange/approved.rs) · [Kubernetes run](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/50059994037) | On one candidate, observe the full caller signal, restart the writer service with the same identity and persistent storage, and independently confirm one backend effect. The Kubernetes exercise replaced the resource pod. |
| **RC-8** Safe floor publication | CI proved and signed the shipped floor using a Registry schema, refused a dropped rule without an exception, and checked the two-signer exception. [Shipped proofs](../../crates/tatarus-pap/tests/shipped_floor_proofs.rs) · [Publication checks](../../crates/tatarus-pap/tests/proofs_and_lint.rs) | Tie the deployed floor digest to a reviewed publication. Keep the actual probe, replay-corpus and structural-subsumption results and reviewer signatures. |
| **RC-9** Record reconciliation | CI checked a clean join and reported missing receipts, open intents and inconsistent signed records. It also checked receipt signer and pinned tool. The offline checker exercised operation and approval joins across RC-5, RC-7 and RC-9. [Ledger tests](../../crates/tatarus-audit-ledger/tests/reconciliation.rs) · [Offline checks](../../tools/traceability/test_qualify_1a.py) | Scan every deployed replica against an independently retained checkpoint. Join intent, mint, approval, outcome and receipt on the same exercised operations. Reconcile actual effects separately with the backend's journal. |
| **RC-10** Added route latency | In 20 fresh single-client loopback trials, all 20 timed reads returned HTTP 200. All 20 timed inventory-outage calls returned HTTP 503 with zero additional backend reads. The p50/p95 round trips were 65.18/81.97 ms healthy and 13.92/33.45 ms during the outage. This unoptimized engineering run shared its host with a build. [Measurement procedure](qualify-the-read-pilot.md#measure-the-loopback-read-pilot) | Collect a comparable baseline and gateway arm on the deployed route under representative load and each dependency outage. Report the two p99s, their difference, paired deltas, errors and denials. [Paired route method](measure-route-latency.md) |

## Reproduce the checks

Use the workspace's pinned Rust toolchain on Linux. For the ignored wire tests, set `TATARUS_ENVOY_BIN` to the pinned executable described in the pilot instructions. Each `one` command selects one case. Verify that each emits `1 passed; 0 failed; 0 ignored`. A name that selects zero tests gives no evidence. [Stock Envoy setup](qualify-the-read-pilot.md)

```sh
set -eu
one() {
  cargo test --locked -p "$1" --test "$2" -- --exact "$3"
}
one tatarus-connector uds_backend the_connector_reads_and_writes_through_the_socket_and_the_operator_reverses
one tatarus-policy shipped_floor a_team_cannot_lift_a_floor_hold_but_can_add_to_it
one tatarus-policy errors_deny an_evaluation_error_in_a_floor_forbid_is_a_deny_even_though_a_permit_matches
one tatarus-extproc-server token_exchange the_gateway_exchanges_the_agents_credential_for_one_the_backend_takes_only_from_it
one tatarus-engine task_grants a_trusted_destination_still_needs_explicit_authority
one tatarus-advisor-opa engine an_advisor_allow_does_not_permit_what_cedar_forbids_or_lift_what_cedar_holds
one tatarus-extproc-server token_exchange the_pilot_refuses_even_a_team_permitted_write_before_minting
one tatarus-engine task_grants dispatch_binds_the_exact_final_message_and_the_registry_audience
one tatarus-extproc-server token_exchange approved::an_approved_write_joins_the_signed_grant_intent_mint_and_resource_commit
one tatarus-pep fail_closed a_node_with_a_stale_heartbeat_writes_nothing_however_small
one tatarus-extproc-server token_exchange unavailable_intent_quorum_prevents_even_a_read_mint
one tatarus-dispatch-record dispatch_record a_restart_retries_the_signed_outcome_without_repeating_the_effect
one tatarus-pap shipped_floor_proofs the_shipped_floor_proves_and_signs_with_a_registry_backend
one tatarus-pap shipped_floor_proofs dropping_a_floor_rule_without_an_exception_is_refused
one tatarus-audit-ledger reconciliation signed_execution_receipt_must_match_the_dispatch_pod_and_pinned_tool
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --exact --ignored approved::an_unrecorded_approved_write_through_stock_envoy_recovers_its_original_outcome
cargo test --locked -p tatarus-extproc-server --test token_exchange -- --exact --ignored --nocapture live::measure_buffered_read_response_times
```

With the pinned traceability dependencies installed, run the following from the repository root. The dated run passed 16 observation-checker tests and six paired-latency calculator tests. These tests use synthetic inputs. The final command reads the acceptance register for the current checkout. [Traceability setup](../traceability/acceptance.md)

```sh
python3 -B -m unittest discover -s tools/traceability -p test_qualify_1a.py -v
python3 -B -I tools/ci/tests/test_route_latency.py -v
python3 -B tools/traceability/acceptance.py
```
