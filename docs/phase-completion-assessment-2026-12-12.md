# TatarusGate phase completion assessment

This assessment covers [`main` at `9aa28f4`](https://github.com/aisecnomad/Nexus-TatarusGate/commit/9aa28f4d490b11d56ef9c9845501e7b6e74bd3ac) on 2026-12-12. All counts and findings refer to that revision.
Later merges may change the results. The status tables in `roadmap.md`, `README.md` and `kernel/status.md` track earlier revisions.

## Method

The two measures follow Coordination Merge Ledger Rule 5 and the [maintainer’s decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7592365448)
on 2026-12-10 to defer operational qualification while implementation continues.

- **Built (library)** scores each deliverable row below. A status beginning with Built earns 1 point,
  Partial earns 0.5, and Absent or Mostly absent earns 0. Divide by the row count and round to the
  nearest percent. Some roadmap bullets, such as human approval, span several rows.
- **Deployable / on a path** is a reviewer estimate of how much runs on a service request path with CI
  evidence, or has measurements where required. Only `tools/traceability/acceptance.py` supplies the
  observed gate counts. Neither percentage establishes operational qualification.

The review used the roadmap, five separate AI code audits (separate sessions, not independent reviewers), the traceability register and evidence map,
workspace tests, CI results, the release contract and open issues and PRs. The audits cited crates, files
and tests. Reviewers checked the highest-impact audit claims against the source.

### Verification at `9aa28f4`

| Check | Result |
|---|---|
| `cargo test --workspace --locked` (Rust 1.100.0) | [303 suites, 4,471 passed, 0 failed, 37 ignored](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/48948891771/job/150551195598) |
| Ignored tests | 16 need the pinned Envoy executable, 14 need PostgreSQL 17, 2 need SPIRE, 3 measure release builds, 1 needs grpc-go and 1 needs FFmpeg/Tesseract/Whisper. |
| Of those, run in CI | Verified CI runs 13 PostgreSQL tests. The wire and SPIRE jobs run all 16 Envoy cases, grpc-go and both SPIRE cases. The Token Service writer restart, media conversion and three timing tests require separate runs. |
| Check runs on `main@9aa28f4` | 27 checks succeeded, excluding scheduled PR labelling. |
| `tools/traceability/validate.py` | ok: 3,889 requirements in 23 files |
| `tools/traceability/coverage.py --check` | ok |
| `tools/traceability/evidence.py --check` | ok: 379 requirements with evidence (4 full, 375 partial, 0 qualified; 784 named tests) |
| `tools/traceability/acceptance.py` | Release 1a claims deployed: 0 of 10. Phase exit gates observed: 0 of 33 (0/5, 0/3, 0/6, 0/4, 0/5, 0/4, 0/6). Candidate: null. |
| Workspace binaries | `tatarusctl`, `tatarus-tokend`, `tatarus-extproc-server`, `tatarus-connector`, `tatarus-middleware/src/bin/tatarus-hook.rs` |
| Git tags | No tags were present. A [manual provenance drill](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47616607989) passed on 2026-12-06. |

### Requirements register cut by phase (computed at `9aa28f4` from `docs/traceability/`)

| Phase | Requirements | Every component at library | At least one at primitives | Names a component with no code | With test evidence | Security-critical | Security-critical with evidence |
|---|---:|---:|---:|---:|---:|---:|---:|
| 0 | 331 | 32 | 87 | 212 | 6 (2%) | 182 | 6 |
| 1 | 845 | 384 | 328 | 133 | 175 (21%) | 704 | 159 |
| 2 | 701 | 358 | 186 | 157 | 136 (19%) | 559 | 114 |
| 3a | 507 | 301 | 45 | 161 | 24 (5%) | 377 | 22 |
| 3b | 502 | 311 | 131 | 60 | 15 (3%) | 352 | 15 |
| 4 | 383 | 254 | 51 | 78 | 10 (3%) | 291 | 10 |
| 5 | 264 | 113 | 14 | 137 | 9 (3%) | 178 | 6 |
| post-r2 | 26 | 3 | 15 | 8 | 0 (0%) | 8 | 0 |
| n/a | 330 | 88 | 30 | 212 | 4 (1%) | 106 | 3 |
| **All** | **3,889** | **1,844** | **887** | **1,158** | **379 (10%)** | **2,757** | **335** |

"No code" is high for Phases 0 and 5 because their requirements name `deployment`, `operations`,
`release-pipeline`, `controller` and `console` components, which the component map marks `none`.

## Summary

| Phase | Repo's own status table (pinned at `202b2b2`, 248 commits behind) | Built (library), this assessment | Deployable / on a path | Exit gates observed |
|---|---|---:|---:|---|
| 0 Foundations | ~85% | 59% (6.5/11) | ~15% | 0 of 5 (2 criteria have CI checks) |
| 1 Identity, delegation, evidence | 100% of libraries (17/17) | 79% (11/14) | ~30% | 0 of 3 (6 attack tests exist as library tests) |
| 2 Policy, Registry, second data plane | 100% of libraries (13/13) | 82% (11.5/14) | ~25% | 0 of 6 (Cedar scenarios run in CI; 600 µs met on a 4-vCPU container, not the rig) |
| 3a Deterministic boundary (Release 1a) | ~25% | 57% (8.5/15) | ~5–10% | 0 of 4; release contract 0 of 10 on the path |
| 3b Inspection and live taint (Release 1b) | ~55% | 81% (6.5/8) | ~15% | 0 of 5; none attemptable without inference |
| 4 Modes, memory, vault | ~0–5% | 67% (6/9) | ~25% | 0 of 4 |
| 5 Governance, MNPI, Release 2 | ~0–5% | 75% (6/8) | ~20% | 0 of 6 |

---

## Phase 0 — Foundations

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| Thin fork, weekly rebase, licence and perf CI gates, two hooks upstream | Partial | `tools/ci/agentgateway.lock`, `tools/ci/agentgateway/rehearse.sh` (20-file budget), `compatibility.patch` with the V21 MPL-2.0 replacement crates (`tatarus-option-ext`, `tatarus-vector-map`); `verified-ci.yml` jobs `fork` and `deny`; `hooks.lock`, `prepare-hooks.sh`, `hook-review.patch`; `tools/ci/tests/test_agentgateway_*.py` | Weekly job deliberately re-runs the pinned lock (`verified-ci.yml` lines 96–111: the moving tag's scripts are unreviewed), so no rebase onto moving upstream. Fork-binary licence check runs only on `workflow_dispatch`. `fork-roundtrip.yml` smoke profile only; `examples/fork-benchmark/run.py` never enforces 15%. Hooks not submitted (`docs/phase-0-hooks.md`). |
| Hardened release pipeline | Partial | `slsa-provenance.yml` (generic SLSA3 generator v2.1.0, `slsa-verifier` 2.7.0 pinned), `tools/ci/release_gate.py` + `release.lock` (repo name, immutable repo and owner IDs, builder ID, entry point), wrong-source and off-main drills, release gate tests on PRs, `release_rebuild.py` | No second builder (stated in workflow header, `SECURITY.md`, rebuild how-to). No publication job, hence no publishing credentials. Manual runs exercised the refusal checks. The `v*` tag path remains unverified. |
| Reference rig, canary, rollback on every release | Partial | `tools/ci/reference_rig.py` (p99 within 115% of upstream and under 1 ms), `reference_canary.py`, unit tests; `upstream-baseline.yml` rehearses `rollout undo` v1.8.1 to v1.8.0 in kind | No workflow invokes the rig or canary scripts. `docs/kernel/measurements.md`: the rig does not exist. No rig report committed. No release has been cut. Rollback rehearsed is upstream-vs-upstream. |
| Unmodified upstream in a production-shaped environment | Partial | `upstream-baseline.yml`, `examples/upstream-cluster/` (kind, 1 control plane + 2 workers, restricted admission, OTel Collector span-chain check) | Disposable kind cluster on one runner, path-filtered; evidence in 14-day artifacts only. |
| OpenTelemetry with pinned GenAI semconv | Mostly absent | `reference/tatarusgate/tracing.py` (Python reference, 8 tests) | No `opentelemetry` dependency in any Rust crate, `controller/go.mod` or fork patches. No semconv pin; zero `gen_ai.*` attributes in the repo. |
| Revocation service, heartbeat, continuous 60 s kill drill | Built (library and CI drill) | `tatarus-revocation`, `tatarus-revocation-state` (`revocation.rs`, `heartbeat_acceptance.rs`), `tatarus-revocation-api` (pull and stream), `examples/revocation_latency.py`, `tests/test_revocation_latency.py`, `revocation-cluster.yml` (two kind workers) | No continuously running cluster; the 60 s drill is an operator script; no rolling 30-day record; the 2.32 ms figure in `docs/phase-0.md` is not reproducible from the repo. |
| Local receipt spool on each enforcement point | Partial | `Spool` in `tatarus-revocation-state/src/receipt.rs`, `tatarusctl receipt-append/receipt-verify` | No enforcement point uses it (`tatarus-pep/src/verdict.rs`: the adapter must spool; `tatarus-extproc-server` imports only `Replica`). |
| Key manager chosen, ceremony rehearsed | Mostly absent | `KeyCustody {Hardware, Evaluation}`, software store in `tatarus-crypto/src/keystore.rs`, `tatarus-trust/examples/key_ceremony.rs` (3-of-5), `docs/key-ceremony.md` | No KMS, HSM or PKCS#11 code. Key manager not chosen. Ceremony example not run by any workflow. |
| Upstream control inventory | Built | `docs/upstream-control-inventory.md` | Documentation only. |
| Symbiote and ShadowScan fixtures replayed in CI | Built | `tests/fixtures/contracts/` (SHA256SUMS, PROVENANCE.md), `tests/replay_shadowscan.py` (exits 0/1/2/3 asserted), `replay_symbiote.py`, `verified-ci.yml` `contracts` and `reference` lanes | Nothing material. |
| Token profile as a conformance suite | Built | `conformance/vectors/token-profile.json`, `conformance/test/*.test.ts`, `tatarus-token/tests/token_profile.rs` reads the same vectors | Nothing material. |

Exit gate: fixture replay (incl. rejected cases) runs on every PR; the release gate rejected a wrong source, a tampered archive, a branch ref and an off-main commit in the manual drill; performance vs upstream has logic and tests but no rig and no measurement; kill drill under 1 s has a path-filtered CI drill and no rolling record; owner decisions and re-estimate are partially recorded in `docs/how-to/phase-0-exit-plan.md` (key manager, custodians, witness and dates open).

**What remains**: the 8-vCPU reference rig and a committed fork-vs-upstream report; a second builder, a publication job and a first tag; OpenTelemetry in the Rust and Go code with the GenAI semconv pin; the two upstream hooks submitted; the spool wired into an enforcement point; a chosen key manager with a hardware-custody backend; a continuously scheduled kill drill with a 30-day record.

## Phase 1 — Identity, delegation and durable evidence

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| SPIFFE mTLS 1.3, pinned backends, one agent per identity | Built (library); admission partial | `tatarus-net/src/workload.rs` (real Workload API client over UDS), rustls without TLS 1.2; `spire-workload-api.yml` runs a live SPIRE 1.16.0 server and agent; `tatarus-token-service/src/entry_file.rs` enforces one agent per identity | No Kubernetes admission webhook. |
| Tokens bound to the pod instance | Built | `tatarus-token/src/{binding,claims,exchange}.rs` (`cnf.x5t#S256` + `pod_uid`), `tests/phase1_attack_suite.rs` | — |
| OAuth 2.1 resource server | Built (library) | `tatarus-edge-auth` (RFC 9068, 9449, 9728); embedded in the `tatarus-connector` binary | No edge or gateway binary hosts it. |
| Token Service (certified keys, txn records, hop spending, 15-minute renewal, high-assurance) | Built (library); service partial | `tatarus-token`, `tatarus-token-service`; binary `tatarus-tokend` (mTLS routes for exchange, renew, root, federated root, health, keys; WAL mint log) | Trees, hop budgets and running totals are an in-process `BTreeMap` (`service.rs:1086`); software keys only; `FencedTokenDatabase` referenced by no other crate; no approval route (`tatarus-tokend/src/server.rs:572` hard-codes `approval: None`). |
| Two- and three-legged flows against Keycloak, Entra, Okta | Partial | `tatarus-federation/tests/federation_matrix.rs` verifies locally signed JWTs; real Keycloak 26.8.2 only in the Python reference (`reference/tests/keycloak_flows.py`) | The Rust loopback tests in `tatarus-tokend/tests/oidc.rs` verify signed user tokens. Live issuer integration and signed workload routes remain open. |
| IdP revocation endpoint, session check, expiry rule | Partial | `tatarus-idp-events` (RFC 8417/8935 receiver), `tatarus-idp-session` (`Introspector` trait), `TokenService::check_due_sessions` | `tatarus-tokend` configures no introspector and runs no sweep; no HTTP introspection client in Rust. |
| Entra, Okta, cloud STS adapters | Partial | `tatarus-federation/src/adapters.rs` (5 adapters), wired through `tatarus-token-service/src/oidc.rs` and the tokend federated-root route | Offline JWS verification only; the AWS adapter verifies a bridge's JWS, not AWS. |
| Receipt WAL with dispatch intents and outcomes | Built (library with listener) | `tatarus-wal/src/{framed,server,client,reconcile}.rs`; loopback mTLS replica tests; `tatarus-dispatch-record` | No standalone replica binary; `serve()` spawned only by tests. |
| Audit Ledger with RFC 6962 checkpoints | Built (library) | `tatarus-audit-ledger/src/merkle.rs`, `tests/merkle_rfc6962.rs`, `tests/reconciliation.rs` | No service, no persistence. |
| Running totals with fenced failover | Partial | `tatarus-token/tests/running_totals.rs`, `tatarus-token-service/tests/cumulative_limits.rs`; fenced model `tatarus-state-store/src/fenced_db.rs` (in-memory) | No PostgreSQL store for trees or totals; fenced DB unwired. Phase 1 uses PostgreSQL for nonce replay and live taint. |
| Node-signed state, per-node keys | Built | `tatarus-node-state/src/{state,compromise}.rs` | — |
| Authenticated time (RFC 8915), freshness ladder | Partial | Ladder in `tatarus-revocation`; `node-state/src/time.rs` accepts a sample labelled `rfc8915-nts` | No NTS-KE or NTP client; "NTS" is a label check. |
| PostgreSQL in three zones, encrypted | Partial | `state-store/src/topology.rs` validates a config (3 zones, encryption flags); CI runs single-host PostgreSQL 17 containers | No 3-AZ deployment. |
| Minimal signed entry file | Built | `token-service/src/entry_file.rs` (DSSE, 2 reviewers), consumed by tokend and connector | — |

Exit gate: confused-deputy, audience-replay, registration-spoofing, IdP-termination, state-isolation and hop-budget tests exist by name in `tatarus-token/tests/phase1_attack_suite.rs` and `tatarus-token-service/tests/phase1_attack_matrix.rs`, as library tests, not through deployed services. Node re-signing time is measured in-process over 25 trees, not published. High-assurance cost is in `docs/kernel/measurements.md` from containers, not the rig.

**What remains**: durable Token Service state (PostgreSQL-backed trees, hop budgets and running totals behind the fenced database); a real NTS client; IdP integration from Rust (introspection client, a live Keycloak test, Entra and Okta); WAL replica, Audit Ledger and edge binaries; a 3-AZ PostgreSQL deployment; hardware key custody; the six attack tests run through deployed services.

## Phase 2 — Policy, Registry and the second data plane

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| Engine: forbid-only two-signer floor, Cedar and JSON team rules, OPA advisor | Built; OPA absent | `tatarus-policy` (cedar-policy 4.15, `floor/release-1a.cedar`), `tatarus-pap` `MIN_PLATFORM_SIGNERS`, `tatarus-engine/src/advisor.rs` restrict-only port | No OPA, Rego or WASM code or transport anywhere; a trait and JSON schemas only. |
| Publish-time proofs on the Engine's code | Built | `tatarus-pap/src/proofs.rs`, `tatarusctl policy {rollback,verify}` | — |
| Action classes | Built | `tatarus-core/src/action.rs` | — |
| Registry (jcs-v2 pins, two reviewers, SPIRE digest registrations, remote_saas_mcp, review expiry) | Built (library) | `tatarus-registry/src/{pin,spire,remote,review,registry}.rs`, `tests/phase2_rmp051.rs`, `tests/suite/drift.rs` | No Registry service or CRD; `spire.rs` emits selector strings, never calls SPIRE. |
| PAP with signed bundles, shadow evaluation, canary | Built (library) | `tatarus-pap/src/{bundle,rollout}.rs`, `controller/pkg/rollout` | No PAP server. |
| Identity-keyed budgets | Built (library) | `tatarus-engine/src/budget.rs` | In-memory; no Valkey. |
| Envoy ext_authz and ext_proc with gate-7 exchange | Built (binary) | `tatarus-envoy`, binary `tatarus-extproc-server` (the `tatarus-envoy-grpc` library is linked into no binary; see [known limits](kernel/known-limits.md#tatarus-envoy-grpc)) with `deployment/{mod,exchange}.rs`; `tests/service_binary.rs`; `envoy-wire-server.yml` runs 15 live cases plus one read through stock Envoy 1.40.2 with a real `tatarus_tokend` behind gate 7 and grpc-go interop | Only a low-impact read is exchanged; writes and high-impact calls are refused at gate 7. |
| RFC 9421 partner signatures | Built (library) | `tatarus-egress/src/partner.rs`, `tests/egress_security.rs` | No egress proxy binary. |
| Differential replay across both data planes | Partial | `tatarus-dataplane-diff/src/replay.rs` replays in-process (its doc: does not run the stock Envoy binary); `envoy-wire-baseline.yml` runs a Go harness against stock Envoy, not a governed route | No paired fork-vs-Envoy wire replay. |
| Relationship store adapter | Partial | `tatarus-relationship/src/adapter.rs` trait + `InMemoryOpenFga` | No OpenFGA client. |
| External vault adapters | Partial | `tatarus-vault/src/broker.rs` port + `InMemoryExternalVault`; four vault kinds enumerated | No SDK or HTTP adapter for any vault. |
| Global revocation tier, partition mode | Partial | `tatarus-revocation-global/src/{tier,partition,drill}.rs` | Pure in-process model; no network transport. |
| Go controller | Partial | `controller/pkg/{reconcile,rollout,trust}`, `internal/{jcs,dsse,receipts}`; `go test -race` and fuzz in CI | No `func main`, no Kubernetes or Gateway API client; verify-only by design. |
| Decision on returning to unmodified upstream | Built | `docs/adr/0026-phase2-fork-retention.md` (Accepted) | — |

Exit gate: policy evaluation at or under 600 µs p99 for small and typical bundles on a 4-vCPU shared container (worst 584 µs; large bundle 1.2–2.7 ms), not on the rig. Changed tool definition caught in-process (`phase2_exit_gates.rs`, `drift.rs`). Conformance matrix in-process; stock Envoy live, fork row never on the wire. Cross-cluster kill: in-process drill plus one kind cluster; no multi-region run. Cedar scenarios run in CI (`rust` lane). Unit costs: PEP hook about 0.25 µs CPU per call in `measurements.md`; no mint-plus-WAL path figure.

**What remains**: an OPA advisor transport; OpenFGA and vault clients; network transport for the global revocation tier; a controller `main` with a Kubernetes client; a differential replay that starts Envoy; gate-7 exchange beyond one low-impact read; Registry and PAP services; the 600 µs figure on the rig.

## Phase 3a — The deterministic boundary (Release 1a)

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| Approval: tickets in the Token Service | Partial | `tatarus-token-service/src/approvals.rs`, `hold_approval_ticket`, `Ticket::redeem_at_mint`, `tests/approval_redemption.rs` | `tatarus-tokend` hard-codes `approval: None`; no wire endpoint registers or redeems a ticket. |
| Approval Verifier on its own origin | Absent (type only) | `RelyingParty` in `tatarus-approval/src/webauthn.rs` | No HTTP server, page or WebAuthn ceremony over the wire; `tatarus-approval` has no tokio or hyper dependency; `extproc-server/src/deployment/mod.rs:26`: a policy hold is refused rather than paused. |
| Independent notice | Partial | `IndependentNoticeView`, `render_views` in `src/display.rs` | ADR 0012's `Notifier` does not exist; no delivery path. |
| Compare mode and code-entry mode | Built (library) | `src/code.rs` | — |
| Secure Payment Confirmation | Built (library) | `src/payment.rs`, `Ticket::register_payment`, `TokenService::with_required_payment`, `tests/payment_confirmation.rs` | ADR 0031 Proposed; software authenticator only, no browser `payment.get`. |
| Previews | Built (library) | `PreviewBinding` in `src/digest.rs` | — |
| Throughput limits, lanes | Built (library) | `src/throughput.rs` (`ThroughputGovernor`, three lanes) | No serving component. |
| Rota check | Built (library) | `check_on_duty_availability`, `tatarus-registry/src/approval.rs` | — |
| Static taint floor | Built, on the CI path | Cedar rule `tainted-sink-needs-approval` in `floor/release-1a.cedar`, `tests/shipped_floor.rs`; Token Service rule 11; floor loaded by the extproc-server deployment | With no Verifier and taint Unknown, every sink call is held and therefore refused. |
| Sandbox pods, call handles, operation templates, hardened fetch client | Partial (models) | `tatarus-sandbox-model` (24 unit tests), `tatarus-shim` (`CallHandle`, `PoolState`, 30 unit tests), `tatarus-vault` `CallHandleProof`, `tatarus-egress` (SSRF-hardened `PinnedOrigin`, `DialPermit`) | No crate depends on sandbox-model or shim; no process or pod launch code; egress approves dials but performs none; the floor says Release 1a has no sandbox. |
| Behaviour detection with fixed thresholds | Partial | `tatarus-behaviour-detector` (11 unit tests), `AuditLedger::detect_behaviour` | No dependents; not wired into engine or server. |
| Hourly control canary per cluster | Partial | `AuditLedger::check_canary`, `behaviour-detector::run_canary`, `docs/how-to/control-canary.md` | No scheduler or runner. |
| Runbooks rehearsed | Absent | 20 pages under `docs/how-to/`; of the spec's 14 runbooks only compromise recovery, canary, replica reconcile and rollback exist | No tenant/issuer re-key, partition, DB or regional failover, approval-flood, approver-compromise, tool-drift or clock-fault runbooks; no recorded rehearsal (`acceptance.json` candidate null). |
| Restore within a region, legal holds | Absent | legal hold exists only in `tatarus-memory` erasure (Phase 4) | No WAL or receipt backup, restore or hold. |
| Independent penetration test, cryptographic review | Absent | `docs/kernel/security-review.md` is an internal self-review of 11 crates | No external artefact. |

Path assembly (ADR 0027): `tatarus-extproc-server` and `tatarus-connector` are real binaries; `envoy-wire-server.yml` spawns stock Envoy 1.40.2 against them with a live `tatarus_tokend`. Release contract: 0 of 10 claims shown on the path; RC-2, RC-3, RC-8, RC-9 and halves of RC-6 and RC-7 shown in a library; RC-1, RC-4, RC-5, RC-10 not met. Note that the RC-5 text ("no running Envoy has consulted the server") lags the CI evidence from the same commit. Open architecture issues 238, 239, 244, 245 cover the RC-1/4/5 gaps (task grants, unforgeable dispatch, operation envelope digest, approval evidence at commit time).

Exit gate: approval display and flood tests exist at struct level (`display_and_throughput.rs`); phishing drill, shell-parser evasion, runbook execution and independent findings have nothing.

**What remains**: the Approval Verifier serving stack (own-origin page, WebAuthn ceremony over the wire, notice delivery, ticket ingestion in tokend), which is one prerequisite for Release 1a's reversible write; sandbox and shim beyond type models; behaviour detector and canary wired and scheduled; 10 missing runbooks and a rehearsal record; restore and legal holds; external pentest and cryptographic review; the four open architecture issues.

## Phase 3b — Inspection and live taint (Release 1b)

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| Data zones, cross-turn block tracking, pasted demotion, argument zones | Built (library) | `tatarus-inspection/src/zones.rs` (`classify_user_block`, `BlockProvenanceTracker`, `ArgZoneIndex`), `tests/adversarial_security.rs`; `ArgZoneIndex` wired into `tatarus-engine` and the extproc-server deployment | `BlockProvenanceTracker` and `classify_user_block` have no caller outside the crate. |
| Spotlighting with cache-stable markers | Built (library) | `src/spotlight.rs` (HMAC over domain, first turn, block id; fixed-point forgery stripping) | Only production caller is the Phase 4 memory guard; not applied on the model route. |
| Fast-path service with content cache; PII and secret defaults | Partial | `src/fast_path.rs`: 15 deterministic `local:*` rules (6 secrets, 4 PII, 2 injection phrase lists, stealth unicode, 2 MNPI); `WindowCache` (15-minute TTL); `DetectorPin` | No service, no model, no ONNX, candle, GPU or HTTP inference dependency; `CloudGuardrailConfig` has no client; not in the ext_proc path. |
| Risk router | Built (library) | `src/router.rs` (`route_inspection`, escalation triggers) | No production caller. |
| Deep-path auditor: inline and hold, reserved capacity, admission | Partial | `router.rs` (`AuditorView`, fail-closed parse, distinct-family check, `PendingAuditTicketStore`); `src/admission.rs` `AuditQueue` with per-tenant shares; `tests/admission.rs`, `tests/ticket_store_quota.rs` | No auditor client, model call or worker loop; `AuditQueue` has zero callers outside the crate. |
| Live taint: authoritative watermark, read leases | Built (library, real PostgreSQL); unwired | `tatarus-state-store/src/live_taint.rs`, `sql/live_taint.sql` (plpgsql `step()` under `FOR UPDATE`), `tests/live_taint.rs` executed in CI against a pinned postgres image | `tatarus-token-service/src/service.rs:3657` and `tatarus-extproc-server/src/deployment/ports.rs:431` hard-code `TaintView::Unknown`; no Valkey fast copy; no production `Authority::connect`. |
| Streaming hold-back | Built (library) | `src/streaming.rs` (`StreamFilter`, 512-byte hold-back, cross-chunk linking), `tests/stream_scan_budget.rs` | ext_proc runs `response_body_mode: BUFFERED`; no STREAMED path; no caller. |
| Hosted-tool result handling | Partial | `hosted.rs` (`begin_hosted`, `HostedRead::screen`) with CI test | No `hostedToolResults: hold_next_call`; no model route strips unregistered hosted tools. |

Exit gate: none of the five criteria has anything to measure. No GPU, model or benchmark; no AgentDojo, InjecAgent or Agent Security Bench harness in the repo; inspection unit costs cover only the deterministic path.

**What remains**: any inference at all (fast-path classifier service, deep-path auditor client); wiring the inspection and live-taint libraries into the request path (replace the two hard-coded Unknown taint views); a streamed ext_proc mode so hold-back has a caller; hosted-tool hold-next-call; then the five measurements.

## Phase 4 — Modes, memory and vault

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| Boundary sidecar with three conditions per CNI, devcontainer proxy | Partial | `tatarus-sidecar` (`check_boundary_conditions`, egress allowlist); `deploy/sidecar/` manifests and `check_*.py` run in `verified-ci.yml` job `sidecar` on kind (kindnet only) | No sidecar binary that intercepts traffic (no iptables, nftables or eBPF code); no CNI matrix; devcontainer proxy docs only. |
| LangGraph and OpenAI Agents SDK adapters | Built (library) | `sdk/python/tatarusgate_middleware/{langgraph,openai_agents,client}.py` with hash-locked real SDKs in CI job `middleware`; Rust `tatarus-middleware::Server<A: Authority>` over Unix socket with peer credentials | Only test `Authority` implementations; no daemon binary; `tatarus-middleware-adapter` unused. |
| Claude Code and Codex CLI hooks, offline profile | Partial | `tatarus-middleware/src/bin/tatarus-hook.rs` (PreToolUse/PostToolUse, exit 2), `tests/managed_hooks.rs`; `src/offline.rs` `VerifiedProfile` (DSSE, two keys); `tatarus-hook-daemon/src/verdict.rs` | No daemon binary; `tatarus-hook-daemon` has no dependents; no Codex-specific translation. |
| Memory guard with owner scopes and trust partitions, own database | Built (library) | `tatarus-memory` (`Owner`, `PartitionTrust`, `PostgresStore`, `sql/{memory,promotion,erasure}.sql`), `tests/guard.rs`, `tests/postgres.rs` in CI against PostgreSQL 17 | No route or gateway integration; `tatarus-memory-guard` is an older duplicate model. |
| Skill scanning, pinning, check-at-load | Built (Python) | `sdk/python/tatarusgate_hooks/{skills,admission,rules}.py` (model-signing bundle, publisher key, complete-scan SARIF, tenant approval), tests in CI | Rust side stores only `skill_digest`; scanner external. |
| Native Token Vault | Built (library) | `tatarus-vault/src/native.rs`, `native/file.rs` `FileGrantStore` (AEAD), `tests/native_vault.rs` | No service; file store only; not wired into tokend or egress. |
| Image OCR, vision-language judge opt-in | Partial | `tatarus-inspection/src/media.rs` (`MediaInspector`, `ProcessWorker`), `tools/media/worker.py` (Tesseract, FFmpeg); 5 mocked tests; real-executable test is ignored and not in CI | Vision-language judge absent. |
| Envoy Gateway, Agent Router, Istio ambient qualification | Absent | docs only | Everything. |
| Cross-region replica, first failover | Partial (model) | `FencedTokenDatabase` three-zone model; `tatarus-postgres-replay` promotion drill on one host in CI; `tatarus-revocation-global` region-loss tests | No multi-region deployment or measured recovery (deferred by the 2026-12-10 ruling, RMP-112). |

Exit gate: coverage reconciliation is a library (`tatarus-audit-ledger/src/coverage.rs`, three tests) with no live feed; memory partitions tested at unit level; errors-deny tested for policy, engine, gateway and hook paths, with no sidecar error path to test; regional failover not met.

**What remains**: a sidecar data-plane binary and the CNI matrix; hook daemon binary and a production `Authority` for middleware; linking memory guard, native vault and hooks into a shipping binary; the vision-language judge; gateway qualifications; regional failover.

## Phase 5 — Governance, MNPI and the full matrix (Release 2)

| Deliverable | Status | Evidence | Missing |
|---|---|---|---|
| AgentBOM compile and verify, audit then enforce | Built (library) | `tatarus-agentbom` (DSSE, in-toto, CycloneDX 1.7; 38 tests); `tatarus-governance/src/{inventory,provenance,admission}.rs` with a kube-apiserver fixture; `tools/agentbom/verify_reviewed.py`; `controller/pkg/rollout` off-audit-enforce lifecycle | `tatarus-agentbom` not used by governance; no Sigstore; no deployed webhook. |
| Inventory and findings loop under the automation budget | Built (library) | `tatarus-discovery/src/budget.rs` (proptest cap), `tatarus-governance::discovery`, `PostgresLedger`, CI test; `controller/pkg/reconcile/discovery.go` coverage checks | Scanner external (ShadowScan fixtures replayed); no live intake; holds not consumed by a data plane. |
| MNPI barriers, watch list, processing-domain matrix | Built (library) | `tatarus-inspection/src/domains.rs`, `surveillance.rs`; `tatarus-watch-store` (`sql/watch.sql`, two-person search, destruction schedule) in CI; adversarial tests | No copy route; key custody and destruction deployment. |
| Remaining adapters and hook translators | Partial | `pydantic_ai.py`, `strands.py`, `google_adk.py`, `crewai.py` with CI tests | No TypeScript adapter; hook `Agent` enum only ClaudeCode and CodexCli. |
| Audio and video conversion | Partial | `media.rs` (Wav, Mp4), `worker.py` frame sampling and whisper | Real-binary test not in CI. |
| Erasure orchestrator | Built (library) | `tatarus-memory/src/erasure.rs`, `erasure/postgres.rs` (legal hold, tombstones), `tests/erasure.rs` | PostgreSQL provider only; key destruction. |
| FIPS build (AWS-LC, separate binary) | Built | `fips-candidate.yml`, `tools/ci/build_fips.py` (pinned AWS-LC, `-DFIPS=1`, `cargo build -p tatarusctl --features fips`, `nm` symbol check, `tatarusctl fips-status`), `tatarus-crypto/src/fips.rs` | Only `tatarusctl` is built FIPS; not extproc-server, tokend or connector; five external cases inventoried, not executed. |
| Four-week soak, game days, outside red team | Absent | deferral note in `docs/traceability/acceptance.md` | Everything (deferred by the 2026-12-10 ruling, RMP-120). |

Exit gate: unsigned or altered AgentBOM refusal and incomplete-scan-holds are library-tested; wrong-source image refusal through kube-apiserver is an ignored test that silently skips without fixtures; unapproved mesh agent detection depends on the external scanner; FIPS regression pack is the workspace tests under FIPS plus an inventoried external pack; nothing enumerates the 13 capabilities.

**What remains**: soak, game days, red team; FIPS for the three service binaries; live scanner intake; `tatarus-agentbom` consumed by governance; a TypeScript adapter; the media real-binary test in CI; a check that all 13 capabilities are present.

## Cross-cutting findings

1. **Five binaries carry everything that can run**: `tatarusctl`, `tatarus-tokend`, `tatarus-extproc-server`, `tatarus-connector`, `tatarus-hook`. The Phase 3a to 5 crates `tatarus-sidecar`, `tatarus-hook-daemon`, `tatarus-middleware-adapter`, `tatarus-memory`, `tatarus-memory-guard`, `tatarus-vault`, `tatarus-agentbom`, `tatarus-discovery`, `tatarus-governance`, `tatarus-shim`, `tatarus-behaviour-detector` have no dependents in any other crate. The repository's own component map already says this in words (the PEP stays at `primitives` until a running enforcement point exists).
2. **The request path reads none of the inspection or approval state.** Both the Token Service and the ext_proc server hard-code the taint view to Unknown, and the Token Service binary hard-codes no approval. With the static-taint floor installed, every held call is refused, so Release 1a's one reversible write is unreachable until the Approval Verifier serves.
3. **Inspection lacks classifier and auditor inference.** Capabilities 2 and 3 and the vision-language judge still need models and runtime integration. The separate media worker can invoke Whisper for transcription.
4. **Durable state is uneven.** Real PostgreSQL code exists for live taint, nonce replay, memory, governance ledger and watch store, and CI exercises it. The Token Service's own trees, hop budgets and running totals are still in process memory, and the fenced database model is wired to nothing.
5. **Operational qualification is deferred by ruling**, not by omission: 0 of 33 exit gates observed, 0 of 10 contract claims on a path, no rig, no tag, no second builder, no hardware custody, no 30-day drill.
6. **Documentation lags code by 248 commits.** The status tables in `docs/roadmap.md` and `README.md` are pinned at `202b2b2`; `docs/kernel/status.md` and `deviations.md` count 38 to 41 crates against 58 workspace members under `crates/`; `docs/phase-1.md` lists the Token Service binary as open although `tatarus-tokend` exists; the release contract's RC-5 text says no running Envoy has consulted the server although `envoy-wire-server.yml` does exactly that.
7. **Examples of later work excluded from this snapshot** (#325 Phase 5 matrix, #343 Phase 0 drill history, #344 Phase 1 revocation recovery, #345 Phase 5 evidence, #346 memory authority, #347 Phase 2 tool pins).

## Update for the branch of PR #354

The sections above describe `main` at `9aa28f4` and stay as they were. This section records what the branch of [PR #354](https://github.com/aisecnomad/Nexus-TatarusGate/pull/354) adds, scored with the same rule. Merges to `main` since the snapshot (for example #343, #344 and #357) are in the branch but are not scored here, and none of them changed an evidence row. The deployable and on-a-path figures are reviewer estimates and are not re-estimated: nothing the branch adds runs on a deployed request path with CI evidence, and no exit gate was observed.

| Phase | Deliverable | At `9aa28f4` | On this branch | What is there | What is still missing |
|---|---|---|---|---|---|
| 3a | Approval Verifier on its own origin | Absent (type only) | Built (service and binary), not deployed | `tatarus-approval-verifier`: the signing page on the relying-party origin over server-only TLS 1.3 with a hashed-source policy and a same-origin check, the `TicketDesk` port with `LocalDesk` and `RemoteDesk`, the mTLS desk API with a caller allowlist, the enrolment ceremony (`APR-017`, `APR-018`) and payment tickets for Secure Payment Confirmation; tests in `ceremony`, `desk_api`, `origin_http`, `enrolment` and `payment` | The Token Service does not host the desk. The identity-provider bridge and the Registry signing of an enrolment are out of band. No browser or real authenticator runs in CI. |
| 3a | Independent notice | Partial | Partial | A `Notifier` port with webhook delivery, and a redacted log for diagnostics only | No delivery channel beyond the webhook |
| 3a | Secure Payment Confirmation | Built (library) | Built (library) | `POST /v1/payment-tickets`, the page's payment confirmation, and desk verification of `payment.get` client data against the ticket's payee, amount and instrument | No browser `payment.get`. ADR 0031 is Proposed. A payment ticket takes no plain assertion, so a browser without the feature cannot approve it. A route that must work there is registered as a plain ticket. |
| 3a | Behaviour detection with fixed thresholds | Partial | Built (library), in the Engine decision path | Gate 5d in `tatarus-engine`, after the budget reservation; errors deny; per-tree counters are bounded | The canary scheduler and runner |
| 3a | Runbooks rehearsed | Absent | Partial | Fifteen new pages and an index under `docs/how-to`; each ends with what is not yet automated | No rehearsal record |
| 3a | Restore within a region, legal holds | Absent | Partial | `tatarus-legal-hold` (hold register, receipted place and lift, retention sweep) and the `restore-from-backup.md` page | No WAL or receipt backup and restore tooling. Who may place or lift a hold is left to the embedding service through `HoldAuthority`; the crate enforces no rule (OBS-Q16), and a separate pull request, #369, proposes one. |
| 3b | Fast-path service with content cache; PII and secret defaults | Partial | Partial | `tatarus-inspectd` serves `/v1/classify` over mTLS with a caller allowlist: the deterministic scanners under one pinned detector bundle and a 15-minute window cache | No model, tokenizer or GPU behind the pin |
| 3b | Deep-path auditor: inline and hold, reserved capacity, admission | Partial | Partial | `tatarus-inference` clients and `tatarus-inspectd` `/v1/audit` with the `AuditQueue`, per-tenant shares, an optional upstream auditor port and a distinct-family check; with no upstream every audit is `unsure` | No auditor model |
| 4 | Boundary sidecar with three conditions per CNI, devcontainer proxy | Partial | Partial | The `tatarus-sidecar` binary (CONNECT and absolute-URI forward proxy, an `Authority` port, nftables ruleset rendering with a golden digest, an egress recorder port that the shipped binary writes as JSON lines on stdout with no durability guarantee, and a question to the Engine again every minute about each open stream), the Engine egress module and the `tatarus-engined` daemon that answers its question over a Unix socket, and `deploy/sidecar/pod-with-sidecar.yaml` | No CNI matrix, no devcontainer proxy, and the sample Pod is not exercised in CI |

Scored again with the rule in Method, the Built (library) measure moves as follows. Phases 0, 1, 2 and 5 are unchanged by this branch, and so is 3b, because the deep-path auditor stays Partial: with no model behind it every audit is `unsure`, the same as the fast path.

| Phase | At `9aa28f4` | On this branch |
|---|---:|---:|
| 3a Deterministic boundary | 57% (8.5/15) | 73% (11/15) |
| 3b Inspection and live taint | 81% (6.5/8) | 81% (6.5/8) |
| 4 Modes, memory, vault | 67% (6/9) | 67% (6/9) |

The 3a change is four rows: the Verifier from Absent to Built (+1), behaviour detection from Partial to Built (+0.5), runbooks from Absent to Partial (+0.5), and restore and legal holds from Absent to Partial (+0.5).

Two additions are not scored because no row above names them. One is the approver drill library, `tatarus-approval-drill` (`OPS-105` to `OPS-115` and `DEP-289`), which nothing in this repository calls yet: not the desk, the Token Service or the Engine. The other is the Engine egress authority behind the sidecar's `/v1/egress/authorize`: its revocation state is a signed state document (or an unsigned one in a private directory) in place of the revocation replica.

The branch adds 32 evidence rows, 30 `partial` and 2 `full`, and extends 2 existing rows (`INS-124`, `INS-153`). `evidence.py` reports 411 requirements with evidence on the branch against 379 at `9aa28f4`, and 6 `full` rows against 4. The `full` rows are `APR-071` and `APR-073`. `APR-088` and `PRIN-031` were `full` until the independent review of `c1a6beb` showed that the desk counts the five minutes from challenge issue and the requirement counts them from page load; they are `partial` and say so. Each `partial` row states in `not_shown` what its tests do not show.
