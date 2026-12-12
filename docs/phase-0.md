# Phase 0 foundations

This implementation is based on the supplied *TatarusGate — AI Agent Gateway Architecture Specification*. Its SHA-256 is `d1846721f95535d073fc665f77f13238836d857f804728e8c15fb5a8859bcb86`. The specification describes three qualified releases over seven phases. This checkout provides evidence for part of Phase 0.

The maintainer selected MIT for TatarusGate. The supplied DOCX references separate Control matrix, Configuration reference, and Fork decision record tabs. The attachment contains the architecture narrative and six diagrams. Release acceptance criteria that depend on those tabs need the companion material. [License decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7383240070)

Phase 0 covers capability 8 (OpenTelemetry, W3C Trace Context and signed receipts) and capability 11 (Envoy and agentgateway). The control inventory records what the pinned gateway supplies and which controls require deployment configuration or TatarusGate code. [Upstream control inventory](upstream-control-inventory.md)

## Run the local drill

Install Rust with rustup and Python 3.11 or newer. The checkout pins Rust 1.100.0, matching agentgateway v1.8.1.

```bash
cargo build --locked -p tatarusctl
python3 examples/local_drill.py
cargo test --locked --workspace --all-targets
python3 tests/check_contracts.py
```

The drill generates disposable keys and launches a private Unix-socket authority. It verifies that two watchers see a kill, then keeps one watcher alive through push-only operation, authority loss, rollback, and pull-only recovery. It reports local elapsed time from CLI submission to the watcher observing denial. The contract replay uses OpenSSL 3 for the published test fixtures.

### Measure durable commit to denial

```bash
cargo build --locked -p tatarusctl
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./revocation-drill.jsonl
```

For a repeatable run, take the expected executable digest from independently verified
build output. Supply the same pin during collection and replay. Both commands below
use a dedicated history. Run the replay on a closed copy after stopping the collector.

```bash
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./candidate.jsonl \
  --binary-sha256 "$REVIEWED_CTL_SHA256"
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./candidate.jsonl \
  --binary-sha256 "$REVIEWED_CTL_SHA256" --check-window
```

With mTLS, include both `--tls-fixture PATH` and `--fixture-sha256 DIGEST` alongside the
CLI pin. Collection requires regular files with execute permission. It hashes and
executes private snapshots. Replay reads the recorded digests without opening either
program. A mismatch, mixed versions or an inconsistent slowest watcher stops the
check. After a binary change, retain the old history and start
a fresh file. Legacy files remain readable without pins for diagnostics. Digests describe
a local run. They cannot authenticate the collector, clock or exported history.

The latency drill runs once a minute until stopped. Each round launches a disposable authority and the requested number of watcher processes, waits for their initial gate observations, then revokes a new test transaction. Use `--rounds 3 --interval 0` for a short validation run. A bounded run returns a failure status if any watcher lacks a verified measurement. The evidence file preserves rounds across invocations.

The authority timestamps a new record immediately after the journal sync, before publishing its head. The drill matches that head to the signed acknowledgment. Each watcher timestamps its first denial of the same head. All timestamps use the host's monotonic clock, so CLI startup, log collection, and wall-clock adjustments stay outside the measured interval. Retried kills keep their original commit identity and emit no new commit timing.

The JSON output gives the slowest measured watcher for each round and the nearest-rank p99 of measured watcher and round pairs in the rolling 30-day window. Each watcher contributes an outcome. A process with no signal or one that exited before commit counts as disconnected. An unavailable or expired precommit observation is counted separately from a watcher that was clear but missed the denial deadline. Invalid timing and missing commit evidence are also counted. `rolling.meets_local_target` checks that every sampled watcher denied and p99 was below one second. Even a single successful round can satisfy this sample check.

For the sustained check, run the default 60-second schedule into its own evidence file. Monitor `sustained.meets_sustained_local_target`. It requires exactly one round per closed UTC minute for the last 30 days (43,200 minutes), all watchers denied and p99 strictly below one second. The current minute is still open. Inspect `missing_minutes`, `extra_rounds` and `outcomes` when the check fails. A burst cannot replace a missed minute. Use a separate file for short rehearsals.

To check a consistent snapshot or stopped drill without starting any processes, use the original watcher count and the same transport option (`--tls-fixture` for mTLS).

```bash
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./revocation-drill.jsonl --check-window
```

The checker returns zero only for a passing sustained local window. It refuses an active writer, a file another account can write, or inconsistent history. Restart the default drill with the same command and file. It waits for the next scheduled round and keeps prior failures. If the log has a torn final line, preserve it for investigation and recover an intact copy from a trusted snapshot. Missing minutes remain gaps. The operator controls the local clock and file. This check cannot authenticate an exported measurement.

This drill measures a single host's reference revocation gate with disposable keys. The deployed acceptance run needs the actual gateway dispatch paths, cluster membership and authenticated time across nodes, plus evidence for stream reset, mint refusal, and regional propagation.

The gateway freshness ladder and revocation view live in `tatarus-revocation` and are used by the enforcement hook. The journal, replica and receipt spool live in `tatarus-revocation-state`, with the operator CLI in `tatarusctl`. The journal uses the workspace's `tatarus-crypto` and `tatarus-canon` crates. The CLI accepts the existing raw Ed25519 key files. Regression tests verify legacy receipts and replay and extend a revocation journal from PR #8's local binary against its retained checkpoint.

The `tatarus-revocation-api` library serves `POST /v1/revocations/pull` and
`POST /v1/revocations/stream` over TLS 1.3 with SPIFFE peer authentication.
The service checks the deployment's verified reader allowlist before parsing
a request. Pulls return up to 64 signed journal records. The final page has
a freshness heartbeat bound to the reader's challenge. A stream resumes by
sequence and hash and sends signed records and heartbeats as an RFC 7464
JSON sequence. A durable commit wakes the subscriber. A periodic check
also signs the current head once a second. Each subscriber has one buffered
event and a bounded send time. The local Unix protocol uses the same journal
read logic. The network integration tests verify reader authorization, cursor
refusal, a live signed kill, and subscription shutdown.

### Enable network distribution

Add `--network-config FILE` to `tatarusctl serve` to enable the read-only
listener alongside the private Unix operator socket. The file is strict JSON.
Use the server's TLS files and deployment root pin in this shape.

```json
{
  "bind": "127.0.0.1:9443",
  "identity": {
    "certificate_chain": "/run/revocation/svid.pem",
    "private_key": "/run/revocation/key.pem",
    "trust_bundle": "/run/revocation/bundle.pem"
  },
  "trust_roots": "/run/revocation/trust-roots.json",
  "trust_roots_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "reader_policy": "/run/revocation/reader-policy.dsse.json"
}
```

Replace the example digest with the SHA-256 of the trusted root file. The
signed policy payload contains `version`, `cluster`, `authority`, and
`readers`. Put the exact serving SPIFFE ID in `authority` and exact reader
SPIFFE IDs in `readers`. Sign the RFC 8785 canonical payload as DSSE type
`application/vnd.tatarusgate.revocation-readers.v1+json` with a valid
`platform_admin` key from the pinned roots. The listener requires each
reader's SVID to carry its pod UID. Keep the policy version state in the
private socket directory on durable storage. Increase the signed version
and restart the authority to change its reader policy. Certificate rotation
reloads the PEM files for the same SPIFFE identity.

On SPIRE deployments, use this identity block with the workload's own
registered SPIFFE ID. Mount the local agent socket in the authority or watcher.
The process acquires its SVID before starting network distribution and follows
rotations on that socket. The PEM block above is also used by the disposable
rehearsal.

```json
{
  "identity": {
    "workload_api_socket": "/run/spire/agent.sock",
    "spiffe_id": "spiffe://example.org/ns/gateway/sa/revocation"
  }
}
```

On the watcher use `--network-config FILE` in place of `--dir`. The file
contains `host`, `port`, `authority` (the server's exact SPIFFE ID), and
`identity` for the watcher's own SVID.
Pass both journal verification keys and the transaction selector as in the
local drill. The watcher verifies the latest consistent push and pull heads
independently. Keep any rollback checkpoint outside the authority journal.

Exercise both binaries with disposable SPIFFE credentials and a signed
policy before deploying the listener.

```bash
cargo build --locked -p tatarusctl
cargo build --locked -p tatarusctl --example revocation_fixture
python3 -B examples/revocation_latency.py --gateways 4 --rounds 25 --interval 0 \
  --tls-fixture target/debug/examples/revocation_fixture --evidence ./mtls-drill.jsonl
```

The mTLS evidence file identifies the loopback transport. All processes use
one host's monotonic clock. The watcher measurements start at the durable
commit verified by the operator acknowledgment. The 6 December 2026 run
recorded 100 verified denials over 25 rounds at p99 2.32 ms.

The Kubernetes rehearsal uses the same binaries on restricted pods on two
kind workers. Both watchers verify the signed journal head and reject the
revoked fixture. Before timing, the rehearsal checks the executable digest
and that the pods share the runner's monotonic clock. It binds disposable
SPIFFE certificates to the actual test pod UIDs. The hosted run recorded
both verified denials within one second. The Phase 0 exit still requires a
rolling 30-day measurement from deployed enforcement points. [Hosted rehearsal](https://github.com/aisecnomad/Nexus-TatarusGate/actions/runs/47605731175)

## Implemented controls and evidence

| Control | Implementation | Verification |
| --- | --- | --- |
| Signed kill journal | Tenant-scoped entries, sequence and predecessor digest, RFC 8785 canonical JSON, and Ed25519 signatures. The authority signs a request-bound acknowledgment after local sync. Repeated submission of the same selector returns its original commit with a fresh acknowledgment. An independently retained checkpoint detects a restored prefix or a rewritten entry at the checkpoint position. | Rust regression tests and the two-subscriber local drill |
| Revocation distribution | Watchers keep a push stream and run a pull on a separate socket every second. Both feeds resume by sequence and hash, authenticate entries with the pinned revocation-entry key, and require a heartbeat signed by the distinct freshness key at the verified head. The pull heartbeat also signs a fresh request challenge. The most recent consistent head governs clearance and verified kills from either feed take precedence. | Wrong key, role or cluster, corrupted entry or heartbeat timestamp, skipped sequence, replayed heartbeat, wrong pull challenge, clock skew, signed divergent histories, bounded pages, and live rollback and recovery |
| Kill latency evidence | The recurring local drill measures durable commit to first denial against the signed journal head and records every watcher outcome. | Same-host monotonic timing, rolling nearest-rank p99, slowest watcher per round, and explicit unavailable and missing observations |
| Degradation ladder | The shared `tatarus-revocation` crate classifies gateway freshness. From 5 seconds, only read-only calls and additive internal writes on already live trees can pass. From 15 minutes, only read-only calls on live trees can pass. Unverified state blocks requests, and known kills take precedence throughout. | Time-controlled tests at 2.5 seconds, 5 seconds, 30 seconds, and 15 minutes, and verified heartbeat binding for tree liveness |
| Local receipt spool | Per-node Ed25519 signatures and SHA-256 chain over canonical JSON, synchronized local appends, optional argument HMAC, and streaming verification against an externally retained head. Writers can require the retained checkpoint on reopen. | Bad signature, suffix loss, torn tail, wrong node, and writer rejection of shorter and divergent histories |
| Receipt spool to the Audit Ledger | `tatarus-receipt-spool`: receipts in the ledger's chain format (`OBS-037..039`), signed with the enrolled audit key, sealed with AES-256-GCM on the node's disk by a writer thread that the request path does not wait for, checkpointed every 10 seconds, and shipped in order to the ledger by a shipper thread that deletes what the ledger holds; alerts at 70%, 90% and full; a full spool refuses high-impact calls; a graceful shutdown flushes before the stream closes. No binary calls it yet (known limit RS1). | Against an in-process Audit Ledger: 1,000 receipts through an outage, restart, crash with a torn tail, cut-off delivery, refused entry, fill levels, late marks, a copy under another key, a new audit key, a backlog of an old key |
| Reference evidence | Checksum-pinned agentgateway loopback rig, signed SymBiote inventories, and actual ShadowScan output samples. | Upstream baseline and CI fixture replay |
| Build checks | Pinned Rust toolchain, workspace lockfile, dependency checks through cargo-deny, formatting, strict Clippy, tests, documentation, and both local drills. | Verified CI |

### Local trust boundary

The reference service uses private Unix sockets under a directory accessible to one OS account. That account controls both the subscribers and the operator socket. The CLI's watch command evaluates the revocation gate for a synthetic transaction. Passing the gate grants no downstream permission. A future enforcement point must supply tenant, selectors, tree liveness, and operation class from authenticated context.

Keep keys, journals, spools, and checkpoints owned by the account running the CLI in operator-controlled directories. The CLI requires regular files for these artifacts and refuses group or other write access. Signing keys and writable journals must have a single filesystem link. The same account owns the private socket directory. Use separate physical files for backups and verifier inputs.

Use the same release of the authority and CLI for the signed operator protocol. The authority uses the entry key for journal records and kill acknowledgments. It uses a distinct Ed25519 key for freshness heartbeats. Watchers and checkpoint capture pin both public keys.

When upgrading an existing rig, generate a freshness keypair and retain the existing entry key, journal and checkpoint. Pass both private keys to `serve` and both public pins to `watch`.

```bash
tatarusctl init-key --secret FRESHNESS_PRIVATE_KEY --public FRESHNESS_PUBLIC_KEY
tatarusctl serve --dir RUN_DIR --cluster CLUSTER --journal JOURNAL \
  --key REVOCATION_PRIVATE_KEY --freshness-key FRESHNESS_PRIVATE_KEY --checkpoint FILE
```

In a second terminal, watch the transaction using the same retained head.

```bash
tatarusctl watch --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY \
  --freshness-key FRESHNESS_PUBLIC_KEY --checkpoint FILE \
  --tenant TENANT --kind transaction --value TRANSACTION_ID
```

```bash
tatarusctl kill --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY \
  --tenant TENANT --kind transaction --value TRANSACTION_ID \
  --owner OPERATOR_ID --reason-code REASON_CODE
```

An authority checks the requested cluster and its public key before changing the journal. The client requires a signed acknowledgment that binds its fresh 32-byte challenge, the exact request, and the original commit. It also verifies the commit signature before printing the record. If a reply is lost, retry with the same selector. The authority keeps the original record, including its owner and reason, and signs a new acknowledgment for the retry.

`watch` maintains separate verification state for `subscribe.sock` and `pull.sock`. Both feeds retain their verified cursor and last signed timestamp across retries. The push request carries the sequence in `after` and the digest in `after_hash`. A pull request carries its verified head and a fresh 32-byte challenge. Each pull response returns at most 64 entries. A continuation requires a full page of verified entries, and only the final challenge-bound heartbeat can establish freshness. The journal rejects a cursor whose sequence and hash fail to match its retained history.

A disconnect or timeout lets the last verified heartbeat age through the freshness ladder. High-impact clearance ends at 5 seconds of heartbeat age. A failed integrity check or rejected resume cursor invalidates the affected feed's proof immediately. A new entry also requires a new heartbeat because each heartbeat binds a specific head. The watcher requires a sufficiently fresh proof at the newest verified head and agreement on the shared journal prefix. Divergent signed histories suspend clearance. Verified kills remain effective in every state. Accepting a new heartbeat requires wall-clock agreement within 500 ms and a timestamp newer than the feed's previous one. A backward clock step can delay acceptance until the signer reaches a later time. After a watcher process restart, use an independently retained checkpoint to anchor both replays.

`Replica::view` supplies a revocation view for an enforcement adapter. The adapter supplies selectors and the tree start from verified identity and delegation state. The replica derives the live-tree flag by comparing the start with the signed time of its current heartbeat. Missing or equal tree times, a changed journal head, and loss of the heartbeat proof prevent that flag from being set. The enforcement point can consume the view using the shared freshness state and the action classification from the signed Registry.

The local journal requires explicit initialization. A missing revocation file, invalid record, partial final line, or exclusive lock conflict prevents startup. Entries remain restrictive indefinitely. A writer with a failed append stops acknowledging commits and signing heartbeats until recovery. The retained receipt head detects suffix removal. Pass an independently retained revocation head to the authority and replica to reject rollback through that sequence. The local listeners have separate connection limits and share one process that holds both keys. Qualifying deployed custody requires key-manager policies and evidence that the controller identity cannot sign with the freshness key. A durable, independently managed checkpoint store, separate deployment failure domains, distributed consensus, storage encryption, subscriber SVIDs, lifts, and stream reset remain integration work.

Use separate receipt and revocation keys. Receipt callers supply opaque identifiers and optional per-node, per-epoch HMACs. Never pass prompts, sensitive argument values, or credentials as identifiers. The local receipt envelope has its own versioned scope. Compatibility with SymBiote runtime receipts, Merkle checkpoints, delivery guarantees, and a replicated dispatch WAL require separate conformance tests.

### Local failure handling

- **Capture a revocation checkpoint**. Run `tatarusctl revocation-checkpoint --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY --freshness-key FRESHNESS_PUBLIC_KEY` on a trusted verifier after a kill. It emits the sequence and hash only after verifying the journal and a current signed heartbeat. Store that JSON independently of the journal. On restart pass it to both `serve` and `watch` using `--checkpoint FILE`. When refreshing a checkpoint, pass the previous trusted file to `revocation-checkpoint` and retain the new output separately. A checkpoint proves retention through its sequence. An older checkpoint leaves later entries outside that guarantee.
- **Missing or suspect journal**. Stop the authority, preserve the file and any receipts, and check the last acknowledged head against independently retained evidence. Initialization is for a new authority. Never recreate a missing journal for an existing cluster.
- **Incomplete final revocation line**. With the authority stopped, preserve a separate copy of the journal and use the most recent independently retained checkpoint. Run `tatarusctl repair-journal --journal JOURNAL --cluster CLUSTER --key REVOCATION_PUBLIC_KEY --checkpoint FILE`. It takes the writer lock, verifies every complete record and the retained head, and syncs removal of only a bounded, unterminated final line. It reports the verified tip and byte count. An invalid complete record or a missing checkpoint in the verified history stops repair. Restart with the same trusted checkpoint when the report shows a nonempty head. For the first append only, an independently recorded empty journal head is `{"sequence":0,"hash":null}`. If repair returns an empty head, start from the repaired initialized journal.
- **Stale sockets after termination**. Confirm the authority process is stopped, then remove `subscribe.sock`, `pull.sock`, and `operator.sock` from the dedicated run directory before restarting with the same journal and key.
- **Receipt verification failure**. Retain the original spool and expected head for investigation. The verifier checks signed records and continuity. With an independently retained head, it also checks completeness through that head.
- **Resume a receipt writer**. Preserve the last trusted head outside the spool. Pass it to `tatarusctl receipt-append --checkpoint FILE` when resuming. The writer requires the exact hash at that sequence and verifies the entire remaining chain while holding the write lock. It refuses to create a missing spool in this mode. For a reader that expects an exact tip, use `receipt-verify --expected-head FILE`.
- **Capacity**. The local reference caps the revocation journal at 10,000 entries (with Round 13 V22/V23 capacity isolation reserving `2,000` entries exclusively for manual operator kills, capping automated IdP entries at `1,000` per tenant, and supporting monotonic `SessionCutoff` bounds; see `tatarus-revocation-state` PR `#149`) and the spool at 100,000 receipts. The service bounds socket frames, I/O time, and concurrency. Each local pull has a one-second client deadline. Production rotation, retention, and backup policies remain part of the regional trust services.

## Upstream baseline

Pin agentgateway `v1.8.1` at commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`. The Linux amd64 smoke rig verifies the executable against the pinned release digest before launching it. It runs a loopback fixture and checks an allowed request and a missing-header CEL refusal. Its round-trip sample is local and includes the fixture. The 15% fork performance exit gate requires the production-shaped rig and matched upstream and fork runs. [Pinned source](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf) · [Release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1)

```bash
gh release download v1.8.1 --repo agentgateway/agentgateway \
  --pattern agentgateway-linux-amd64 --dir /tmp/tatarus-baseline
chmod u+x /tmp/tatarus-baseline/agentgateway-linux-amd64
python3 examples/upstream_baseline.py /tmp/tatarus-baseline/agentgateway-linux-amd64
```

The [Kubernetes baseline](../examples/upstream-cluster/) runs the same executable in
a disposable kind cluster with a control plane and two workers. It verifies the
packaged binary before launch and reads the running process's SHA-256 from its
node. The probe checks the permitted first-party read, the missing-header
refusal, the backend's request count and the client's inability to connect
directly to the backend. The workload namespace uses restricted admission and
allows only the client-to-gateway and gateway-to-backend connections.

```bash
gh release download v0.33.0 --repo kubernetes-sigs/kind \
  --pattern kind-linux-amd64 --dir /tmp/tatarus-baseline
chmod u+x /tmp/tatarus-baseline/kind-linux-amd64
bash examples/upstream-cluster/run.sh \
  /tmp/tatarus-baseline/kind-linux-amd64 \
  /tmp/tatarus-baseline/agentgateway-linux-amd64
```

The script uses a Docker host that supports kind, creates a fresh cluster with
its own kubeconfig, and emits a JSON report. The hosted job saves that report
with the run. The test exercises the shipped kind network policy controller
while healthy. Production CNI fault behavior, the fork's performance
comparison and deployed kill propagation require their own qualification.

The hosted baseline also runs OpenTelemetry Collector 0.166.0 from its
checksum-pinned release. Pass the Collector's Linux amd64 release archive
as the third argument to run this check locally. The gateway exports to
the collector over a namespace-restricted OTLP connection. The accepted
fixture read carries a W3C traceparent. The report records the gateway
server span beneath that parent and the gateway client span that the
backend received. The check also confirms that the synthetic request
header value stays out of the exported spans. The report retains IDs and
outcomes. The collector and its detailed diagnostic logs are disposable.

The hosted job also rehearses rollback on a test-only deployment. It verifies
the running `v1.8.0` binary and a successful read, then deploys `v1.8.1` with a
deliberate authorization regression on the synthetic route. A `403` triggers
rollback to the previous Deployment revision. The last probe verifies the
restored binary and backend count, so a canary request that reached the backend
would fail the rehearsal. To run this locally, pass the previous Linux amd64
release binary as the fourth argument. The report includes one request timing
per stage for diagnosis. Matched benchmarks on the eight-vCPU reference rig
are tracked separately. [Previous upstream release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.0)

| Classification | Pinned upstream evidence and TatarusGate work |
| --- | --- |
| Inherited | HTTP routing and external authorization and processing adapters. The source exposes MCP guardrail interfaces and MCP transport tests. [HTTP filters](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http) · [MCP](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp) |
| Configured | Use CEL `require` expressions for coarse restrictions. The source documents CEL `deny` evaluation failure behavior. Governed routes need explicit retry behavior, parsed model traffic, and opaque user telemetry. [Authorization](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/authorization.rs) · [Model routing](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/llm/model_router.rs) |
| Built here | The local signed authority, independent verifier, and receipt spool. The future proxy hooks will bind verified identity and route context, reset streams on matching kills, and relay the Engine's decisions. |

## Reference tool samples

The [fixtures](../tests/fixtures/contracts) were captured from synthetic input. SymBiote `0.2.0` ran from the GitHub-verified tag commit `5be645f2baef2f300ad983ce45992b2dd164b434` with hash-locked dependencies. Its native inventory and CycloneDX 1.7 projection each have a test-only DSSE signature. The projection attestation records a byte digest and subject format `other`, while the native inventory attestation also carries its normalized content digest. The fixture public key authenticates only these test samples. [SymBiote v0.2.0](https://github.com/aisecnomad/Nexus-Symbiote/tree/5be645f2baef2f300ad983ce45992b2dd164b434)

ShadowScan `0.1.4` ran from `cecf6775edf99b39a03ad60da7eb59be4fe35889` with hash-locked build and runtime dependencies. A clean directory produced exit 0. A malformed inventory produced exit 1 with stderr, a complete scan with an unmatched finding produced exit 2, and a triage scan with an unmatched finding produced exit 3 and `summary.complete: false`. Its stub generator emitted a Capability Card v2 and the CLI ingested it. The stub is discovery evidence for review. The future TatarusGate Registry owns approved inventory exports and signed findings intake. [ShadowScan source](https://github.com/aisecnomad/Nexus-ShadowScan/tree/cecf6775edf99b39a03ad60da7eb59be4fe35889)

## Release gates

| Phase | Work still needed |
| --- | --- |
| 0 | Submit the two generic hooks upstream (`RMP-010`), qualify the 8-vCPU `10k req/s` reference rig (`<= 15%` overhead), collect a rolling 30-day deployed kill p99, choose the HSM/KMS and run a live ceremony, clear remaining non-MPL `agentgateway` binary-distribution licence findings, and record the Phase 0 re-estimation. |
| 1 | Libraries for all 17 Phase 1 deliverables are merged on `main` (see [Phase 1](phase-1.md)); networked service binaries, live 3-AZ PostgreSQL/Valkey and SPIRE deployment, live Entra/Okta/STS runs, live node-compromise re-sign drill, and 3-AZ high-assurance cost measurements remain open. |
| 2 | Libraries for all 13 Phase 2 deliverables are merged on `main` (see [Phase 2](phase-2.md)); the reference-rig reading of Cedar latency against `<= 600 µs` (ADR 0028), live paired fork-vs-Envoy wire differential replay, live MCP pin-mutation drill, live 3-region kill propagation (`<= 5 s`), and 8-vCPU deterministic unit costs remain open. |
| 3a, Release 1a | `tatarus-approval` core and static taint are merged; own-origin Approval Verifier frontend & Token Service ticket binding, sandbox pods/shim/operation templates, behaviour detector, hourly control canary, runbooks & drills, regional restore/legal holds, and independent pentest/crypto review remain open. |
| 3b, Release 1b | `tatarus-inspection` deterministic zones, spotlighting, PII/secrets/injection scanners, risk router, and streaming hold-back are merged; GPU fast-path and deep-path auditor inference services, calibrated quality/latency bars, live taint watermark/leases, and hosted-tool handling remain open. |
| 4 | Implement boundary sidecars, cooperative middleware and hooks, persistent memory guards, native Vault, image inspection, and regional failover. |
| 5, Release 2 | Implement AgentBOM admission and discovery reconciliation, MNPI barriers and processing domains, audio and video, erasure, Admin Console, and the qualified FIPS build. |

Place the first production-shaped boundary on a first-party read-only route. Before opening write paths, verify default-deny agent egress, vault-only credential release, and applicable acceptance tests in the deployment.
