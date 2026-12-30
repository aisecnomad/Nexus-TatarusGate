# Phase 0 foundations

The recorded SHA-256 of the supplied architecture DOCX is `d1846721f95535d073fc665f77f13238836d857f804728e8c15fb5a8859bcb86`.
Acceptance checks that depend on its [missing companion tabs](spec/open-questions.md)
remain open.

Phase 0 covers capability 8 (signed receipts, OpenTelemetry and W3C Trace Context) and capability 11 (Envoy/agentgateway). See [upstream control inventory](upstream-control-inventory.md) for what the pinned gateway supplies vs. what TatarusGate builds. [License: MIT](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7383240070).

## Run the local drill

Install Rust with rustup and Python 3.11 or newer. The checkout pins Rust 1.100.0, matching agentgateway v1.8.1.

```bash
cargo build --locked -p tatarusctl
python3 examples/local_drill.py
cargo test --locked --workspace --all-targets
python3 tests/check_contracts.py
```

The Unix-socket drill uses disposable keys. Two watchers observe the first
kill. One watcher then stays up through push-only service, authority loss,
rollback and pull-only recovery. This local timing starts at CLI submission.
Contract replay uses OpenSSL 3.

### Measure durable commit to denial

```bash
cargo build --locked -p tatarusctl
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./revocation-drill.jsonl
```

For a repeatable run, pin the executable digest from independently verified build output. Both commands use a dedicated history. Run replay on a closed copy after stopping the collector.

```bash
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./candidate.jsonl \
  --binary-sha256 "$REVIEWED_CTL_SHA256"
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./candidate.jsonl \
  --binary-sha256 "$REVIEWED_CTL_SHA256" --check-window
```

With mTLS, include `--tls-fixture PATH` and `--fixture-sha256 DIGEST` alongside the CLI pin. Collection hashes and executes private snapshots. Replay reads recorded digests without opening either program. Legacy files remain readable without pins for diagnostics. Supply both applicable pins to verify the expected artifacts. A mismatch or inconsistency stops the check. After a binary change, retain old history and start fresh. Digests describe a local run — they cannot authenticate the collector, clock, or exported history.

The drill runs once a minute until stopped. Each round launches a disposable authority and watchers, waits for initial gate observations, then revokes a test transaction. Use `--rounds 3 --interval 0` with a separate file for a short run. A bounded run fails if any watcher lacks a verified denial.

The latency drill uses the host's monotonic clock from journal sync to
each watcher's first denial of the head matched to the signed acknowledgement.
`rolling.meets_local_target` can pass after one round. It requires every
sampled watcher to deny and nearest-rank p99 across watcher observations
to be below one second.

For `sustained.meets_sustained_local_target` those conditions must hold with
exactly one round per closed UTC minute over 30 days (43,200 minutes).
Check `missing_minutes`, `extra_rounds` and `outcomes` on failure. A burst
cannot replace a missed minute.

To check a snapshot without starting processes, use the original watcher count and transport option.

```bash
python3 -B examples/revocation_latency.py --gateways 4 --evidence ./revocation-drill.jsonl --check-window
```

The checker returns zero only for a passing sustained window. It refuses an active writer, unprotected files, or inconsistent history. Resume with the same command and history to retain failures. Preserve a torn log and recover an intact copy from a trusted snapshot. Missing minutes remain gaps. This check cannot authenticate an exported measurement.

This drill measures a single host's reference revocation gate. The deployed acceptance run needs actual gateway dispatch paths, cluster membership, authenticated time, stream reset, mint refusal, and regional propagation.

Freshness ladder and revocation view: `tatarus-revocation`. Journal, replica, receipt spool: `tatarus-revocation-state`. Operator CLI: `tatarusctl`. The journal uses `tatarus-crypto` and `tatarus-canon`.

`tatarus-revocation-api` serves `POST /v1/revocations/pull` and `POST /v1/revocations/stream` over TLS 1.3 with SPIFFE peer authentication. The service checks the signed reader allowlist before parsing the request. Each pull page returns up to 64 signed records. Only the final page carries the challenge-bound freshness heartbeat. Streams resume by sequence and hash as RFC 7464 JSON. Network tests verify reader authorization, cursor refusal, live signed kill, and subscription shutdown.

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
| Degradation ladder | The shared `tatarus-revocation` crate classifies gateway freshness. From 5 seconds, only read-only calls and additive internal writes on already live trees can pass. From 15 minutes, only read-only calls on live trees can pass. The Release 1a enforcement path is stricter and refuses every write from 5 seconds ([D16](kernel/deviations.md)). Unverified state blocks requests, and known kills take precedence throughout. | Time-controlled tests at 2.5 seconds, 5 seconds, 30 seconds, and 15 minutes, and verified heartbeat binding for tree liveness |
| Local receipt spool | Per-node Ed25519 signatures and SHA-256 chain over canonical JSON, synchronized local appends, optional argument HMAC, and streaming verification against an externally retained head. Writers can require the retained checkpoint on reopen. | Bad signature, suffix loss, torn tail, wrong node, and writer rejection of shorter and divergent histories |
| Receipt spool to the Audit Ledger | `tatarus-receipt-spool`: receipts in the ledger's chain format (`OBS-037..039`), signed with the enrolled audit key, sealed with AES-256-GCM on the node's disk by a writer thread that the request path does not wait for, checkpointed every 10 seconds, and shipped in order to the ledger by a shipper thread that deletes what the ledger holds; alerts at 70%, 90% and full; a full spool refuses high-impact calls; a graceful shutdown flushes before the stream closes. No binary calls it yet (known limit RS1). | Against an in-process Audit Ledger: 1,000 receipts through an outage, restart, crash with a torn tail, cut-off delivery, refused entry, fill levels, late marks, a copy under another key, a new audit key, a backlog of an old key |
| Reference evidence | Checksum-pinned agentgateway loopback rig, signed SymBiote inventories, and actual ShadowScan output samples. | Upstream baseline and CI fixture replay |
| Build checks | Pinned Rust toolchain, workspace lockfile, dependency checks through cargo-deny, formatting, strict Clippy, tests, documentation, and both local drills. | Verified CI |

### Local trust boundary

The reference service uses private Unix sockets under a single-account directory. The CLI's `watch` evaluates the revocation gate for a synthetic transaction — passing grants no downstream permission.

Keep keys, journals, spools and checkpoints in operator-controlled
directories. The CLI requires regular files owned by the running account
and refuses group or other write access. Signing keys must be private.
Signing keys and writable journals must each have one filesystem link.

Use the same release of the authority and CLI. The entry key signs records
and kill acknowledgements. A separate freshness key signs heartbeats.
Watchers and checkpoint capture pin both public keys.

When upgrading, generate a freshness keypair and retain the existing entry key, journal, and checkpoint.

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

- **Capture a checkpoint**. Run `tatarusctl revocation-checkpoint --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY --freshness-key FRESHNESS_PUBLIC_KEY` on a trusted verifier. Supply the previous trusted head with `--checkpoint FILE` when refreshing. Store the verified output independently and pass it to both `serve` and `watch` on restart. A checkpoint protects only through its own sequence.
- **Missing or suspect journal**. Stop the authority, preserve the file and receipts, check the last acknowledged head against independently retained evidence. Never recreate a journal for an existing cluster.
- **Incomplete final line**. Stop the authority, preserve a copy and use the latest independently retained checkpoint. Run `tatarusctl repair-journal --journal JOURNAL --cluster CLUSTER --key REVOCATION_PUBLIC_KEY --checkpoint FILE`. It locks the journal, verifies every complete record and the checkpoint, and removes only a bounded unterminated tail. For a torn first append, use the independently recorded empty head `{"sequence":0,"hash":null}`. Restart with the trusted checkpoint for a nonempty head, or the repaired initialized journal for an empty one.
- **Stale sockets**. Confirm the authority is stopped, then remove `subscribe.sock`, `pull.sock`, and `operator.sock` before restarting.
- **Receipt verification failure**. Retain the original spool and expected head. The verifier checks signatures and continuity. Checking completeness requires an independently retained head.
- **Resume a receipt writer**. Pass the last trusted head to `tatarusctl receipt-append --checkpoint FILE`. The writer checks the checkpoint and remaining chain under the write lock and refuses to create a missing spool. For an exact tip, use `receipt-verify --expected-head FILE`.
- **Capacity**. Journal: 63,200 entries (V22/V23 keeps the automated lifetime pool at 8,000, reserves the remaining 55,200 from automated writes for operator kills with 2,000 held against `reason_code == "drill"` writes under the default policy, and caps IdP entries at 1,000/tenant); records are not reclaimed. Spool: 100,000 receipts. Service bounds socket frames, I/O time, and concurrency.

## Upstream baseline

Pin agentgateway `v1.8.1` at `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`. The smoke rig verifies the executable digest, runs a loopback fixture, and checks an allowed request and a CEL refusal. The local timing includes the fixture. The 15% overhead gate requires matched upstream and fork runs on the reference rig. [Source](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf) · [Release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1)

```bash
gh release download v1.8.1 --repo agentgateway/agentgateway \
  --pattern agentgateway-linux-amd64 --dir /tmp/tatarus-baseline
chmod u+x /tmp/tatarus-baseline/agentgateway-linux-amd64
python3 examples/upstream_baseline.py /tmp/tatarus-baseline/agentgateway-linux-amd64
```

The [Kubernetes baseline](../examples/upstream-cluster/) runs the same executable in a disposable kind cluster (control plane + two workers). Verifies the binary digest, checks permitted reads, missing-header refusal, backend request count, and direct-connect refusal. Workload namespace uses restricted admission and allows only client→gateway and gateway→backend.

```bash
gh release download v0.33.0 --repo kubernetes-sigs/kind \
  --pattern kind-linux-amd64 --dir /tmp/tatarus-baseline
chmod u+x /tmp/tatarus-baseline/kind-linux-amd64
bash examples/upstream-cluster/run.sh \
  /tmp/tatarus-baseline/kind-linux-amd64 \
  /tmp/tatarus-baseline/agentgateway-linux-amd64
```

The script creates a fresh kind cluster and emits a JSON report. To include the hosted checks below, pass the Collector Linux amd64 archive as argument 3 and the previous Linux amd64 gateway binary as argument 4. Production CNI fault behaviour and deployed kill propagation require separate qualification.

The hosted baseline also runs OpenTelemetry Collector 0.166.0 (checksum-pinned). The gateway exports over a namespace-restricted OTLP connection. The check confirms W3C traceparent propagation and that the synthetic request header value stays out of exported spans.

The hosted job rehearses rollback: deploys `v1.8.1` with a deliberate regression, confirms the `403`, rolls back to `v1.8.0`, and checks the restored executable digest and backend request count. [Previous release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.0)

| Classification | Pinned upstream evidence and TatarusGate work |
| --- | --- |
| Inherited | HTTP routing and external authorization and processing adapters. The source exposes MCP guardrail interfaces and MCP transport tests. [HTTP filters](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http) · [MCP](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/mcp) |
| Configured | Use CEL `require` expressions for coarse restrictions. The source documents CEL `deny` evaluation failure behavior. Governed routes need explicit retry behavior, parsed model traffic, and opaque user telemetry. [Authorization](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/http/authorization.rs) · [Model routing](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/crates/agentgateway/src/llm/model_router.rs) |
| Built here | The local signed authority, independent verifier, and receipt spool. The future proxy hooks will bind verified identity and route context, reset streams on matching kills, and relay the Engine's decisions. |

## Reference tool samples

[Fixtures](../tests/fixtures/contracts) captured from synthetic input. SymBiote `0.2.0` (`5be645f2`) with hash-locked deps — native inventory and CycloneDX 1.7 projection, each with a test-only DSSE signature. [SymBiote v0.2.0](https://github.com/aisecnomad/Nexus-Symbiote/tree/5be645f2baef2f300ad983ce45992b2dd164b434)

ShadowScan `0.1.4` (`cecf6775`) with hash-locked deps — exit 0 (clean), exit 1 (malformed inventory), exit 2 (unmatched finding), exit 3 (incomplete scan). The CLI ingested the Capability Card v2 stub as a discovery sample only. It carries no Registry approval. [ShadowScan source](https://github.com/aisecnomad/Nexus-ShadowScan/tree/cecf6775edf99b39a03ad60da7eb59be4fe35889)

## Release gates

The phase inventory below records the original roadmap scope. See the
[Release 1a contract](release-contract.md) for the later decision on the
qualified path and [kernel status](kernel/status.md) for subsequent work.

| Phase | Work still needed |
| --- | --- |
| 0 | Submit the two generic hooks upstream (`RMP-010`), qualify the 8-vCPU `10k req/s` reference rig (`<= 15%` overhead), collect a rolling 30-day deployed kill p99, choose the HSM/KMS and run a live ceremony, clear remaining non-MPL `agentgateway` binary-distribution licence findings, and record the Phase 0 re-estimation. |
| 1 | Libraries for all 17 Phase 1 deliverables are merged on `main` (see [Phase 1](phase-1.md)); networked service binaries, live 3-AZ PostgreSQL/Valkey and SPIRE deployment, live Entra/Okta/STS runs, live node-compromise re-sign drill, and 3-AZ high-assurance cost measurements remain open. |
| 2 | The 13 [Phase 2](phase-2.md) deliverables, including the fork decision, are merged. The reference-rig reading of Cedar latency against `<= 600 µs` (ADR 0028), live paired fork-vs-Envoy wire differential replay, live MCP pin-mutation drill, live 3-region kill propagation (`<= 5 s`), and 8-vCPU deterministic unit costs remain open. |
| 3a, Release 1a | `tatarus-approval` core and static taint are merged; own-origin Approval Verifier frontend & Token Service ticket binding, sandbox pods/shim/operation templates, behaviour detector, hourly control canary, runbooks & drills, regional restore/legal holds, and independent pentest/crypto review remain open. |
| 3b, Release 1b | `tatarus-inspection` deterministic zones, spotlighting, PII/secrets/injection scanners, risk router, and streaming hold-back are merged; GPU fast-path and deep-path auditor inference services, calibrated quality/latency bars, live taint watermark/leases, and hosted-tool handling remain open. |
| 4 | Implement boundary sidecars, cooperative middleware and hooks, persistent memory guards, native Vault, image inspection, and regional failover. |
| 5, Release 2 | Implement AgentBOM admission and discovery reconciliation, MNPI barriers and processing domains, audio and video, erasure, Admin Console, and the qualified FIPS build. |

Start with a first-party read-only route. Before opening writes, verify default-deny agent egress, vault-only credential release and the applicable acceptance tests in the target deployment.
