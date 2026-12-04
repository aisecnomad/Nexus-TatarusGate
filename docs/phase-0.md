# Phase 0 foundations

This implementation is based on the supplied *TatarusGate — AI Agent Gateway Architecture Specification*. Its SHA-256 is `d1846721f95535d073fc665f77f13238836d857f804728e8c15fb5a8859bcb86`. The specification describes three qualified releases over seven phases. This checkout provides evidence for part of Phase 0.

The maintainer selected MIT for TatarusGate. The supplied DOCX references separate Control matrix, Configuration reference, and Fork decision record tabs. The attachment contains the architecture narrative and six diagrams. Release acceptance criteria that depend on those tabs need the companion material. [License decision](https://github.com/aisecnomad/Nexus-TatarusGate/issues/1#issuecomment-7383240070)

## Run the local drill

Install Rust with rustup and Python 3.11 or newer. The checkout pins Rust 1.100.0, matching agentgateway v1.8.1.

```bash
cargo build --locked
python3 examples/local_drill.py
cargo test --locked --all-targets
python3 tests/check_contracts.py
```

The drill generates disposable keys and launches a private Unix-socket authority. It verifies that independent subscribers see a kill and that a live subscriber rejects rollback during reconnect. The contract replay uses OpenSSL 3 for the published test fixtures.

## Implemented controls and evidence

| Control | Implementation | Verification |
| --- | --- | --- |
| Signed kill journal | Tenant-scoped entries, sequence and predecessor digest, RFC 8785 canonical JSON, and Ed25519 signatures. The authority signs a request-bound acknowledgment after local sync. Repeated submission of the same selector returns its original commit with a fresh acknowledgment. An independently retained checkpoint detects a restored prefix or a rewritten entry at the checkpoint position. | Rust regression tests and the two-subscriber local drill |
| Revocation distribution | A local push subscriber replays entries from a sequence and hash and receives a signed, head-bound heartbeat every second. The replica validates the pinned key, cluster, sequence, predecessor, and time before admitting the revocation gate. A reconnect preserves known kills and requires a fresh heartbeat from the same history. | Wrong key and cluster, corrupted entry, skipped sequence, replayed heartbeat, clock skew, and live reconnect to a rolled-back authority |
| Degradation ladder | Unverified state blocks requests. From 5 seconds, only read-only calls and additive internal writes on already live trees can pass. From 15 minutes, only read-only calls on live trees can pass. Known kills take precedence throughout. | Time-controlled tests at 2.5 seconds, 5 seconds, 30 seconds, and 15 minutes |
| Local receipt spool | Per-node Ed25519 signatures and SHA-256 chain over canonical JSON, synchronized local appends, optional argument HMAC, and streaming verification against an externally retained head. Writers can require the retained checkpoint on reopen. | Bad signature, suffix loss, torn tail, wrong node, and writer rejection of shorter and divergent histories |
| Reference evidence | Checksum-pinned agentgateway loopback rig, signed SymBiote inventories, and actual ShadowScan output samples. | Upstream baseline and CI fixture replay |
| Build checks | Pinned Rust toolchain, lockfile, read-only GitHub workflow, dependency license declarations, RustSec audit, format, strict Clippy, tests, and local smoke drill. | Phase 0 workflow |

### Local trust boundary

The reference service uses private Unix sockets under a directory accessible to one OS account. That account controls both the subscribers and the operator socket. The CLI's watch command evaluates the revocation gate for a synthetic transaction. Passing the gate grants no downstream permission. A future enforcement point must supply tenant, selectors, tree liveness, and operation class from authenticated context.

Keep keys, journals, and checkpoints in directories controlled by the operator. The final path component must be a regular file. Symlinks and special files, including FIFOs, are refused. Signing keys and writable journals must have a single filesystem link. Use separate physical files for backups and verifier inputs.

Use the same release of the authority and CLI for the signed operator protocol.

```bash
tatarusctl kill --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY \
  --tenant TENANT --kind transaction --value TRANSACTION_ID \
  --owner OPERATOR_ID --reason-code REASON_CODE
```

An authority checks the requested cluster and its public key before changing the journal. The client requires a signed acknowledgment that binds its fresh 32-byte challenge, the exact request, and the original commit. It also verifies the commit signature before printing the record. If a reply is lost, retry with the same selector. The authority keeps the original record, including its owner and reason, and signs a new acknowledgment for the retry.

On disconnect, timeout, or an invalid frame, `watch` withdraws the high-impact clearance and retries once per second. Its resume request carries the last verified sequence in `after` and the digest in `after_hash`. The authority rejects an unknown sequence or a mismatched digest. The replica retains known kills and its last signed timestamp across retries. It accepts fresh state only from a later valid heartbeat over the verified head. After a watcher process restart, use an independently retained checkpoint to anchor replay.

The local journal requires explicit initialization. A missing revocation file, invalid record, partial final line, or exclusive lock conflict prevents startup. Entries remain restrictive indefinitely. A writer with a failed append stops acknowledging commits and signing heartbeats until recovery. The retained receipt head detects suffix removal. Pass an independently retained revocation head to the authority and replica to reject rollback through that sequence. Production still needs a durable, independently managed checkpoint store and retention policy. Local sync provides single-host durability. Distributed consensus, storage encryption, key custody, subscriber SVIDs, independent pull transport, lifts, and stream reset remain Phase 0 and Phase 1 integration work.

Use separate receipt and revocation keys. Receipt callers supply opaque identifiers and optional per-node, per-epoch HMACs. Never pass prompts, sensitive argument values, or credentials as identifiers. The local receipt envelope has its own versioned scope. Compatibility with SymBiote runtime receipts, Merkle checkpoints, delivery guarantees, and a replicated dispatch WAL require separate conformance tests.

### Local failure handling

- **Capture a revocation checkpoint**. Run `tatarusctl revocation-checkpoint --dir RUN_DIR --cluster CLUSTER --key REVOCATION_PUBLIC_KEY` on a trusted verifier after a kill. It emits the sequence and hash only after verifying the journal and a current signed heartbeat. Store that JSON independently of the journal. On restart pass it to both `serve` and `watch` using `--checkpoint FILE`. When refreshing a checkpoint, pass the previous trusted file to `revocation-checkpoint` and retain the new output separately. A checkpoint proves retention through its sequence. An older checkpoint leaves later entries outside that guarantee.
- **Missing or suspect journal**. Stop the authority, preserve the file and any receipts, and check the last acknowledged head against independently retained evidence. Initialization is for a new authority. Never recreate a missing journal for an existing cluster.
- **Stale sockets after termination**. Confirm the authority process is stopped, then remove its two stale socket files from the dedicated run directory before restarting with the same journal and key.
- **Receipt verification failure**. Retain the original spool and expected head for investigation. The verifier checks signed records and continuity. With an independently retained head, it also checks completeness through that head.
- **Resume a receipt writer**. Preserve the last trusted head outside the spool. Pass it to `tatarusctl receipt-append --checkpoint FILE` when resuming. The writer requires the exact hash at that sequence and verifies the entire remaining chain while holding the write lock. It refuses to create a missing spool in this mode. For a reader that expects an exact tip, use `receipt-verify --expected-head FILE`.
- **Capacity**. The local reference caps the revocation journal at 10,000 entries and the spool at 100,000 receipts. The service bounds socket frames, I/O time, and concurrency. Production rotation, retention, and backup policies remain part of the regional trust services.

## Upstream baseline

Pin agentgateway `v1.8.1` at commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`. The Linux amd64 smoke rig verifies the executable against the pinned release digest before launching it. It runs a loopback fixture and checks an allowed request and a missing-header CEL refusal. Its round-trip sample is local and includes the fixture. The 15% fork performance exit gate requires the production-shaped rig and matched upstream and fork runs. [Pinned source](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf) · [Release](https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1)

```bash
gh release download v1.8.1 --repo agentgateway/agentgateway \
  --pattern agentgateway-linux-amd64 --dir /tmp/tatarus-baseline
chmod u+x /tmp/tatarus-baseline/agentgateway-linux-amd64
python3 examples/upstream_baseline.py /tmp/tatarus-baseline/agentgateway-linux-amd64
```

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
| 0 | Qualify proxy hooks and reference deployment, prove performance and periodic kill percentiles, implement tracing and release provenance with independent builders, choose and rehearse key custody, complete adapter fixture replay, and qualify the delegation token profile. |
| 1 | Add SPIFFE and OIDC identity, single-audience, key-bound RFC 8693 delegation with ≤60 s tokens, session termination, authoritative transaction state, and a replicated receipt WAL. |
| 2 | Implement the Cedar floor and team policies, restrict-only OPA, signed Registry grants and pin validation, Envoy integration, and vault adapters. |
| 3a, Release 1a | Implement exact-request WebAuthn approval, static taint, sandbox operations, recovery, runbook drills, and independent reviews. |
| 3b, Release 1b | Implement text data zones, spotlighting, fast and deep inspection, live taint, and streaming holdback. Calibrate quality, routing, and latency on the reference hardware. |
| 4 | Implement boundary sidecars, cooperative middleware and hooks, persistent memory guards, native Vault, and image inspection. |
| 5, Release 2 | Implement AgentBOM admission and discovery reconciliation, MNPI controls, processing domains, audio and video, erasure, and the qualified FIPS build. |

Place the first production-shaped boundary on a first-party read-only route. Before opening write paths, verify default-deny agent egress, vault-only credential release, and applicable acceptance tests in the deployment.
