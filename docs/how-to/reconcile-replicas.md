# Reconcile the Receipt WAL replicas

Use the same trusted replica membership, trust roots and writer grants as the deployment.
Give the audit workload a reader SVID. The synchronous writer still needs a durable
quorum. Reconciliation needs every replica because an interrupted write can leave its
only copy outside that quorum.

## Run the packaged auditor

`tatarusctl reconcile-wal` performs the bounded scan and reconciliation
using the current clock. It does not retry backend operations or produce
the execution receipts it consumes. Run it as a dedicated audit account,
with reader access to every replica and a separately protected checkpoint
witness directory. The chart does not schedule this command or give the
gateway access to that witness.

The strict JSON configuration has the following fields. Unknown fields,
duplicate JSON keys, missing inputs and changed signed membership fail.

| Field | Required value |
| --- | --- |
| `identity` | `certificate_chain`, `private_key`, `trust_bundle` file paths and the enrolled reader's `spiffe_id`. |
| `trust_roots`, `trust_roots_sha256` | Trusted root document path and its independently obtained `sha256:<64 lowercase hex>` digest. |
| `access`, `deployment` | Signed WAL access document and the exact deployment it authorizes. |
| `replicas` | Array of `host`, `port` and `identity` objects containing every replica in the signed membership, exactly once. A quorum subset is insufficient. |
| `checkpoint_key` | Dedicated ES256 PKCS#8 LedgerCheckpoint private key, with owner-only access and one filesystem link. It must match an active pinned root. |
| `witness_dir` | Pre-created owner-only directory, normally mode `0700`, retained independently of WAL data and scan output. Protect it from deletion, rollback and substitution. |
| `receipt_stream` | Protected JSON array of signed receipt events described below, at most 16 MiB and 10,000 events. |
| `max_copies` | Between 1 and 10,000, counting all replica copies, including duplicates. Exceeding the bound fails the scan. |
| `deadline_ms` | One network scan deadline between 1 and 120,000 ms. Missing replicas cannot be silently omitted. |
| `test_environment_evaluation_custody` | Defaults to `false`. Only the [test-environment approval pilot](qualify-test-environment-1a.md) uses `true`. Use a separate witness directory and check the profile in the report. A production checkpoint cannot continue a test history. |

The configuration and trusted files must be owned by the audit account
and protected from group or other writes. The file-backed signing key is
**evaluation custody**: this command refuses trust roots that declare
hardware custody. Use an independently reviewed key-manager integration
through the library API below when that custody is required. The command
cannot turn a key file into an HSM-backed signer.

The receipt stream contains ordered events of the form
`{"kind":"register","value":NodeChain}` and
`{"kind":"receipt","value":SignedReceipt}`. `NodeChain` and
`SignedReceipt` denote their complete serialized objects, not strings.
Register a valid node chain before its signed receipts. The reader checks
signatures and certificate validity at the current time. Obtain this
stream from the actual receipt producer and retain its collection record;
a receipt fixture cannot close a deployment finding.

For the first scan only, establish the baseline under independent
supervision. Set `CONFIG` to that protected configuration and `OUT` to a
new absolute directory outside the witness directory.

```sh
tatarusctl reconcile-wal --config "$CONFIG" --output "$OUT" --initialize
```

An existing witness makes `--initialize` fail. For every later scan,
retrieve the latest checkpoint payload pin from the independently
retained witness and the corresponding signed checkpoint from the
previous scan's artifacts. Never derive the expected pin from the
checkpoint being checked. Pass the expected pin as 64 lowercase hex
characters, without the `sha256:` prefix used inside the configuration.

```sh
tatarusctl reconcile-wal --config "$CONFIG" --output "$OUT" \
  --previous-checkpoint "$PREVIOUS/checkpoint.json" \
  --expected-checkpoint "$EXPECTED_CHECKPOINT_SHA256"
```

The command verifies prior history before accepting the new scan. It
holds an exclusive witness lock and compares the current pin again before
advancing it. `report.json` and, when all copies verified,
`checkpoint.json` are synchronized before the witness changes. Every
attempt uses a new output directory; retain incomplete generations after
an interrupted write. The witness keeps its current pin and access-document
version guard. It is a filesystem coordination mechanism, not a
distributed consensus store.

Inspect `clean`, `health_clean`, `heads`, `findings`, `alerts` and
`unverified` in the report. Missing records, receipt mismatches, dropped
WAL bytes and conflicts cause a nonzero exit. Rejected copies prevent a
checkpoint from being signed or advanced. A cryptographically verified
WAL prefix **can** advance the checkpoint while reconciliation findings
remain unresolved: a signed checkpoint attests the observed history, not
a clean business outcome. Preserve the report and investigate every
finding even when `checkpoint.json` exists.

Schedule scans with an operator-owned supervisor, serialize access to
the witness, alert on every nonzero exit and retain each generation in an
independent evidence store. Choose a cadence and capacity from the actual
log volume. Before certificate expiry or grant withdrawal, arrange the
reviewed archive and migration described below. There is no historical
clock override, automatic re-baseline or automatic repair of missing
records.

For RC-9, retain this report with the operation cohort from RC-5 and RC-7
and the controlled missing/altered-record cases. It is not itself a
`RC-9.capture` file and does not update acceptance. Use the
[observation procedure](qualify-release-1a.md) to bind independently
checked counts and record sets to the candidate and deployment.

## Embed the auditor

Build `tatarus_wal::UnionReader::new(replication, &roots, &grants, max_copies)`.
Use an authenticated `MtlsTransport`, a trusted certificate verification time and
one absolute Tokio deadline. Size `max_copies` for the sum of log lengths, including
duplicates. Bound memory using the auditor's available memory and the maximum record
size. A scan retains distinct statements in memory until reconciliation completes.

## Read and check continuity

1. For the first scan only, call `read(&transport, as_of, deadline).await`. Establish
   the initial baseline under independent supervision. No scan can detect records
   that a replica never disclosed.
2. For later scans, load the signed envelope with the bounded strict JSON parser and
   retrieve the latest payload digest independently from the deployment's trusted,
   monotonic checkpoint store. Call
   `ReplicaCheckpoint::verify(&envelope, pinned_digest, &roots, as_of)`, then
   `read_after(&transport, as_of, deadline, &checkpoint).await`. Never derive
   the expected pin from the retrieved envelope. During key rotation, re-sign the
   verified scan before the old LedgerCheckpoint root expires.
3. Treat `UnionError::History` as a rollback or changed record on the named replica.
   Investigate `UnionError::Checkpoint` for changes to membership, authority,
   signature or the retained digest. Keep the last accepted checkpoint and
   investigate before resuming. Do not fall back to first-scan mode.
4. Inspect `heads()` for dropped bytes and changes in refusal counters. Each scan
   rechecks the full history through each replica's own initial head, including
   the ordering, signatures and certificate chains of duplicate copies. Later
   appends enter the next scan.

Re-signing the checkpoint preserves the prefix commitment. The next scan
also verifies every writer certificate and grant at the new verification
time. An expired certificate or retired grant can make an old record
unverifiable even if its bytes are unchanged. Plan an independently
verified archive and migration before the earliest expiry or withdrawal.
Retain the last accepted checkpoint and investigate any regression. Never
backdate a scan or replace an established baseline to clear an alert.

## Reconcile and retain evidence

Call `tatarus_audit_ledger::reconcile_replica_union(&ledger, &union, now)`.
Keep findings and inspect `unverified()` separately. A rejected copy raises an
alert even when a valid copy exists. Only the dispatching pod, or the exact signing
key for an unbound workload, can supply an execution receipt. Its backend, tool
and pin must match the intent. A high-impact receipt must include its outcome.
Use `records().revocations` for the separate
revocation audit. Verify resource effects independently against the backend.

After reviewing the report, call `union.sign_checkpoint(&signer)` with a
`RootSigner` for `RootKeyClass::LedgerCheckpoint`. Scans with rejected evidence
cannot be signed. Preserve the envelope, report and heads together before
advancing the independent pin to `sha256(&envelope.payload)`. Compare and swap
against the prior pin so a slow or interrupted scan cannot overwrite a newer
one. On loss of the race or storage failure, reload the latest accepted pin and
retry the complete scan. Preserve both generations until the update is durable.

Reads never write to the replicas. A checkpoint commits to observed records,
including unresolved operations. Treat missing outcomes as unknown and follow
the resource's status or resolution procedure before retrying the action.

Run `cargo test --locked -p tatarus-wal replica_union` for the loopback mTLS
rehearsal and `cargo test --locked -p tatarus-audit-ledger --test reconciliation`
for the signed receipt checks. The packaged command's source and tests are
in [`tatarusctl::reconcile`](../../crates/tatarusctl/src/reconcile.rs).
Deployment scheduling, receipt production and independent checkpoint
storage remain operator responsibilities.
