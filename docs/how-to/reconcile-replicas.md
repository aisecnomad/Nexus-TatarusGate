# Reconcile the Receipt WAL replicas

Use the same trusted replica membership, trust roots and writer grants as the deployment.
Give the audit workload a dedicated reader SVID. Both commands refuse a reader
that is also a writer, resolver or replica in the signed access document.
The synchronous writer needs a durable quorum. Reconciliation needs every
replica because an interrupted write can leave its only copy outside that quorum.

Both commands check the access version and signed payload digest on every
replica before fetching records. Each nonempty replica is checked again after
its final page, within the original deadline. A mismatch, a shrinking log
during the read or a digest at two positions on one replica stops the scan.
Copies of a digest on different replicas are verified separately. The scan
covers each replica through its own initial head, so concurrent appends are
left for the next scan.

## Run the packaged auditor

`tatarusctl reconcile-wal` performs the bounded scan and reconciliation
using the current clock. It does not retry backend operations or produce
the execution receipts it consumes. Run it as a dedicated audit account,
with reader access to every replica and a separately protected checkpoint
witness directory. The chart schedules this command only when
`reconciler.enabled` is set, and the first run stays a supervised one with
`--initialize`. The chart never gives the gateway access to that witness.

The strict JSON configuration has the following fields. Unknown fields,
duplicate JSON keys, missing inputs and changed signed membership fail.

| Field | Required value |
| --- | --- |
| `identity` | `certificate_chain`, `private_key`, `trust_bundle` file paths and the enrolled reader's `spiffe_id`. |
| `trust_roots`, `trust_roots_sha256` | Trusted root document path and its independently obtained SHA-256 digest, written as 64 lowercase hex characters with no prefix. |
| `access`, `deployment` | Signed WAL access document and the exact deployment it authorizes. |
| `replicas` | Array of `host`, `port` and `identity` objects containing every replica in the signed membership, exactly once. A quorum subset is insufficient. |
| `checkpoint_key` | Evaluation roots only. Dedicated ES256 PKCS#8 LedgerCheckpoint private key, with owner-only access and one filesystem link. |
| `checkpoint_pkcs11` | Hardware roots only. An object containing the trusted absolute `module` path, exact `token_label` and private `pin_file` path. |
| `witness_dir` | Pre-created owner-only directory, normally mode `0700`, retained independently of WAL data and scan output. Protect it from deletion, rollback and substitution. |
| `receipt_stream` | Protected JSON array of signed receipt events. The default limit is 16 MiB and 10,000 events. |
| `max_copies` | Count every copy on every replica. The default range is 1 to 10,000. Both [larger scan options](#plan-a-larger-complete-scan) allow up to 750,000 copies. |
| `require_free_copies` | Optional. Defaults to zero. Reserves this many copies from `max_copies` when checking the sum of the replica heads. A positive reservation requires the current full history to fit in the remaining budget. |
| `deadline_ms` | One network deadline for all replicas. The default range is 1 to 120,000 ms. Larger scans have separate ceilings below. |
| `test_environment_evaluation_custody` | Defaults to `false`. Only the [test-environment approval pilot](qualify-test-environment-1a.md) uses `true`. Use a separate witness directory and check the profile in the report. A production checkpoint cannot continue a test history. |

The configuration and trusted files must be owned by the audit account
and protected from group or other writes. Configure exactly one checkpoint
source. The auditor checks its public key against the active pinned ledger
roots and verifies the resulting signature before advancing the witness.

Before a planned workload, count its expected WAL records across all
replicas, including copies of the same record, and set
`require_free_copies` for a preflight scan. A scan with insufficient
headroom fails before reading record pages and leaves the output and
witness pin untouched. Use the regular audit configuration during the
workload. The preflight measures current headroom and does not hold it
against concurrent appends. The receipt stream, output size and scan
deadline have separate limits.

For hardware custody, provision a dedicated P-256 signing pair labelled
`tatarus.root.ledger_checkpoint` in a separate partition for the audit
identity. Verify hardware generation, non-exportability and the public
key independently. The vendor module must report a hardware slot and
hardware ECDSA signing. Install the reviewed module and configure finite
provider timeouts. The reader uses a read-only session. It cannot provision
keys through this interface or sign under any other root class. It refuses
a software slot and never falls back to a key file. A hardware-backed
checkpoint still requires independent review of the actual receipt stream,
membership, backend effects and witness history.

The receipt stream contains ordered events of the form
`{"kind":"register","value":NodeChain}` and
`{"kind":"receipt","value":SignedReceipt}`. `NodeChain` and
`SignedReceipt` denote their complete serialized objects, not strings.
Register a valid node chain before its signed receipts. The reader checks
a chain at the time it was issued and a receipt at the time it states. It
refuses either one when it is dated more than 60 seconds ahead of the
current clock. Obtain this stream from the actual receipt producer and
retain its collection record; a receipt fixture cannot close a deployment
finding.

The command reads the whole file before it verifies the first event. It
refuses the file as a whole if it is not one array in strict JSON within the
size, event, value and nesting limits. A duplicate member name, or nesting
more than 32 deep, inside one receipt is such a case. The error then says
that the stream was refused as a whole, and names no event.

Otherwise the command stops at an event that it refuses. The error names that
event by its position in the stream, counting from 1. For a receipt it adds
the node and the sequence number, and for a node chain the node, each where
the event states it in a valid form. These are read before any signature is
checked, so the error says that the event claims them. An event that is not
of the form above is named by its position alone. Besides the reason for the
refusal, the error shows nothing else of the record.

For the first scan only, establish the baseline under independent
supervision. Set `CONFIG` to that protected configuration and `OUT` to a
new absolute directory outside the witness directory. Its parent must
belong to the audit account or root, with group and other writes disabled.
Both commands keep that checked parent open throughout the scan and create
the new directory and its files relative to open directory descriptors.

```sh
tatarusctl reconcile-wal --config "$CONFIG" --output "$OUT" --initialize
```

An existing witness makes `--initialize` fail. For every later scan,
retrieve the latest checkpoint payload pin from the independently
retained witness and the corresponding signed checkpoint from the
previous scan's artifacts. Never derive the expected pin from the
checkpoint being checked. Pass the expected pin as 64 lowercase hex
characters with no prefix, the form the configuration uses as well.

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

The report defaults to a 16 MiB limit. An explicit capacity plan can set a larger
limit, subject to its remaining memory reservation. Before reconciling, the command checks
whether reused tickets, competing grants or receipt mismatches could
expand into more digest references than that limit permits. It budgets
each matching operation or token identifier as a possible receipt
mismatch. An over-budget scan stops before signing or advancing the
checkpoint. Investigate the repeated identifiers and retain the source
records for an independently reviewed scan.

Schedule scans with an operator-owned supervisor, serialize access to
the witness, alert on every nonzero exit and retain each generation in an
independent evidence store. Choose a cadence and capacity from the actual
log volume. Every scan reads the whole log. Larger histories require the
explicit [capacity plan](#plan-a-larger-complete-scan); growing storage still
requires growing verification work and a reviewed finite reservation.
Before you withdraw a writer's grant or retire a root, arrange the
reviewed archive and migration described below. There is no historical
clock override, automatic re-baseline or automatic repair of missing
records.

For RC-9, retain this report with the operation cohort from RC-5 and RC-7
and the controlled missing/altered-record cases. It is not itself a
`RC-9.capture` file and does not update acceptance. Use the
[observation procedure](qualify-release-1a.md) to bind independently
checked counts and record sets to the candidate and deployment.

## List the verified records

`tatarusctl export-wal` reads every replica and lists the records that
verify. Use it to collect observations for an independent reviewer who
must state which operation IDs, request digests and audiences the receipt
log holds. The command signs nothing. It takes no checkpoint key, no
witness and no receipt stream, so it also runs under trust roots that
declare hardware custody. It sends a replica nothing but reads, and it
retries nothing.

Run it as a dedicated account. Give that account an SVID that the signed
access document enrols as a reader and as nothing else. The strict JSON
configuration has the following fields. Unknown fields, duplicate JSON
keys, missing inputs and changed signed membership fail.

| Field | Required value |
| --- | --- |
| `identity` | `certificate_chain`, `private_key`, `trust_bundle` file paths and the enrolled reader's `spiffe_id`. |
| `trust_roots`, `trust_roots_sha256` | Trusted root document path and its independently obtained SHA-256 digest, written as 64 lowercase hex characters with no prefix. |
| `access`, `deployment` | Signed WAL access document and the exact deployment it authorizes. |
| `replicas` | Array of `host`, `port` and `identity` objects containing every replica in the signed membership, exactly once. A quorum subset is insufficient. |
| `state_dir` | Pre-created owner-only directory, mode `0700`, kept between runs and used by one run at a time. It holds the access-document version guard, so a later run refuses an older access document. Protect it from deletion, rollback and substitution. Do not share the auditor's witness directory. |
| `max_copies` | Count every copy on every replica. The default range is 1 to 10,000. Both [larger scan options](#plan-a-larger-complete-scan) allow up to 750,000 copies. |
| `require_free_copies` | Optional. Defaults to zero. Applies the same planned-copy headroom check as `reconcile-wal`. |
| `deadline_ms` | One network deadline for all replicas. The default range is 1 to 120,000 ms. Larger scans have separate ceilings below. |
| `test_environment_evaluation_custody` | Optional. Defaults to `false`. Only a reader of the [test-environment approval pilot](qualify-test-environment-1a.md) uses `true`. Roots that declare hardware custody refuse it. Give that deployment its own `state_dir` and check the `profile` of the listing. |

The configuration, the root document and the access document must be
owned by the reader's account and protected from group or other writes.
The private key must be accessible to its owner alone. No field and no
option names a verification time: the command uses the current clock.

Set `CONFIG` to that configuration and `OUT` to a new absolute directory
outside `state_dir`. Its parent must belong to the reader's account or root,
with group and other writes disabled.

```sh
tatarusctl export-wal --config "$CONFIG" --output "$OUT"
```

The command checks the pinned roots, the custody profile, the signed
access document, the configured membership, the deployment and version of
the access document, and the reader's identity and grant, in that order. It then reads every
replica over mutual TLS and verifies each copy as the auditor does. It
refuses when a replica does not answer. It refuses when a replica applies
another access document than the one given: the replica has not reloaded,
the reader's copy is old, or the replica serves another deployment. Every
head of a written listing therefore carries the version and the signed
payload digest of the access document the reader was given. Each of these
refusals leaves `OUT` uncreated. An access document accepted before the
refusal stays recorded in `state_dir`.

The command creates `OUT` with mode `0700` and writes one file,
`records.json`, with mode `0600`. The file is canonical JSON with these
members.

| Member | Content |
| --- | --- |
| `schema` | `tatarusgate/wal-export/v1`. |
| `at` | Time of the read in Unix milliseconds, from the reader's clock. The access document was in force at this time. A record dated more than 60 seconds after it does not verify. The certificate chain of a record is checked at the time the record states. |
| `deployment` | The configured deployment, which the signed access document names. |
| `trust_roots_sha256`, `custody` | The digest of the root document the reader pinned and the custody it declares, `hardware` or `evaluation`. An entry under `verified` verified under these roots and no others. Compare the digest with the one the ceremony recorded. |
| `profile` | `production` or `test-environment`: the custody profile the reader chose. Under `production`, a high-impact record signed for the test-environment profile is listed as unverified. Under `test-environment`, a high-impact record signed for the strict profile is. Other records carry no profile mark, so a clean listing does not show which profile their writer used. |
| `heads` | For each replica, its `last_position`, `dropped_bytes_at_open` and `conflicts_refused`, and the `access_version` and `access_digest` of the access document it applies. |
| `verified` | One entry for each distinct record that verified: `kind`, `digest`, `writer`, `replicas` and `statement`. |
| `unverified` | One entry for each record with a copy that did not verify, or that verified under a workload the access document does not grant to write it: `digest`, `kind`, `claimed_operation_id` where the copy names one, and `error`. |

In a `verified` entry, `kind` is `task_grant`, `dispatch_intent`,
`dispatch_outcome`, `mint_record`, `approval_use` or
`revocation_accepted`. Entries are ordered by kind in that order and then
by `digest`. `digest` is the SHA-256 of the record's signed envelope in
canonical form. `writer` names the `workload` the record verified under,
with the `pod_uid` its node certificate names or, where it names none,
the `key_id` of the signing key. `replicas` names the replicas whose copy
verified, in order of their SPIFFE IDs. `statement` is the signed statement
under its own member names. A member the statement does not carry is
absent. A dispatch intent gives `operation_id`, `request_digest` and
`target`. A mint record gives `audience`, and `operation_id` and
`request_digest` where the mint carries them.

A task grant is the exception. Its `grant` member holds clauses with
argument values and the issuer's signed proof, and the listing leaves it
in the log. The entry gives `operation_id`, `node`, `time` and
`grant_subject_digest`, the digest an intent cites as
`task_grant_digest`.

The listing holds no private key, no token and no grant content. A
`key_id` and a `jti` are identifiers. It does name workloads, pods, user
handles and approvers. A `request_digest` is a plain SHA-256 of the request
the gateway forwarded, and an `idempotency_key_digest` is one of the key.
Whoever has the listing can test a guess of a short value against them.
Retain the listing as audit evidence and protect it as you protect the log.
The reader's identity can fetch what the listing leaves out, the argument
values of task grants included. Where an auditor must not see those, hand
over the file and not the identity.

`backend_reference` is text that a backend chose, at most 256 printable
ASCII characters. Nothing in an `unverified` entry is trusted, and its
`error` is the reader's own short text. Treat every string in the file
as data. One digest can appear under both `verified` and `unverified`
when replicas hold copies of one record with different certificate
chains.

The command exits with zero when it wrote the file, every copy verified
and no replica reports dropped bytes or refused conflicts. When a copy
did not verify or a replica reports such damage, it still writes and
synchronizes `records.json`, then exits nonzero and names the file.
Inspect `unverified` and `heads`. Every refusal before the write exits
nonzero and leaves `OUT` uncreated. The command has no paging. A log of
more than `max_copies` copies is such a refusal, and so is a listing
larger than its planned output limit (16 MiB by default). The default
10,000-copy plan is exceeded at 3,334 distinct records on three identical
replicas. Choose an explicit larger finite plan before that boundary. Every
attempt uses a new output directory.
Retain the directory of an interrupted write and do not reuse it.

The listing does not show the following.

* It is not a history check. It cannot tell that a replica dropped or
  replaced records since an earlier read. `reconcile-wal` checks that
  against its signed checkpoint and independent witness.
* It does not show that a write reached its quorum. A write that was
  interrupted or refused can leave a record on fewer replicas than the write
  quorum, and the record is then listed like any other. Read `replicas`
  before you count a record as durable. More copies than the quorum do not
  show when each one arrived.
* A dispatch intent does not show that the call was sent. A mint record does
  not show that a caller received the token.
* It compares no record with another. Two different intents for one
  operation, or a mint for an operation without an intent, are listed and
  the command still exits with zero. `conflicts_refused` counts only what one
  replica refused. `reconcile-wal` reports both cases.
* It does not show that a record was written for `deployment`. No record
  names its deployment. A log carried over from another deployment under the
  same roots and writer identities is listed under this name.
* It reads no receipts and compares nothing with them.
* It does not show that a writer's key was still in force at `at`. The log
  outlives the certificates of its writers, so the reader checks each
  chain at the time its record states. A record that verifies today fails
  later if its writer's grant is withdrawn or the pinned roots no longer
  hold the root above its chain.
* It does not show that nothing else was ever written.
* The file is not signed. Take it from the account that ran the command,
  over a channel that protects it, or run the command again.
* It is not the signed [evidence pack](../compliance.md#evidence-pack).
  `tatarusctl evidence export` is a planned subcommand, and this command
  does not stand in for it.

The listing is collected evidence. It is not itself an observation file
and does not update acceptance. Use the
[observation procedure](qualify-release-1a.md) to bind independently
checked record sets to the candidate and deployment. The command's
source and tests are in
[`tatarusctl::export`](../../crates/tatarusctl/src/export.rs).

## Plan a larger complete scan

Both commands retain the default 10,000-copy and 120,000 ms limits when you
omit the two options below. The default also applies a 512 MiB reservation
for retained data. Choose at most one option for a larger scan.
The `require_free_copies` preflight applies in every mode.

- `large_scan_max_bytes` sets a total encoded byte limit from 1 to
  4,294,967,296. The deadline can reach 3,600,000 ms. Receipt stream, event
  and export bounds scale with the byte limit up to 256 MiB, 150,000 events
  and 384 MiB respectively. This option has no separate reservation for
  retained memory.
- `capacity_plan` adds explicit memory, receipt and output reservations.
  The reader also enforces the 4 GiB encoded byte limit. Both options cap
  the scan at 750,000 copies.

The following `capacity_plan` example supplies all four required fields.

```json
{
  "memory_bytes": 1073741824,
  "receipt_stream_bytes": 67108864,
  "receipt_events": 50000,
  "output_bytes": 67108864
}
```

With `capacity_plan`, set `max_copies` and `deadline_ms` separately for the
observed replica volumes and measured verification time. The deadline can
reach 1,800,000 ms. The hard limits are 4 GiB of accounted memory, 256 MiB
for the receipt stream, 1,000,000 receipt events and 256 MiB for the complete
output. `export-wal` accepts the same object but reads no receipt stream.
The following memory accounting applies to both the default and the explicit
`capacity_plan`.

The reader charges a fixed 16 MiB for bounded network-page, canonicalization
and verification work. Before fetching pages it charges every reported copy
512 bytes plus the actual byte length of its replica identity for holder and
deduplication indexes. It charges each distinct digest 16 times the largest
encoded copy observed, including a larger valid chain after a rejected copy.
This covers simultaneous envelope, canonical bytes, typed statement and join
representations conservatively. A record or page still cannot exceed its own
64 KiB or 1 MiB wire bound.

The receipt stream's opened file size is checked and charged 16 times before
reading or deserialization. Growth or shrinkage during that read is refused.
The JSON parser allows at most 1,024 nodes per configured event in aggregate.
The byte allowance also bounds this total to one node per 44 bytes, with
a minimum of 1,000,000 and a maximum of 6,000,000 for this second limit.
The event count is checked before building the ledger. The output's effective
limit is the smaller of `output_bytes` and the remaining reservation divided by
16. The existing reused-ticket, competing-grant and receipt-mismatch checks run
against that limit before materializing potentially quadratic report joins.
Component maxima are ceilings, not promises that every maximum fits together.
A scan that exhausts any reservation refuses the complete result; it never
omits a replica, drops an old operation or advances past incomplete evidence.

These are conservative allocation-accounting reservations, not measurements or
hard limits on process RSS. Provision additional headroom for the process,
allocator, TLS and operating system. A larger plan is an explicit capacity
choice. Measure the actual candidate and retain enough room for growth during
the campaign. Every run still re-verifies the entire frozen-head history,
checks the prior signed prefix, and applies the same global operation, ticket,
token and receipt joins. Full reports and listings keep their existing schemas.
There is no incremental suffix trust or automatic retention in this feature;
its work remains proportional to retained history. Eventually a growing history
needs a separate out-of-core or archival design.

## Embed the auditor

Save `(version, digest) = (access.version(), *access.digest())` from the
verified signed access document before accepting it for the deployment.
Build `tatarus_wal::UnionReader::new(replication, &roots, &grants, max_copies)`
with `.require_access_document(version, digest)` to enforce the same checks.
Add `.with_retained_byte_budget(bytes)` for the same conservative record/index
accounting that the CLI uses, and reserve receipt and output work separately.
Use an authenticated `MtlsTransport`, the current time of a trusted clock and
one absolute Tokio deadline. Size `max_copies` for the sum of log lengths, including
duplicates. Bound memory using the auditor's available memory and the maximum record
size. The reader refuses a copy larger than 64 KiB, the most a replica stores,
and a page containing more than 1 MiB of stored entries.
A scan retains distinct statements in memory until reconciliation completes. A reader
of the [test-environment approval pilot](qualify-test-environment-1a.md) adds
`.with_profile(WalProfile::for_deployment(&roots, true)?)`. Without it the records of
an approved annotation do not verify.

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
also verifies every writer certificate, at the time its record states,
and every grant against the current access document. The expiry of a
certificate does not change the result. A retired grant, or a root that a
new root document leaves out, makes an old record unverifiable even if
its bytes are unchanged. Plan an independently verified archive and
migration before the earliest withdrawal.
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
