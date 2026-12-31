# Run the durable receipt receiver

The shipped `tatarus-extproc-server` binary has a separate `audit-ledger` process
mode. It implements the processor spool's `/v1/receipt-ledger` protocol over a
Unix socket. It uses the encrypted `DurableAuditLedger`, not an acknowledgement
stub. Every acknowledged receipt or checkpoint has reached the journal and its
independently protected commit head. A missing reply is recovered by querying
the durable position; a batch may have committed a prefix before a later entry
is refused. Retrying a stale previous position cannot append duplicates.

This provides a receiver and original signed receipt export. It does not close
RC-9, qualify a cluster, provide distributed consensus, or establish storage
durability on a particular filesystem. Run one fenced writer. Preserve historical
trust roots, the full historical stream roster, the sealing key and both volumes.

## Inputs and custody

Run the receiver as a dedicated ordinary UID, distinct from the processor. The
chart uses processor UID 10011, OPA UID 10018 and ledger UID 10019. Only the ledger
can write its socket directory. The processor's socket mount is read-only and
its kernel UID is checked before HTTP is read. The socket group can grant
traversal and connection permission; it grants no admission authority.

Prepare a private configuration with schema `tatarusgate/audit-receiver/v1`:

| Member | Source and meaning |
|---|---|
| `socket` | Absolute socket path, such as `/run/receipt-ledger/private/ledger.sock`; parent owned by receiver, no group/other write permission. Every path component must be a real protected directory as described below. |
| `processor_uid` | Exact kernel UID allowed to deliver; root, nobody and the receiver UID are refused. |
| `identity`, `partition` | Ledger SPIFFE identity and stable enrolment-partition name. |
| `workload_identity` | Live commands require `{"certificate_chain": "/absolute/tls.crt", "private_key": "/absolute/tls.key", "trust_bundle": "/absolute/ca.crt", "trust_bundle_sha256": "<64 lowercase hexadecimal characters>"}`. The independently reviewed digest covers the exact CA PEM file bytes. The verified SVID must name `identity`. |
| `data_dir`, `head_dir` | Disjoint existing owner-private directories. Protect the head independently of the data volume. |
| `sealing_key` | Owner-private raw 32-byte journal key from the deployment's custody process. No fallback key is generated. |
| `trust_roots`, `trust_roots_sha256` | Owner-private roots file and independently reviewed digest, including historical roots and the active hardware checkpoint root. |
| `members` | 1–64 exact `(node_id,pod_uid)` stream identities authorized for this partition, including historical streams. |
| `enrolments` | Current `{"stream": ..., "chain": ...}` entries. Copy the original signed NodeChain from its enrolment source. Each current chain must verify now and match a member. May be empty when recovering only previously enrolled streams. |
| `minimum_head` | `null` only for first initialization; afterwards the independently retained `{"bytes": ..., "digest": ...}` head. |
| `max_journal_bytes` | Explicit 256 MiB–1 GiB disk ceiling. No entry is evicted when capacity is exhausted. |
| `max_receipts`, `max_checkpoints` | Per-stream ceilings, each 1–100,000. |
| `memory_budget_bytes` | Capacity reservation of at least eight times the disk ceiling plus 1 KiB per possible indexed receipt/checkpoint across the roster, at most 8 GiB. |
| `checkpoint_key` | `{"module": "/absolute/vendor.so", "token_label": "...", "pin_file": "/absolute/pin"}` for the dedicated hardware checkpoint key. |

The live loader verifies the receiver's current SVID against the separately
pinned CA bundle and pins its exact SPIFFE ID, then opens only the existing
checkpoint key, verifies hardware
custody and matches its public key to the active pinned roots. It cannot mint
other root keys. Missing hardware, wrong key, exposed files, invalid enrolments
or an unsafe socket directory stop startup. SVID files are reloaded every second;
a different identity is refused and expiry withholds acknowledgements and
checkpoint work until a valid renewal is loaded. Keep the private configuration and
keys mode 0400 or 0600 and state directories 0700. The socket directory may be 0750
with a shared traversal group. Access-control lists and privileged administrators
remain part of the deployment's file-custody boundary.
The data, head and socket paths must have root-owned or receiver-owned ancestors
without group or other write permission. Symlinks in any component are refused.
A root-owned sticky shared directory such as `/tmp` is permitted only with
root-owned or receiver-owned descendants; each descendant is checked separately.
The receiver holds every directory inode and checks its links and permissions
before journal operations, checkpoint retries and acknowledgements. Replacing a
directory, including a protected directory beneath it, withholds acknowledgements
and requires the operator to restore and inspect the retained state before resume.
The chart copies projected Secret material into private files during Pod
initialization. Updating the source Secret alone does not change those copies:
update `inputRevision` to restage them through a controlled Pod replacement before
expiry. File reloading also supports deployments with a separately reviewed
private-file rotation mechanism.

Obtain the CA bundle and its digest through the deployment's trusted review
process. The bundle authorizes issuers for the configured identity's trust
domain; do not populate it from a submitted leaf certificate or an unrelated
federation bundle. This receiver accepts an own-domain-only bundle, not a shared
federated bundle. A SPIFFE-labelled CA must carry exactly one canonical
`spiffe://<trust-domain>` URI for the configured identity's domain. A foreign,
ambiguous or malformed label refuses the entire bundle even when its bytes match
the pin. An unlabelled anchor is an explicit pin for the receiver's own domain.
Loading a PEM leaf and its matching private key does not by
itself authenticate the leaf's issuer. Before work, retry and acknowledgement,
the receiver verifies the installed leaf and chain with WebPKI against the
pinned anchors whose validity windows still cover the current time. It also
requires that the on-disk leaf matches the installed key-holding generation.
An untrusted issuer, expired leaf or CA, missing material, or changed bundle
digest withholds authority.

A leaf renewal for the same SPIFFE ID may reload under the existing CA pin.
A partial file rotation remains unavailable until a coherent generation is
installed. Changing the CA bundle requires a reviewed `trust_bundle_sha256`
update and controlled process restart: a reloaded bundle never silently adds
another trusted issuer. Preserve the journal and its historical trust roots
through that restart. Archive export and head inspection require no live SVID,
CA bundle or HSM access.

The disk ceiling is not an RSS bound. The capacity reservation accounts for
decoded data and indexes conservatively; provision runtime and allocator
headroom too and measure actual peak memory on the selected workload. The chart's
default ledger limit is 3 GiB, suitable only for a reviewed configuration whose
reservation fits below that limit with headroom. Do not combine a larger plan
with the default container limit.

## Initialize once, then resume

Use the same reviewed configuration, custody and storage mount paths for both
commands. First initialization creates new state exclusively; it refuses existing
state. Retain the printed head outside both volumes and put it in `minimum_head`
before serving. Never use initialization as recovery after lost or corrupt state.

```sh
tatarus-extproc-server audit-ledger check-config --config /run/tatarus/config/ledger.json
tatarus-extproc-server audit-ledger initialize --config /run/tatarus/config/ledger.json
# Independently retain the printed head and update the reviewed minimum_head.
tatarus-extproc-server audit-ledger serve --config /run/tatarus/config/ledger.json
```

An ambiguous journal tail, head rollback or failed authentication refuses resume.
Use the audit journal's [explicit recovery procedure](persist-audit-ledger.md).
Do not delete the head or create an empty replacement directory to get past a
refusal. A protected volume restored together with its old head needs an external
minimum to detect that joint rollback.
The initializer's floor detects rollback only as far as that retained head.
Acknowledgements do not advance an external witness automatically. Record newer
independently observed heads as part of the deployment's backup and recovery
ceremony; no current head-witness service is shipped.
With the writer stopped, `audit-ledger inspect-head --config FILE` verifies the
old minimum and prints the current committed head without opening the hardware
key. Retain that result independently before updating the configured floor.

Restart the receiver with newly certified current `enrolments` for key rotation.
Keep historical stream identities in `members`; expired historical certificates
are recovered from the authenticated journal at their recorded admission times.
An expired certificate never authorizes new live receipt admission.

A retry of a flushed close is idempotent. The first authenticated contiguous
receipt or checkpoint after a clean close reopens the stream and records the
new event in one journal frame. Retain upgraded readers for replay and export.
Older binaries cannot read the `ResumeReceipt` and `ResumeCheckpoint` events.

Checkpoint evidence may be durably acknowledged while the hardware key is
temporarily unavailable. It remains explicitly pending, not countersigned. The
receiver bounds pending work and retries it every ten seconds, including while
idle. Hardware or disk stalls can stop admission; bounded request queues return
unavailability instead of a false durable acknowledgement. Fence a stuck process
before starting its replacement.

Capacity admission keeps conservative space for pending checkpoint retries.
Before a receipt, checkpoint or flush is written, it reserves one maximum
journal frame for each current request event, each already pending checkpoint
and each checkpoint that this request could leave pending during a hardware
outage. Startup enrolments preserve the same existing retry headroom. Each
frame allowance is 8 MiB plus its four-byte length prefix. These checks do not
preallocate filesystem space and do not replace storage monitoring.

The encoded request can fit while its capacity plan still refuses admission.
A batch containing 16 checkpoints needs 32 frame allowances plus the committed
head even when no earlier checkpoints are pending, and additional allowances
for any existing pending evidence. Its required capacity therefore exceeds
32 frame allowances; the smallest 256 MiB plan cannot admit that batch. Choose
a larger reviewed disk and memory plan, with corresponding operator-provisioned
resources, when the workload requires it. Do not lower the retry reservation
to obtain throughput: an acknowledged checkpoint must retain room to become
countersigned after hardware recovery.

## Export signed receipts for independent reconciliation

Stop and fence the writer, then export to a new file in an existing owner-private
directory. The receiver reauthenticates the complete committed journal and writes
the original signed enrolments and receipts in the array format accepted by
`tatarusctl reconcile-wal`. It preserves every historical rotation and removes
only exact already-admitted recovery overlaps. The final file is published
exclusively after all verification and file synchronization succeed.
Its parent directory has the same protected-ancestry rules as the state
directories. Creation, exclusive publication, cleanup and directory synchronization
use its held directory handle. A replaced ancestor refuses publication.

```sh
tatarus-extproc-server audit-ledger export \
  --config /run/tatarus/config/ledger.json \
  --output /private/evidence/receipts.json
```

Export needs the sealing key, roots, roster and minimum head. It does not require
access to a retired hardware key or currently live pod certificates. An export
may omit `workload_identity` and `checkpoint_key` entirely. An export
failure can leave a private `.receipt-export-*` staging file; it never replaces
an existing output. Keep the final file protected and provide it to the
[independent auditor](reconcile-replicas.md). Large histories require an explicit
audit capacity plan. This export is offline; online export and out-of-core
reconciliation remain future work.

## Composite chart

Arm the adapters with `securityAdaptersConfig` and set `securitySidecars.enabled`
to true. Provide `ledgerConfigMap`, `ledgerSecret`, `ledgerDataClaim` and
`ledgerHeadClaim` under `securitySidecars`. Leave `existingClaims.receipt-ledger`
unset. The encrypted receiver uses a different journal format from the default
`tatarusctl receipt-ledger` receiver. The two ledger claims must be different and must not alias
another workload's retained state. The ConfigMap must hold `ledger.json` and
`trust-roots.json`; the dedicated Secret supplies the sealing key and PIN. The
vendor module must be present in the reviewed service image. Paths inside
`ledger.json` refer to `/run/tatarus/config`, `/run/tatarus/secrets`, and
`/var/lib/ledger/{data,head}/private`. Initialize the stores in a controlled
one-time job with those same mounts and identities before normal resume. The
dedicated ledger Secret supplies its own SVID/key/bundle as well as the sealing
key and PIN; it must not reuse another workload's identity Secret.

Use the distribution's verified `images.opa` platform image and stage the Rego
policy in `opaPolicyConfigMap`. Its response can only restrict a
Cedar permit. The processor adapter file must name OPA socket
`/run/opa/private/opa.sock`, UID 10018, and ledger socket
`/run/receipt-ledger/private/ledger.sock`, UID 10019. No network listener is exposed by
either sidecar.

The distribution verifies the OPA index and selects its Linux amd64 manifest.
The image inventory names both sidecars and their init containers. A
collector refuses a deployment whose image inventory and sidecar values differ.
These binaries, renders and inventory checks still require a live rehearsal with
the selected OPA image, hardware module, filesystem and independent observer.
