# 0009. Receipts are runtime-receipt/v1 records that commit to a TatarusGate detail record

Status: Accepted

## Context

The specification lists the fields of a receipt (identity, lineage, tool and
pin, policy versions, decision, approval, revocation head, a keyed hash of
the arguments, and more) and also says the receipt envelope is "compatible
with nexus-symbiote/runtime-receipt/v1", so that the Nexus-Symbiote verifier
can check a TatarusGate chain.

Read against the Nexus-Symbiote source (commit 76c28be,
`src/nexus_symbiote/runtime_receipts.py`), that verifier accepts a record
only if it has **exactly** the member set of the v1 format. A record with one
extra member is rejected. The two requirements therefore cannot both be met
by one flat record.

## Decision

A receipt has two layers.

1. **The chain record** is exactly a `nexus-symbiote/runtime-receipt/v1`
   record: the same members, the same hash
   (`"sha256:" + SHA-256(canonical JSON of the record without receipt_hash,
   signer_key_id and signature)`), the same genesis value, the same Ed25519
   signature input (the format name, a newline, then the canonical bytes),
   the same key identifier (hex SHA-256 of the key's SubjectPublicKeyInfo),
   the same line format and the same limits. The Nexus-Symbiote verifier
   accepts a TatarusGate segment unchanged.
2. **The detail record** (`tatarusgate/receipt-detail/v1`) carries every
   field the specification lists that the v1 record has no member for. The
   chain record's `request_digest` is the SHA-256 of the detail record's
   canonical JSON, so the signature and the hash chain cover the detail.

Arguments never appear in either layer. The detail carries an HMAC of the
canonical arguments under a key derived per node and per day, so that two
receipts for the same arguments can be matched within a node and a day
without making the value guessable across them.

A node writes its chain in segments that rotate before the v1 format's
record and size limits. Each new segment starts with a record that names the
previous segment's last hash. Every ten seconds the node signs a checkpoint
that holds the chain length and a Merkle root over the receipt hashes, with
RFC 6962 inclusion and consistency proofs.

Each process that makes decisions (a gateway, the Token Service, the
Revocation service) has its own node audit key and its own chain.

## Consequences

- A third party can verify a TatarusGate chain with a tool this project does
  not control, which is the point of the compatibility requirement.
- A verifier that wants the TatarusGate fields needs the detail records as
  well and must check each against its `request_digest`. `tatarusctl receipts
  verify` does both.
- The `request_digest` member no longer means "digest of the request" in the
  Nexus-Symbiote sense. Its meaning in a TatarusGate chain is documented in
  the format reference.

## Specification issue

"Envelope compatible" and the specification's field list are in tension.
This record resolves it as described. The specification should say which
members are in the v1 record and which are in a detail record, or the
Nexus-Symbiote format should gain an extension member.

## Amendment (2026-12-09): the wire format is the ledger's DSSE envelope

Ledger item CR-17. The body above is kept as history; this section decides
what a receipt is on the wire, because three things disagreed about it. The
Audit Ledger (`crates/tatarus-audit-ledger`) signed a DSSE envelope whose
payload is `{body, prev_receipt_hash, receipt_hash}` while its `schema`
constant claimed compatibility with `nexus-symbiote/runtime-receipt/v1`; the
Go verifier (`controller/internal/receipts`) required a flat record of exactly
28 members signed over `schema + "\n" + body` and hashed Merkle leaves as
`SHA-256(0x00 || receipt_hash string)`; and it checked no checkpoint
countersignature, no node enrolment and no chain gap.

### Decision

There is one wire format: the one the Rust ledger emits. DSSE gives the
signature its payload type, so a receipt can never be taken for a checkpoint
or a certificate, and the ledger is the producer.

1. **A receipt** is a DSSE v1 envelope of type
   `application/vnd.tatarusgate.receipt.v1+json` with exactly one signature,
   `keyid` the RFC 7638 thumbprint of the node's **Ed25519** audit key, over
   the PAE of the payload.
2. **The payload** is the RFC 8785 canonical JSON of
   `{body, prev_receipt_hash?, receipt_hash}`, byte for byte: a payload that
   is not its own canonical form is refused. `body.schema` is
   `tatarusgate/receipt/v1`.
3. **The hash chain.** `receipt_hash` is the hex SHA-256 of the body's
   canonical JSON. The *link hash* of a receipt is the SHA-256 of its payload
   bytes. `prev_receipt_hash` is the previous receipt's link hash and is
   absent exactly when `seq` is 1; `seq` runs from 1 without a hole. A hole
   is a gap, a `prev_receipt_hash` that names another receipt is a fork, and
   both are refused.
4. **The Merkle tree** is RFC 6962 over the payload bytes: a leaf is
   `SHA-256(0x00 || payload bytes)`, an inner node `SHA-256(0x01 || left ||
   right)`, the split at the largest power of two below the size. The leaf is
   the bytes the signature covers, not the `receipt_hash` string.
5. **A checkpoint** is a node-signed envelope of type
   `application/vnd.tatarusgate.checkpoint.v1+json` over a canonical
   `tatarusgate/audit-checkpoint/v1` payload (`checkpoint_seq`, `tree_size`,
   `merkle_root`, `last_receipt_link_hash`, `signed_at`), stored by the ledger
   with `received_at`, `arrived_late` and a status. When the status is
   `countersigned`, the ledger's envelope of type
   `application/vnd.tatarusgate.ledger-countersignature.v1+json` is signed
   with **ES256** (fixed-width `r || s`) by the `ledger_checkpoint` root and
   its body binds the checkpoint payload digest, the node signature digest,
   `received_at`, `arrived_late` and `countersigned_at`. The Rust ledger
   already made this countersignature; the Go verifier now checks it.
6. **The export** a third party verifies is `tatarusgate/chain-export/v1`
   (`crates/tatarus-audit-ledger/src/export.rs`): `enrolled_at`, `as_of`,
   the node's certificate chain, the receipts in order and the checkpoint
   records in order. A verifier holds the deployment's pinned trust roots
   and checks the node chain (an enrolment certificate signed by an
   `enrolment` root in force when issued, a `node_audit` certificate signed
   by that enrolment key, both inside their windows), then every rule above.

The Go verifier (`controller/internal/receipts/ledger.go`, `VerifyExport`)
and the Rust verifier (`verify_chain_export`) implement these rules with the
standard libraries only. The corpus under `tests/fixtures/receipts`, generated
by the Rust test `wire_fixtures.rs` from seeded keys, holds valid chains and
one defect each (gap, duplicate, fork, tampered body, bad signature, bad
`receipt_hash`, unenrolled key, foreign schema, bad Merkle root, bad
countersignature, checkpoint ahead of the chain, empty export); both sides
must accept and refuse exactly the same cases, and `SHA256SUMS` pins the
files.

### What changes against the body of this record

- The chain record is **not** a `nexus-symbiote/runtime-receipt/v1` record and
  the constant that claimed so is gone (`RECEIPT_SCHEMA` is
  `tatarusgate/receipt/v1`). The Nexus-Symbiote verifier does not accept a
  TatarusGate chain. The flat v1 profile verifier in
  `controller/internal/receipts/verify.go` stays for chains Nexus-Symbiote
  produces (the pinned fixtures under `tests/fixtures/contracts`) and verifies
  nothing of TatarusGate's.
- The detail record (`tatarusgate/receipt-detail/v1`) is not needed: the body
  carries the specification's fields directly, with the arguments as a keyed
  hash as before.
- Deviation D6 in `docs/kernel/deviations.md` and spec issue S3 describe the
  superseded design; they should be re-read against this section when those
  pages are next edited.

### Persistence

The ledger was an in-memory map. It now has an append-only journal on
`tatarus_wal::FramedLog` (`crates/tatarus-audit-ledger/src/store.rs`): a
CRC-32 per record, `fdatasync` before any change is acknowledged, and the
WAL's recovery rule unchanged, one torn trailing record repaired and anything
else refused. The journal is replayed through the ledger's own admission
paths, every signature verified again, with no Key Manager at open.
