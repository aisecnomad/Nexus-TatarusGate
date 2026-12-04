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
