# Changelog

All notable changes are recorded here. The format follows Keep a Changelog; versions follow Semantic Versioning once a release exists.

## Unreleased

### Added

- **`tatarus-canon`.** A strict JSON parser and RFC 8785 canonicaliser with per-route size tiers, and `Decimal4`.
- **`tatarus-crypto`.** SHA-256, HMAC, HKDF purpose keys, Ed25519 and ES256 on aws-lc-rs.
- **`tatarus-pin`.** `rfc8785-jcs-v2` tool pins, compatible with Nexus-Symbiote vectors, prompt and instruction pins, and the pin verifier with `pinMaxAge`.
- **`tatarus-token`.** The RFC 9068 delegation token profile, key binding, the RFC 8693 exchange rules and txn records.
- **`tatarus-policy`.** Gate 5 composition: Cedar floor, team policy and advisor, approval holds, errors deny, signed bundles and rollback refusal.
- **`tatarus-dataflow`.** Zones, taint rules, read leases, argument provenance, spotlighting and block tracking.
- **`tatarus-approval`.** The approval digest `H`, entry codes, tickets and the throughput governor.
- **`tatarus-revocation`.** The signed kill list, snapshots, partition merge and freshness ladder.
- **`tatarus-receipt`.** Signed hash-chained receipts, Merkle checkpoints, dispatch intents and reconciliation, and the Symbiote v1 projection.
- **`tatarus-engine`.** Gates 4–8 and the caller-facing error taxonomy.
- **`tatarusctl`.** The `canon`, `pin tool`, `receipts verify` and `demo` commands.
- **Project files.** Specification, traceability matrix, threat model, decision record, CI (fmt, clippy, tests, docs, cargo-deny, differential, interop), and contribution and security policies.
