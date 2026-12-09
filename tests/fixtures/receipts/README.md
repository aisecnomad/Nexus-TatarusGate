# Receipt wire-format corpus

The Audit Ledger (`crates/tatarus-audit-ledger`) and the Go controller
(`controller/internal/receipts`) verify the same receipt wire format, decided
in the amendment of 2026-12-09 to [ADR 0009](../../../docs/adr/0009-receipts.md).
This corpus pins that they agree: every case the manifest marks `accept` must
verify on both sides with the summary recorded, and every case marked `refuse`
must be refused on both sides.

## Files

- `trust-roots.json`: the `tatarusgate/trust-roots/v1` document of the fixture
  deployment. Its six ES256 roots are derived from fixed seeds.
- `cases/<name>.json`: one `tatarusgate/chain-export/v1` document each, in
  RFC 8785 canonical JSON: the replica's node chain, its receipt envelopes and
  its checkpoint records.
- `manifest.json`: every case with its verdict, the reason, and for an
  accepted case the count, last link hash and Merkle root the ledger computed.
- `SHA256SUMS`: the digest of every other file here, in the style of
  `tests/fixtures/contracts`.

## Generation

The Rust test `crates/tatarus-audit-ledger/tests/wire_fixtures.rs` builds the
corpus from keys derived from fixed seeds and writes it only when asked:

```sh
TATARUS_WRITE_FIXTURES=1 cargo test -p tatarus-audit-ledger --test wire_fixtures
```

Without the variable the same test reads the corpus, checks `SHA256SUMS`,
verifies each case against the manifest's verdict, and compares every receipt
envelope and node-signed checkpoint envelope byte for byte with a fresh
generation. Certificate serials and ES256 signatures (the roots sign the
enrolment certificate, the ledger countersigns checkpoints) are randomised by
the libraries that make them, so those parts differ between generations and
are verified cryptographically rather than compared. `go test
./internal/receipts` in `controller/` replays the same files.
