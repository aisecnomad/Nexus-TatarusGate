# Signed receipt differential fixture

Nexus-Symbiote commit `76c28bebd417f8ea55000740bf7dd1e762b40a1a` generated `chain.jsonl` with `ReceiptChainSink`. It contains three Ed25519-signed decisions for the same public catalog. The odd number of leaves exercises Merkle promotion.

The upstream `verify_receipt_chain` verified all three signatures using the public key recorded in `expected.json`. That file records the upstream terminal hash and Merkle root. The fixture includes only the public key. In the Go module, `go test ./internal/receipts` replays the same bytes. [Nexus-Symbiote source](https://github.com/aisecnomad/Nexus-Symbiote/tree/76c28bebd417f8ea55000740bf7dd1e762b40a1a)
