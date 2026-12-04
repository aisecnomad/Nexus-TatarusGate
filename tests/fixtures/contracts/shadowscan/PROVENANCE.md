# Provenance: Nexus-ShadowScan contract fixtures

These two files are **authored in this repository**, not copied from
Nexus-ShadowScan. They encode the Agent Capability Card (`schema_version: 2`)
and the findings exit-code contract (exit codes 0 to 3 and the four
must-not-hold negatives) as described in Nexus-ShadowScan's
`docs/inventory.md` and `docs/connectors/gateway.md` at commit
`cecf6775edf99b39a03ad60da7eb59be4fe35889`.

They are therefore a statement of what the Registry expects, not evidence of
what ShadowScan emits. Replace them with vectors exported by ShadowScan itself
(the Phase 0 Codex lane has real ShadowScan outputs under
`tests/fixtures/contracts/shadow-*.json`) as soon as those land.

| File | SHA-256 |
| --- | --- |
| `capability-card-v2.json` | `ed70a7b0eaebb38d4c7068574a1e69fad4e05d42bc39e448b12bd70d110dcf0e` |
| `findings-contract-suite.json` | `129624fa60321f5b4a21cf109520a9b01ab15fa21a5d06d01b75b006681fd202` |
