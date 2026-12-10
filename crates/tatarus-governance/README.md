# AgentBOM and discovery controls

`inventory::compile` verifies the native Nexus-Symbiote file against the DSSE
subject and a namespace-pinned signer. It produces an index of component facts.
Workload admission requires the `reviewed` purpose and the exact SPIFFE identity
and image digest declared together in `tatarusgate.workload_spiffe_id` and
`tatarusgate.image_digest`. Generated inventories can be inspected as evidence.

`provenance::authorize_image` checks that reviewed workload binding alongside the
image subject, builder, build type, source URI and revision of a SLSA v0.2
statement signed by the pinned builder. The security-owned builder pin supplies
the build level. The controller must also verify infrastructure trust and apply
the signed Registry grants before materializing configuration.

`discovery::verify` authenticates a signed findings document against the scanner's
mTLS identity, key and inventory scope. `Discovery::apply` binds decisions to an
independent, current mesh snapshot. Incomplete scans freeze promotions without
creating holds. Enforcing holds are limited to three per ten minutes and five
percent of the scope's backends per hour. The default mode is audit.

`PostgresLedger::record` locks the configured scope row, checks the current
inventory generation, and commits holds, promotion freezes and the replay
watermark in one transaction. Read `active_holds` after a lost acknowledgement.
Apply `sql/discovery.sql` as the migration owner. The controller sets scanner,
generation, backend count and mode. Give the mTLS writer `USAGE` on the schema,
`SELECT` on both tables, `INSERT` on `hold`, and column-level `UPDATE` on only
`scope.last_sequence`, `scope.last_seen`, `scope.frozen` and
`scope.complete_generation`. When upgrading an existing ledger, apply
`sql/discovery-complete-generation.sql` before the code rollout and grant the
writer the new column. Existing scopes keep their sequence and holds. Each
needs a complete scan for its current generation before promotion is enabled.

```sh
cargo test --locked -p tatarus-governance
cargo test --locked -p tatarus-governance --test postgres -- --ignored
```

The tests replay the tracked SymBiote and ShadowScan fixtures. The PostgreSQL
test uses the PostgreSQL 17+ binaries on `PATH` and proves concurrent replay
refusal and budget retention on a fresh connection. Deployed admission, Sigstore
integration, findings intake and consumption of committed holds remain open.
