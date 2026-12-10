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

```sh
cargo test --locked -p tatarus-governance
```

The tests replay the tracked SymBiote and ShadowScan fixtures. Deployed admission,
Sigstore integration, findings intake and enforcement, and persistent fleet state
remain separate qualification work.
