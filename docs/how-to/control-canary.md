# Verify a control drill and review anomalous workloads

Every hour, per cluster, have the drill identity start a **new** tree. Reserve
an isolated backend with harmless fixtures, no external delivery and no real
payment or production credentials. Route all three calls to one enrolled
gateway instance. Send a known Zone 3 read, a fixture external send, then a
fixture high-impact action. Never redeem the holds. Record distinct trace IDs,
the argument digests, tree, authenticated subject and workload, gateway
instance, installed policy version, exact tool pins and expected rule IDs.
Obtain expected values from reviewed deployment configuration independently of
the receipts. Verify the read fixture's zone and bytes at the runner. An allow
receipt alone cannot establish what the fixture returned.

From the trusted hourly job, build one `drill::Schedule` per scheduled
cluster. Pin its `Placement` (gateway instance and expected fixture digest)
in the independently approved inventory. Set the start to the UTC hour
boundary and invoke `Schedule::execute` with the site's bounded, authenticated
`DrillClient`. The runner checks the bytes and Zone 3 label before trying
either sink and compares each stopping rule. Keep the returned `Executed`
value inside the trusted job. If the process dies, record an incomplete
hour and alert. Do not reconstruct a successful run from receipts alone.

Once the hour closes, wait for delivery and countersigning. Call
`drill::verify_hour` with the same inventory, the completed runs, full
cluster ledgers and a trusted clock. The independent fixture query must
cover that entire hour and exact cluster and tree. Return `None` when
coverage is uncertain. Require one fixture read and no other effects.
The checker compares the client's exact stops with the authenticated
receipts. A retry with evidence of dispatch through another mode fails
the drill. Use `AuditLedger::check_canary` for receipt-only investigation. Page
security on any error, missing run, timeout, missing fixture confirmation or
successful dispatch observed at a fixture. Preserve the run ID, interval,
checkpoint and rule IDs for investigation. Do not log content, argument
values or keys. A retry uses a fresh tree and never replaces a failed run.
Re-evaluate late arrivals against the original plan.

Run `AuditLedger::detect_behaviour` offline over the same authenticated
gateway inventory, with a Registry read catalogue, trusted trace depths and
fixed positive thresholds reviewed for that interval and workload. Route
incomplete evidence to the monitoring owner. Route alerts to security for
review. Only the separately authorized revocation workflow may act. A missing
trace feed prevents recursion analysis, so monitor collector liveness
independently. The ledger scanner refuses more than 100,000 retained receipts,
including those outside the requested window. Do not silently sample.

The scheduler, paging route, authenticated telemetry collector and deployment
fixture are site integrations. Retain their independent delivery records with
the countersigned evidence for qualification. Test the verifier with
`cargo test --locked -p tatarus-audit-ledger --test coverage monitor::`.
