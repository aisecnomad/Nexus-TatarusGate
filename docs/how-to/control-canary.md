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

After the delivery grace period and countersigning, call
`AuditLedger::check_canary` on the full cluster view, with the closed interval
`[start, end)` and a trusted current time. Limit the window to an hour. Page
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
