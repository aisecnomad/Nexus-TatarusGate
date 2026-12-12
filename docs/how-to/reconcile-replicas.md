# Reconcile the Receipt WAL replicas

Use the same trusted replica membership, trust roots and writer grants as the deployment.
Give the audit workload a reader SVID. The synchronous writer still needs a durable
quorum. Reconciliation needs every replica because an interrupted write can leave its
only copy outside that quorum.

Build `tatarus_wal::UnionReader::new(replication, &roots, &grants, max_copies)` and call
`read(&transport, as_of, deadline).await` with an authenticated `MtlsTransport`, a trusted
certificate verification time and one absolute Tokio deadline. Size `max_copies` for
the sum of log lengths, including duplicates. Bound memory by setting it from the
auditor's available memory and the maximum record size. A scan retains distinct
statements in memory until reconciliation completes.

1. Compare every entry of `heads()` against the last independently retained head for that
   identity. Investigate rollback, dropped bytes or increasing refusal counters. A
   signed record authenticates its contents. It cannot prove the replica disclosed
   its entire history.
2. Run `reconcile(&receipts, now)` on the returned union. Keep the findings and inspect
   `unverified()` separately. Each copy is verified before deduplication. A forged
   copy cannot suppress a valid one. Ungranted and unverified records cannot close
   an intent. Use `records().revocations` for the separate revocation audit.
3. Preserve the result and heads together. Concurrent appends beyond a replica's
   initial head enter the next scan. On any error discard the scan, restore reachability
   or correct the underlying problem and retry from the beginning. Reads never write
   to the replicas. Treat missing outcomes as unknown and follow the resource's
   status or resolution procedure before considering a retry of the action.

Run `cargo test --locked -p tatarus-wal replica_union` for the loopback mTLS rehearsal.
The audit process still needs deployment scheduling, trusted history and independent
checkpoint storage.
