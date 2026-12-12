# Watch-list store

Run the matcher, recorder, search service and custody client inside the compliance control room's allowed processing domain. Keep them off the request path. An independently authorized copy route must enforce the destination's data-class rules before handing content to `WatchList`. The store accepts only opaque copy, watch-entry and data-subject identifiers from that trusted intake. Matching text and copies are excluded from the store and ledger.

Use a dedicated PostgreSQL database and require client certificates for two separate, non-owner roles. Apply `sql/watch.sql` as the migration owner. Give both service roles schema `USAGE`. Give the collector `INSERT` on `tatarus_watch.event`. Give the reader `SELECT` on that table and `INSERT` on `tatarus_watch.access_ledger`. For private ledger review, use a separate role. After the [quarterly access review migration](../../docs/how-to/watch-access-review.md), row security denies ledger reads by default. A grant alone is insufficient. Provision an independently approved read policy before relying on that role. Remove inherited grants, require TLS 1.3, and use a primary with `fsync` and synchronous commits. Bind the collector to its exact SPIFFE workload identity.

Supply a compliance-approved, immutable retention schedule for each tenant and jurisdiction. Each period has a distinct authenticated-encryption key and a distinct secret for subject indexing. Both live under control-room custody alongside an independent access-ledger key with its own retention policy. Search requires two enrolled individuals to sign the exact subject, scope, caller and operation. The reader commits an encrypted access-ledger entry before returning results. Consume a new approval for a retry after an ambiguous response. For large results use separately approved searches scoped to individual periods. An oversized single period fails instead of returning a partial answer.

Use `Schedule::due_for_destruction` to enumerate keys past their approved cutoff. The control room's quorum workflow must destroy both secrets and attest to removal from replicas, caches and backups. The store stops returning expired events even if the ciphertext persists. A database restore must reuse the current approved schedule and current key custody. Test restoration against a retired period before enabling production reads.

## Authorize a surveillance copy

Run `intake::CopyRoute::forward` on a dedicated, bounded sender queue.
An independent authority signs a `CopyGrant` under `COPY_TYPE`. Derive the
subject, copy ID, workload pins, domain, full class set and exact content
digest from trusted state. Reuse a copy ID only for a retry of the same
message and subject. The route takes the current matrix and carried classes
from the trusted sender. For a tree confirmed to carry no labels, require
an explicit signed `{Public}` classification and matrix permission for
`Public`. Refuse unknown classifications. Implement `intake::CopyDestination`
on the authenticated connection that delivers the bytes. Never reconnect
inside `send`. Run `forward` again on the new connection.

Install `intake::Intake` inside the control room with its own route,
workload identity, current matrix, watch list and insert-only recorder.
Call `consume` with the authenticated sender. The worker rechecks the
signed grant, jurisdiction, all classes and content before matching.
The worker uses one trusted matching timestamp for the grant, watch-list
freshness and retention period. A clock rollback or expiry at the final
transaction check prevents commit. The worker writes encrypted matches in
groups of at most 64 inside one transaction. A failed write rolls back the
entire copy. Direct `Recorder::record` calls remain limited to 64 events.
Do not expose the lower-level recorder as an RPC. Repeated copy and rule
pairs preserve the first committed event.

Provision the receiver first. Test a denied class and an expired grant
before enabling the sender. Page compliance privately on every
`consume` error, including a stale list, rejected grant or unconfirmed
commit. Never propagate matching status, delay, queue pressure or errors
to the initiating request. Reconcile an ambiguous commit using the same
identifiers and a current grant. Stop the sender and isolate
its queue before reverting a worker. Keep existing custody and audit data.

The PostgreSQL lifecycle test exercises both ends with disposable mTLS
identities, including concurrent delivery and a policy change in transit.
It does not qualify the deployment's queue isolation or timing.

## Rehearse recovery

Run `cargo test --locked -p tatarus-watch-store --test postgres -- --ignored` with PostgreSQL binaries on `PATH`. The disposable fixture tests PostgreSQL and transport mTLS, role separation, distinct people and replay denial, subject isolation, audit-before-return, and post-expiration refusal while ciphertext remains in the database. Production copy routing, key custody, key destruction and private ledger access need deployment evidence.

The PostgreSQL integration case uses `pg_dump` and `pg_restore` from the
server's major version to restore a pre-expiry snapshot into a fresh
cluster. It checks the existing access ledger, refusal when a required
test key is gone, and a new dual-approved search returning only retained
events. The fixture simulates removal from custody. Production recovery
also needs proof of key destruction and reconciliation of the access
ledger since the backup before allowing searches.

## Key retirement

Keep retirement credentials separate from collection and search. Enrol the
operator SPIFFE identity and retirement quorum in `retirement::Worker`.
Have two distinct people sign the `RETIRE_TYPE` grant over the operation,
operator, tenant, jurisdiction, complete period and lifetime after the cutoff.
The worker checks the authenticated peer, both signers and the immutable
schedule before calling `RetirementCustody`. It checks the receipt against
the exact request and re-reads the period before returning success.

The custody implementation must independently check holds and grant expiry
at commit, retire the encryption and index secrets everywhere, retain the
attestation in the private ledger and deduplicate by operation and request.
An ambiguous acknowledgement, partial deletion or a still-resolvable key
needs reconciliation against custody. Retry the identical request only while
it remains valid. Never restore a retired secret to resolve a failed read.
The PostgreSQL fixture uses disposable in-process custody. A deployment must
supply and independently qualify its actual custody provider.
