# Deploy the Token Service read-lease authority

The migration is additive. Apply `crates/tatarus-state-store/sql/live_taint.sql`
as an isolated schema owner on the fenced PostgreSQL 17+ primary. Install it
before enabling the new client. Use encrypted volumes, synchronous replicas
and the existing writer fencing policy. Map a distinct client certificate to
a dedicated login per tenant, with no role inheritance, no ability to switch
to another tenant role and no direct table privileges. Only a trusted
operator may change the binding table. For example, for a pre-provisioned
service login and tenant use the following grants.

```sql
INSERT INTO tatarus_taint.binding
    VALUES ((SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'shop_service'), 'shop');
GRANT USAGE ON SCHEMA tatarus_taint TO shop_service;
GRANT EXECUTE ON FUNCTION tatarus_taint.step(text,text,bigint,text,bytea,bigint,boolean,boolean,text[]) TO shop_service;
```

Look the login up by its exact name, as above. If no role has that name, the
insert fails. A `'shop_service'::regrole` cast parses the name as an SQL
identifier. It folds unquoted letters to lower case, treats double
quotes as identifier quoting, strips surrounding spaces, and reads a name made
of digits as an OID, so it can bind the wrong role or one that does not exist.
The schema owner needs `SELECT` on `pg_catalog.pg_roles` for the exact login
lookup. The client's existing connection check also needs that access.
The `GRANT` statements take an SQL identifier. Double-quote a login whose name
has upper-case letters, starts with a digit or has other special characters,
for example `"Shop_Service"`.

For existing installations, pause clients for exclusive locks on `binding`,
`tree` and `lease`. Run the [complete migration](../../crates/tatarus-state-store/sql/live_taint.sql)
as the original isolated owner. In one transaction it backfills
`tree.classification_incomplete` and installs both functions. The new `step`
requires this column. On failure keep clients paused, check object ownership
and retry the complete script after correcting the cause.

Before resuming, check the installed bodies for all four exact login lookups
in this migration. Expect two rows with `login_ok` true. On an error, missing
row or false result, keep clients paused and compare the installed functions
with the complete migration.

```sql
SELECT proname, prosecdef
    AND regexp_count(prosrc, 'FROM pg_catalog[.]pg_roles WHERE rolname = session_user')
        = CASE proname WHEN 'step' THEN 3 ELSE 1 END
    AND strpos(prosrc, 'session_user::regrole') = 0 AS login_ok
FROM pg_catalog.pg_proc
WHERE oid IN (
    'tatarus_taint.open_tree(text,text,bigint)'::regprocedure,
    'tatarus_taint.step(text,text,bigint,text,bytea,bigint,boolean,boolean,text[])'::regprocedure
);
```

Then run
`SELECT principal::oid, principal::text, tenant FROM tatarus_taint.binding`
and verify every mapping against the intended login. Historical sensitive
trees remain ineligible for [recording release](protected-recordings.md).
On client rollback retain the upgraded schema and disable the recording route.

Grant `EXECUTE` on `tatarus_taint.open_tree(text,text,bigint)` **only** to
the root issuer. Bind that role to the same namespace and allow its
authenticated state reads. Enforce TLS client authentication at PostgreSQL
and pin the database SPIFFE identity. The client uses TLS before the
PostgreSQL startup packet. Rotate sessions with workload identities.

1. Open a unique tree before releasing the root delegation. Never reopen a
   missing or expired tree as clean. Resolve tenant, tree, lifetime and minimum
   revision from verified service state. An ambiguous open requires reconciliation
   or a new tree. Never take a watermark from agent input.
2. Call `begin_read` with all known source labels before dispatch. Hold the
   returned lease until gate 8. Call `finish` with all new flags, classes and
   compartments before releasing any response bytes. A lost or ambiguous lease
   blocks release. Each live tree allows 256 concurrent reads and 256 distinct
   labels. Reads use their configured deadline plus five seconds.
3. Use `decide` for database-local privileged decisions. Check the whole snapshot
   and perform the idempotent mint record write on the supplied transaction.
   No external effects belong inside this callback. Unknown state or an unresolved
   read blocks privileged commits. A non-mint decision can use `sink_view` for
   the two flags only. A missing or rolled-back record counts as fully tainted.
   Never substitute a cached clean value. Each poll advances the minimum
   revision for the next poll, even when reads remain pending. For a retryable
   sink, use `sink_snapshot_tracked` with one revision counter per verified
   tenant and tree. Keep that counter across timeouts. Persist the highest
   confirmed revision in trusted state before handing the tree to another
   process. An in-memory counter cannot detect rollback across a restart.
4. For registered hosted reads, `begin_hosted` requires the reviewed route
   catalogue and the Engine's policy decision on the original model state and
   combined tool exposure. Reject unsupported requests or strip them before
   admission. Only dispatch the returned tool set. Screen the entire buffered
   model response and append all returned sources to the next auditor view.
   Provider-side raw tool output remains invisible. Sensitive, uncertain or
   blocked results are withheld.
5. Monitor refusals, pending reads, expired leases and callback latency.
   Investigate lost writes using operation IDs and the independent revision
   floor. A timeout can mean a committed write whose acknowledgement was lost.
   Retain expired tree identifiers until all proof and recovery windows have
   closed. Reaping occurs on the next successful tree operation. Remove dead
   trees with their leases under the retention policy only after revocation.

On rollback, disable hosted routes and restore the conservative unknown-taint
decision path. Keep existing watermarks, leases and tombstones through recovery.
Drain the affected trees before changing authorities. Never restore a replica
as authoritative without independent fencing and rollback detection.

Run `cargo test --locked -p tatarus-state-store --test live_taint -- --ignored --test-threads=1`
with PostgreSQL 17+ on PATH. These tests cover two live connections and the
hosted response path. Service rollout still requires connecting root issuance,
the mint transaction and the provider transport to this adapter, plus evidence
for failover and the independently retained revision floor.
