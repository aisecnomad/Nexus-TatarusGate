# Persistent memory guard

`Guard` mediates byte-preserving text stores. The enforcement point supplies the
authenticated subject and workload, current policy, group membership, processing
domain and live taint. It resolves the exact store partition from the Registry.
Every read checks scope and policy before accessing storage. Every scratchpad read
commits taint before returning the spotlighted text.

## Bind the access path before serving traffic

Construct `Session::route` from the authenticated enforcement point and
the current Registry route on each attempt. Resolve `MemoryRoute::store`
independently of the submitted entry key. Refuse an unresolved route.
All callers constructing a `Session` must now supply this field.

| Verified mode | Memory access path | Vault release at egress |
|---|---|---|
| Gateway | Remote | Eligible |
| Registered boundary sidecar | Remote | Eligible |
| Cooperative sidecar | None | Denied |
| Middleware | In-process or native driver | Denied |
| Tool hook | None | Denied |

These permissions cover the text store. Hooks can still check skills.
A middleware or hook request for a remote store needs a fresh boundary
decision. Never forward the originating session as a boundary session.

For native and external vault calls, derive `CallerRole::from_authenticated_egress`
from the receiving service's verified egress peer. Confirm the sidecar's
identity, isolated OS user and enforced egress policy against current
deployment evidence before using `BoundarySidecar`. On demotion or stale
evidence, withhold remote memory access and use the cooperative mode or
`None` at release. Never accept a mode or role from the request body.
The broker isolates model outage leases by role within a backend and grant.
Keep each broker in its authenticated peer's trust domain. A role alone
cannot distinguish two peers of the same kind.

Upgrade the vault and route adapters before enabling sidecar traffic.
Monitor denials and vault outages by deployment mode. Disable the affected
route before rolling back. Do not relabel a demoted sidecar as a gateway.
For local regression checks, run `cargo test --locked -p tatarus-vault` and
the memory checks below. They use fixture modes and leave CNI qualification
and production identity verification to the deployment.

## Enforce current policy and taint

Use `LiveEnforcement::new` with an authenticated [live taint authority](../../docs/how-to/live-taint.md),
the issuer's scope and a policy callback that authorizes the subject, actor,
store and verb on the exact key. Pass the adapter to `Guard::new`. Never
take the scope, callback or session from model input. Only the issuer may
open trees. The memory service needs the scoped step privilege on the
taint database and separate credentials on the memory database.

Every direct or search read reserves a lease before accessing the store.
The guard withholds all text until the lease closes and checks expiry at
release, including for earlier chunks in a search. An interrupted read
leaves its lease in force until expiry. Monitor failed completions and
unknown write decisions. Persist `checkpoint()` in the trusted handoff
before another worker resumes the same tree. This adapter has no authority
to clear data classes or compartments, so either blocks writes to both
partitions. The scratchpad still accepts known untrusted content. A live
sensitive-data flag requires the route's explicit memory opt-in, including
for promotions. If the authority fails, withhold reads, writes and
promotions until it recovers.

For a custom adapter, implement `Enforcement::current_taint` against the
live tenant and tree at the write decision and `mediate_read` for leases. Bind the lookup to the verified session and treat an
unresolved read lease, rollback or unavailable authority as unknown. An
adapter without this method refuses all writes and promotions. A clean
snapshot taken before a scratchpad read cannot authorize a subsequent write.
The guard fixes the candidate bytes before this check. The authority and
the memory database are separate services, so a storage retry must repeat
the guard checks. Retain the same operation ID to preserve idempotency.

The initial write path inserts immutable entries and checks retries against the
same store, partition, owner, writer, delegation and payload digest. The curated
partition rejects tainted writes and direct team writes. Scratchpad entries expire
after seven days. When the shipped screening code detects sensitive data, this
path refuses the write until an authorized redaction step can supply safe text.

The personal promotion guard accepts a signed Approval Verifier ticket from the
owning user. The route must recompute the approval subject from live policy and
the exact source bytes, source revision and destination. Use
`PromotionBinding::for_record` for the arguments and the commit-time digest of
the reviewer's canonical JSON preview with its single `text` field. The caller needs
permission to read the scratchpad source and write the curated destination in
the same tenant, processing domain and store. Each promotion re-screens the
approved bytes. The curated copy is Zone 2 and records the source revision and
the signed approval commitment. Reading the original scratchpad still taints the
caller. Promotion leaves that source intact and never extends its retention.

Use `Guard::promote_team` with a `PromotionRequest` for a team proposal.
A group member needs permission on both partitions. The signed ticket must
include a group hold for that same owning group. The reviewer must be a
different person from the source writer and the requester. The current
registry must resolve the writing agent and any service writer. Their owners
cannot count toward the group quorum, even if the request uses a different
agent. A scheduled job
may propose scratchpad text under its own service identity. The source writer
determines the subject lock. The store records the approver, ticket, approval
digest and reviewed revision in encrypted provenance in the same transaction
as the copy. Reuse the same destination and ticket on an uncertain commit.
Reconcile the returned provenance with the gateway receipt before release.

Inventory existing team entries before rollout. The native store refuses
direct team curation and the guard hides team copies without promotion
lineage. Re-submit legacy text for review through the scratchpad. This path
uses the existing promotion schema.

`GuardedMemory::connect` opens direct TLS to a pinned PostgreSQL 17+ SPIFFE
identity. The raw store is crate-private — it decrypts without scope,
screening or taint checks — so the facade, which owns it and exposes only
guard operations, is the only entry point. Expiry is also enforced inside
the store with the guard's own validity predicate, so an expired,
not-yet-valid or overlong-scratchpad record is indistinguishable from an
absent one on every path. Apply `sql/memory.sql`, `sql/erasure.sql`, `sql/promotion.sql`,
`sql/holds.sql` and `sql/derived.sql` in that order through the migration
owner. On an existing database apply only outstanding migrations. Apply each
file atomically and budget for exclusive table locks. If `derived` already
exists, upgrade by applying the marked section of `sql/derived.sql` from
`valid_lineage_addresses` through the final `REVOKE` in one migration-owner
transaction. That section restores the guards from `sql/erasure.sql` in
`lock_subject`, `lock_partition`, `put` and the three-argument `set_legal_hold`
where it still exists. The legacy `promote` function retains the checks in
`sql/promotion.sql` and now refuses derived sources. Use `promote_with_lineage`
for those sources. A derived write must include every recorded origin,
including the original source of a legacy promotion.
A database migrated before those files gained their
NULL, 32-byte and key-length guards and the length-framed subject lock
otherwise keeps the old definer bodies. Replacement keeps each function's
owner and grants, and the section is idempotent on a fresh database. Subject
lock keys change, so drain memory writers, erasers and the hold service
before applying it. Grant the writer
`USAGE` on the schema, `SELECT` on `entry`, `tombstone` and `derived`, and
`EXECUTE` on `tatarus_memory.put` and `tatarus_memory.put_with_lineage`.
Grant `EXECUTE` on `tatarus_memory.promote_with_lineage` only to the identity
serving the signed promotion route. Release that route after all readers and erasers
understand promotion lineage. For rollback, disable the promotion route and
retain the upgraded reader and eraser while any promoted copies are present.
Supply a `MemoryKeys` adapter backed by the tenant's key manager. The encrypted
record authenticates its store key and key version.

The native erasure journal records the operator-authorized plan and partition
tombstones before it deletes bytes. A scratchpad tombstone immediately hides
its promoted copies. Erasure deletes and reads back both the original and its
copies within the native store.

Derived records carry their transitive lineage in sealed provenance and in
the `derived` table, recorded atomically with the entry. Write them through
`write_derived`, naming the entries they were derived from: every origin must
be present, in scope and not tombstoned, and the closure is bounded at 32
entries. The guard consults the erasure journal before releasing any read or
search result and before accepting a derived write, with no cache; an
unavailable journal fails closed. Erasing an origin therefore hides and
deletes derived copies in any partition of the same store. Cross-store and
cross-tenant derivation is refused rather than recorded, because one store's
journal cannot speak for another's tombstones. Records sealed before lineage
existed decode with empty lineage and rely on the tombstone and
promotion-lineage checks only; inventory them before claiming derived-record
coverage for a pre-existing database.

The hold procedure shares a subject lock with the eraser. A hold that
commits first suspends deletion until the last matching case closes. The dedicated
mTLS erasure role needs `USAGE` on the schema, `SELECT` on `entry`, `erasure`,
`legal_hold`, `tombstone` and `derived`, `INSERT` on `erasure` and `tombstone`, and column-level
`UPDATE` on `entry.ciphertext` and `erasure.completed`. Both the eraser and writer
require read-only access to `derived`, including its individual columns. Grant `EXECUTE` on
`lock_subject` and `lock_partition` to that role. Completion reads storage
directly and retains the tombstones. Multi-provider deletion, key destruction
and restoration from an independent tombstone record still require qualification.

## Compliance holds for personal memory

Drain the legacy hold service and pause erasure before applying `holds.sql`
in a single transaction. It retires the three-argument setter and assigns
each existing row a case UUID, preserving active and closed states. Reconcile
the active inventory against the migration receipts before resuming. The
upgraded writer and eraser refuse the old schema and reject sessions that
can change holds, reviewer assignments or receipts.

Use individually authenticated database logins over TLS. Shared service
logins cannot represent different people. Grant reviewers schema `USAGE`
and `EXECUTE` on `tatarus_memory.set_legal_hold(text,text,uuid,boolean)`
only. A separate directory administrator inserts `hold_reviewer` rows with
the tenant, login OID, opaque person ID and exclusive expiry. All logins
for one human must map to the same person ID. Quorum counts person IDs
that differ only by ASCII case once. Receipts retain the exact directory
spelling, login OID and database-issued grant ID. The quorum check requires
all three to match the current enrolment. Revoke by deleting the row before
dropping or replacing a login. Re-enrolment always issues a fresh grant.

Keep the directory writer separate from reviewer logins and the migration
owner. Grant it schema `USAGE`, roster `SELECT` and `DELETE`, and column-level
`INSERT (tenant, login, person, valid_until)` only. Withhold `UPDATE`, role
administration and execution of the hold procedure. The database supplies
the grant ID and start time and rejects attempts to set them on insert.
Never grant reviewers direct writes to the tables.

Use a short read-committed transaction with synchronous commit. Submit
the tenant, opaque user handle, unique case UUID and desired state as
bound parameters. Confirm the transaction before reporting success.

- One tenant reviewer places a case with `true`. The result is `placed`.
- A call with `false` returns `pending` until a second distinct, currently
  enrolled person confirms the same case within five minutes. An expired
  or revoked vote cannot count. The procedure rechecks both enrolments
  and the five-minute window after waiting on the reviewer lock. A valid
  second vote returns `lifted`.
- After a lost response, repeat the same case, action and identity. A
  retry cannot count as another person. A closed case cannot be reopened.
  A subject with overlapping cases stays protected until all are closed.

Monitor pending and rejected requests and reconcile `hold_receipt` with
the case inventory. Keep subject IDs and case details out of metrics.
If reconciliation fails, stop deletion and keep the new tables and holds
intact. Recover forward without reinstating the legacy setter. The database
records local decisions. It does not synchronize the separate audit archive.

## Test the database boundary

The acceptance test uses a disposable PostgreSQL instance, a development CA,
and loopback TLS. Put the PostgreSQL 17+ `initdb`, `pg_ctl` and `psql` binaries on
`PATH` and run:

```sh
cargo test --locked -p tatarus-memory
cargo test --locked -p tatarus-memory --lib -- --ignored --exact postgres_tests::tls_store_persists_encrypted_records_and_preserves_tombstones
```

Phase 4 qualification still requires gateway and framework integration,
authoritative taint through commit, gateway receipt reconciliation and provenance for managed
providers that rewrite stored records.
