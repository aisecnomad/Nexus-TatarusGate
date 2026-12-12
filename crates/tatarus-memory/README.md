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

`PostgresStore::connect` opens direct TLS to a pinned PostgreSQL 17+ SPIFFE
identity. Apply `sql/memory.sql`, `sql/erasure.sql` and `sql/promotion.sql` in that
order to the dedicated database through a migration role. Apply only the last
migration to an existing database with erasure installed. Budget for its table
lock when scheduling the migration. Grant the writer `USAGE` on the schema,
`SELECT` on `entry` and `tombstone`, and `EXECUTE` on `tatarus_memory.put`.
Grant `EXECUTE` on `tatarus_memory.promote` only to the identity serving the
signed promotion route. Release that route after all readers and erasers
understand promotion lineage. For rollback, disable the promotion route and
retain the upgraded reader and eraser while any promoted copies are present.
Supply a `MemoryKeys` adapter backed by the tenant's key manager. The encrypted
record authenticates its store key and key version.

The native erasure journal records the operator-authorized plan and partition
tombstones before it deletes bytes. A scratchpad tombstone immediately hides
its promoted copies. Erasure deletes and reads back both the original and its
copies within the native store.
The legal-hold role uses `tatarus_memory.set_legal_hold`. It shares a subject lock
with the eraser, so a hold committed first suspends the deletion. The dedicated
mTLS erasure role needs `USAGE` on the schema, `SELECT` on `entry`, `erasure`
and `legal_hold`, `INSERT` on `erasure` and `tombstone`, and column-level
`UPDATE` on `entry.ciphertext` and `erasure.completed`. Grant `EXECUTE` on
`lock_subject` and `lock_partition` to that role. Completion reads storage
directly and retains the tombstones. Multi-provider deletion, key destruction
and restoration from an independent tombstone record still require qualification.

The acceptance test uses a disposable PostgreSQL instance, a development CA,
and loopback TLS. Put the PostgreSQL 17+ `initdb`, `pg_ctl` and `psql` binaries on
`PATH` and run:

```sh
cargo test --locked -p tatarus-memory
cargo test --locked -p tatarus-memory --test postgres -- --ignored
```

Phase 4 qualification still requires gateway and framework integration,
authoritative taint through commit, gateway receipt reconciliation and provenance for managed
providers that rewrite stored records.
