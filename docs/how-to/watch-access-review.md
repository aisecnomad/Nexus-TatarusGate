# Require a signed control-room access review

This runbook covers the watch event store. It records evidence for DAT-065,
DAT-067, DAT-068 and DAT-076. The responsible people must verify the
documents, the enrolled identities and the actual permissions. Their
signatures attest to that work. The service cannot establish the legal
adequacy of a document from its hash.

## Prepare the approval

Keep one deployment per dedicated database. In the independent deployment
record, pin the deployment name, the head of the control room, the current
minimum generation and the public keys and person IDs for compliance and
internal audit. Use different people and keys. Configure these as
`review::ReviewPins` outside the submitted envelope.

1. Register the obligation, the employee monitoring notice and the impact
   assessment in the private evidence store. Preserve their SHA-256 digests
   and the last registration time. Complete registration before review.
2. Have compliance set the jurisdiction's retention schedule. Use
   `Schedule::commitment()` to bind the exact periods and key IDs.
   Include `CopyRoute::commitment()` for the exact sender, receiver,
   domain and copy signing key, and `review::roster_commitment()` for
   the identities and keys permitted to authorize searches.
3. Both reviewers sign the canonical `review::AccessReview` payload with
   DSSE type `review::REVIEW_TYPE`. Include the dedicated collector and
   reader database logins. Retain the exact envelope bytes privately.
   Each revision needs a higher generation per tenant and jurisdiction.

## Cut over

Deploy the compatible binaries first. An unmigrated database still accepts
existing unsigned schedules. Stop collection, drain readers and keep the
upstream compliance copy route disabled during cutover.

1. Apply `crates/tatarus-watch-store/sql/access-review.sql` after
   `watch.sql` as the private, non-login table owner. This immediately
   fences unsigned schedules, including already attached clients.
2. Require TLS 1.3 and separate client certificate mappings for all three
   logins. Grant schema usage. Give the collector only event INSERT and the
   reader event SELECT and access ledger INSERT. Grant both EXECUTE on
   `tatarus_watch.review_allows(text,text,boolean,bytea)`. Deny membership
   in each other's roles and owner roles. Keep superuser, BYPASSRLS,
   database administration and table creation privileges out of these roles.
3. Give only the independent registrar EXECUTE on
   `tatarus_watch.publish_review(text,text,bigint,bytea,text,text,bigint,bigint)`.
   It needs no event, ledger or key access. Its trusted verifier calls
   `Schedule::with_review` and then `Schedule::publish_review` on a pinned
   database connection. PostgreSQL trusts this registrar to verify signatures.
   The migration defaults to no ledger reads. If a separate private audit
   service is approved, provision an explicit, scoped SELECT policy and
   table grant only for its independent login.
4. Each collector and reader independently calls `Schedule::with_review`
   with the same signed bytes before attachment. Confirm that a different
   tenant, an unsigned schedule and an obsolete generation fail. Resume
   collection only after the upstream compliance copy route has its own
   authorization. Deliver each signed copy through `CopyRoute::forward`
   and `Intake::consume`. The receiver checks the live review before
   matching. The scan holds neither the database client nor the review row.
   It runs outside the database timeout. The write transaction checks the
   review again before key use and before commit. It rejects a result if
   the review changed or expired during matching. After cutover,
   `Recorder::record` rejects pre-matched events. A separate two-person
   grant is still required for every search.

Each transaction checks the active review under a shared row lock. Row
security also checks the login, tenant, jurisdiction, database clock and
transaction-local review digest. The digest fences stale binaries. It is
public metadata and cannot authenticate a caller. Protect database roles
and key custody independently.

## Renew and recover

Monitor `current_review.expires_at`, denied operations and publication
failures. The effective deadline is the earlier of the signed expiry and
the end of the review's UTC calendar quarter. Schedule a new review at the
quarter boundary. A missed deadline suspends access. Keep key destruction
on its independent retention schedule even while access is suspended.

After a publication timeout retry the identical signed bytes. Compare
`review_history` with the independently retained envelope digests. A higher
generation supersedes earlier clients. Reattach them with the current plan.
If a search fails after committing its access record, obtain a fresh
two-person grant before retrying.

For urgent suspension, stop the copy route, disable the affected database
logins and terminate their existing sessions. Check for unconfirmed writes
and preserve the isolated queue. Publish a corrected higher generation and
verify that old clients are denied before resuming authorized access.

For rollback, pause ingestion and publish a corrected higher generation.
Keep row security in place. After restore, re-establish the login mappings
and reconcile the schema, current review, independent generation floor and
custody state before reconnecting services. Never resume from a restored
unsigned database.

## Exercise locally

With disposable PostgreSQL 17 binaries on PATH, run

```sh
cargo test --locked -p tatarus-watch-store --test postgres -- --ignored --test-threads=1
```

The fixture uses separate PostgreSQL roles and one development certificate
mapping. Production certificate isolation and actual quarterly sign-off
need independent operational evidence.
