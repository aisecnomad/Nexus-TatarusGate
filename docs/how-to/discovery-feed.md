# Feed discovery coverage to the controller

Use `reconcile.NewDiscoveryFeed` to verify the discovery ledger's signed view
before a Registry promotion or a new xDS route. The ledger, scanner and Registry
reviewers have separate roles. Give the feed an independent ledger key. Keep
it and the operator's coverage configuration outside the proposal path.
A scan cannot authorize a workload or clear a latched freeze.

## Publish individual xDS routes on Linux

1. Use one writer per stream on an operator-owned local filesystem supporting
   directory locks, atomic rename and file and directory sync. Protect the
   entire path against substitution and rollback. For a brand new stream,
   invoke `ProvisionDiscoveryStream(path, stream)` once with an absolute,
   clean path to a new private directory. Never recreate a missing cursor.
2. Pin the stable stream, ledger key ID, independent Ed25519 key, validity
   interval and inventory generation for every expected namespace and scope.
   Call `OpenLocalDiscoveryPublisher(path, floor, pin, window, reviewers,
   coverage, checkpoint)` with the trusted discovery cursor floor and Registry
   checkpoint. A new stream starts with a zero floor and no checkpoint. Keep
   every required connector in the operator's namespace coverage.
3. Deliver signed projections to `publisher.Accept` in order over the trusted
   ledger channel. Call `publisher.ApplyRegistrySnapshot` with the reviewed
   Registry snapshot. Record both positions from `publisher.Checkpoints()`
   in independently protected storage before distributing configuration.
   Pass each route to `publisher.PublishRoute`. Return its result only on
   success. This checks current coverage on unchanged retries as well.
   Serialize checkpoint storage and delivery with incoming updates in the
   embedding controller. The publisher locks each method individually.
4. On channel, trusted clock or ownership loss, stop delivery and call
   `publisher.Disconnect()`. Call `publisher.Close()` to release the lock
   before rotating pins or handing off the stream. Resume with a higher signed
   sequence and the last trusted positions. The stream spans key rotations.

The publisher serializes updates and publication. It syncs a staging file,
renames it over the committed cursor and syncs the directory before making a
new view available. An interrupted update may leave a staging file, which is
discarded on the next write. A checksum detects corruption or swapped streams.

Before applying a Registry snapshot or publishing a route, the local publisher
compares the stored sequence, observation instant and digest with the accepted
cursor. A missing, unreadable or mismatched cursor disconnects the feed.
Removal-only Registry updates remain possible. Restore verified state and
obtain a higher signed sequence before resuming delivery.

### Withdraw routes on removal or quarantine

After each successful Registry change or operator call to
`publisher.QuarantineBackend(backend)`, compare the keys delivered to Envoy
with `publisher.RouteKeys()`. This returns a sorted copy of retained
`namespace/name` keys. Immediately withdraw every delivered key absent from
that set, even while discovery is frozen. Persist the updated checkpoints.
Serialize this process with delivery so a key cannot be reused before its
old route is withdrawn. Retry withdrawals until acknowledged. If withdrawal
or checkpoint storage fails, block the affected traffic and pause delivery
until reconciled. After restart the publisher starts with no routes.
Reconcile the previously delivered inventory before resuming publication.
A retained key alone never authorizes a new delivery.

Detecting a filesystem rollback across restarts requires a trusted external
floor. Stop publication if either durable position is uncertain. The embedding
controller owns the transport, Registry checkpoint recovery and delivery to Envoy.
Workload review and fleet-wide publication require separate controls.

## Embed a different store

For deployments with their own fenced store, pass `NewDiscoveryFeed(pin,
cursors)` a `DiscoveryCursors` implementation. Bind it with
`feed.NewReconciler(window, reviewers, coverage, checkpoint)` to reject
ledger keys reused by Registry reviewers. The lower-level
`NewDiscoveryReconciler` accepts an arbitrary reader and cannot check its
signing key. Persist the sequence, UTC observation instant with
nanosecond precision and SHA-256 of the exact signed payload atomically.
Reject missing state, rollback, lost ownership, stale comparisons and uncertain
commits. Bound store calls and never re-enter the feed. Call `feed.Disconnect()`
on loss of authority. A busy or disconnected feed refuses a read immediately.

The underlying discovery-only reconciler checks new or changed routes and
promotions. Recheck unchanged retries at publication. Never redistribute a
cached diagnostic snapshot as an authorization decision.

## Projection contract

The ledger signs a DSSE envelope with payload type
`application/vnd.tatarusgate.discovery.projection.v1+json`. Supply one
signature under the pinned key and canonical padded standard base64. The
envelope limit is 512 KiB and the decoded JSON limit is 256 KiB. Use exactly
these fields, with RFC 3339 timestamps and unsigned integer counters.
The reader normalizes timestamps with explicit offsets to UTC.

| Field | Meaning |
| --- | --- |
| `stream` | Stable operator-assigned identifier using the discovery scope grammar |
| `sequence` | Positive counter increasing across inventory changes, restarts and key rotations |
| `registry` | Lowercase SHA-256 hex of the exact signed Registry payload |
| `observed_at`, `valid_until` | Observation and exclusive expiry within the signing key lifetime, at most five minutes apart |
| `scopes` | One row per pinned namespace and scope, at most 1,024 rows |

Each row carries `namespace`, `scope`, `generation`, `complete_generation`,
`last_seen`, `enforcing` and `frozen`. Use the active inventory generation.
Use zero for a missing complete generation. Include incomplete scopes so the
controller can freeze only the workloads they cover. The two flags must be
booleans. A scan must remain within the governance five-minute freshness
window through projection expiry. An older scan freezes that scope.

## Recovery and checks

Monitor `ErrPromotionFrozen` and `SUP-089` for discovery freezes. They pause
promotion and delivery. An inactive backend or missing namespace grant
returns `RMP-051` on `backend_name`. Reconcile withdrawals from the retained
keys, even when a retry fails. A rejected proposal alone does not revoke an
existing route. This reader creates no holds or revocations.

A forward clock jump followed by correction blocks the feed until wall time
catches up. Stop delivery, verify trusted time and restart with the anchored
positions if waiting is impractical. Obtain a fresh signed sequence.

A failed update withdraws the cached view. An identical update on a connected
feed may be retried without extending expiry. After a disconnect, restart or
lost acknowledgement, read the stored cursor and obtain a higher signed
sequence. Keep promotions paused if durable state cannot be established.
Never reset a cursor to roll back an integration.

```sh
go -C controller test -race -count=1 -run '^Test(DiscoveryFeed|LocalDiscoveryPublisher)' ./pkg/reconcile
```
